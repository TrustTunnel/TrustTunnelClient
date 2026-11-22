#include <common/logger.h>
#include <cstdio>
#include <functional>
#include <optional>
#include <ranges>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>

#include <magic_enum/magic_enum.hpp>
#include <openssl/err.h>
#include <openssl/pem.h>

#include "net/tls.h"
#include "utils.h"
#include "vpn/trusttunnel/config.h"
#include "vpn/utils.h"

#ifndef _WIN32
#include <sys/types.h>
#include <unistd.h>
#endif

using namespace ag; // NOLINT(google-build-using-namespace)

static constexpr uint32_t DEFAULT_MTU = 1350;
static constexpr int64_t MAX_ENDPOINT_TIMEOUT_MS = 600000;
static const Logger g_logger("TRUSTTUNNEL_CLIENT"); // NOLINT(readability-identifier-naming)

static const std::unordered_map<std::string_view, VpnUpstreamProtocol> UPSTREAM_PROTO_MAP = {
        {"auto", VPN_UP_AUTO},
        {"http2", VPN_UP_HTTP2},
        {"http3", VPN_UP_HTTP3},
};

static const std::unordered_map<std::string_view, VpnTlsProfile> TLS_PROFILE_MAP = {
        {"chrome", VPN_TLS_PROFILE_CHROME}, {"chrome_canary", VPN_TLS_PROFILE_CHROME_CANARY},
        {"safari", VPN_TLS_PROFILE_SAFARI}, {"firefox", VPN_TLS_PROFILE_FIREFOX}, {"okhttp", VPN_TLS_PROFILE_OKHTTP},
        {"openssl", VPN_TLS_PROFILE_OPENSSL_DEFAULT}, {"boringssl", VPN_TLS_PROFILE_BORINGSSL_DEFAULT},
        {"default", VPN_TLS_PROFILE_BORINGSSL_DEFAULT}, // Deprecated alias of "boringssl"
};

// Deprecated `[endpoint].tls_profile` values and the values that replace them.
static const std::unordered_map<std::string_view, std::string_view> DEPRECATED_TLS_PROFILES = {
        {"default", "boringssl"},
};

static const std::unordered_map<std::string_view, VpnMode> VPN_MODE_MAP = {
        {"general", VPN_MODE_GENERAL},
        {"selective", VPN_MODE_SELECTIVE},
};

template <typename T>
static std::string streamable_to_string(const T &obj) {
    std::stringstream stream;
    stream << obj;
    return stream.str();
}

static UniquePtr<X509_STORE, &X509_STORE_free> load_certificate(std::string_view pem_bundle) {
    UniquePtr<BIO, &BIO_free> bio{BIO_new_mem_buf(pem_bundle.data(), static_cast<int>(pem_bundle.size()))};
    if (!bio) {
        return nullptr;
    }

    UniquePtr<X509_STORE, &X509_STORE_free> store{X509_STORE_new()};
    if (!store) {
        warnlog(g_logger, "Failed to create CA store");
        return nullptr;
    }

    bool any_loaded = false;
    for (;;) {
        UniquePtr<X509, &X509_free> cert{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
        if (!cert) {
            if (auto err = ERR_peek_last_error(); ERR_GET_REASON(err) != PEM_R_NO_START_LINE) {
                warnlog(g_logger, "Failed to parse certificate, ensure it is in PEM format");
            }
            ERR_clear_error();
            break;
        }

        if (X509_STORE_add_cert(store.get(), cert.get()) != 1) {
            warnlog(g_logger, "Failed to add to the CA store");
        }
        any_loaded = true;
    }

    if (!any_loaded) {
        warnlog(g_logger, "Failed to load certificate");
        return nullptr;
    }

    return store;
}

bool TrustTunnelConfig::is_certificate_system_verifiable(
        std::string_view pem_bundle, std::string_view hostname, X509_STORE *store) {
    UniquePtr<BIO, &BIO_free> bio{BIO_new_mem_buf(pem_bundle.data(), static_cast<int>(pem_bundle.size()))};
    if (!bio) {
        return false;
    }

    std::vector<UniquePtr<X509, &X509_free>> certs;
    for (;;) {
        UniquePtr<X509, &X509_free> cert{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
        if (!cert) {
            // Any parse problem makes the chain not verifiable, so the certificate is kept in
            // the deep-link. Warn about it to make a corrupted configuration visible.
            if (auto err = ERR_peek_last_error(); ERR_GET_REASON(err) != PEM_R_NO_START_LINE) {
                warnlog(g_logger, "Failed to parse certificate, ensure it is in PEM format");
            }
            ERR_clear_error();
            break;
        }
        certs.push_back(std::move(cert));
    }

    if (certs.empty()) {
        return false;
    }

    // With the pipe syntax (`sni|remote_id`) the certificate is verified against the part
    // after the pipe at connect time, so apply the same rule here.
    if (auto pipe_pos = hostname.find('|'); pipe_pos != std::string_view::npos) {
        hostname = hostname.substr(pipe_pos + 1);
    }
    if (hostname.empty()) {
        return false;
    }

    STACK_OF(X509) *chain = sk_X509_new_null();
    if (chain == nullptr) {
        return false;
    }
    for (size_t i = 1; i < certs.size(); ++i) {
        if (sk_X509_push(chain, certs[i].get()) == 0) {
            sk_X509_free(chain);
            return false;
        }
    }

    bool verified = tls_verify_cert(certs[0].get(), chain, store) == nullptr
            && tls_verify_cert_host_name(certs[0].get(), std::string(hostname).c_str());
    sk_X509_free(chain);
    return verified;
}

/// Collect the non-empty string entries of a TOML array into a new array.
static toml::array collect_non_empty_strings(const toml::array *array) {
    toml::array result;
    if (array == nullptr) {
        return result;
    }
    for (const auto &entry : *array) {
        if (std::optional value = entry.value<std::string_view>(); value.has_value() && !value->empty()) {
            result.push_back(std::string(*value));
        }
    }
    return result;
}

std::optional<toml::table> TrustTunnelConfig::build_deeplink_export_table(
        const toml::table &config, std::string_view name, X509_STORE *store) {
    const toml::table *endpoint_table = config["endpoint"].as_table();
    if (endpoint_table == nullptr) {
        errlog(g_logger, "Endpoint configuration is not a table");
        return std::nullopt;
    }

    toml::table endpoint = *endpoint_table;

    auto hostname = endpoint["hostname"].value_or(std::string{});
    auto custom_sni = endpoint["custom_sni"].value_or(std::string{});

    // At connect time the pipe syntax (`sni|remote_id`) means: use `sni` for the TLS SNI and
    // verify the certificate against `remote_id`. The deep-link has separate fields for that.
    if (auto pipe_pos = hostname.find('|'); pipe_pos != std::string::npos) {
        if (!custom_sni.empty()) {
            errlog(g_logger, "Both custom_sni and pipe syntax in hostname are specified, use only one");
            return std::nullopt;
        }
        std::string sni = hostname.substr(0, pipe_pos);
        std::string remote_id = hostname.substr(pipe_pos + 1);
        hostname = remote_id.empty() ? sni : remote_id;
        if (!sni.empty() && sni != hostname) {
            endpoint.insert_or_assign("custom_sni", sni);
        }
        endpoint.insert_or_assign("hostname", hostname);
    }

    if (hostname.empty()) {
        errlog(g_logger, "Endpoint hostname is not specified");
        return std::nullopt;
    }

    toml::array addresses = collect_non_empty_strings(endpoint["addresses"].as_array());
    if (addresses.empty()) {
        errlog(g_logger, "Endpoint addresses are invalid or not specified");
        return std::nullopt;
    }
    endpoint.insert_or_assign("addresses", std::move(addresses));

    if (const auto *dns_upstreams = endpoint["dns_upstreams"].as_array(); dns_upstreams != nullptr) {
        endpoint.insert_or_assign("dns_upstreams", collect_non_empty_strings(dns_upstreams));
    }

    // The certificate is only needed by the importing client when it cannot verify the chain
    // on its own. `skip_verification` is not taken into account: importing clients may ignore
    // it, and then the embedded certificate is the only way to accept a self-signed endpoint.
    if (auto certificate = endpoint["certificate"].value_or(std::string{});
            !certificate.empty() && is_certificate_system_verifiable(certificate, hostname, store)) {
        endpoint.insert_or_assign("certificate", std::string{});
    }

    if (endpoint["client_random"].value_or(std::string{}).find('/') != std::string::npos) {
        warnlog(g_logger, "client_random mask is not supported by the deep-link format and will be omitted");
    }

    if (endpoint["upstream_protocol"].value_or(std::string{}) == "auto") {
        warnlog(g_logger, R"(The deep-link format has no "auto" upstream protocol, exporting as "http2")");
    }

    if (!name.empty()) {
        endpoint.insert_or_assign("name", std::string(name));
    }

    toml::table wrapper;
    wrapper.insert("endpoint", std::move(endpoint));
    return wrapper;
}

static std::optional<TrustTunnelConfig::Location> build_endpoint(const toml::table &config) {
    TrustTunnelConfig::Location location;
    std::vector<TrustTunnelConfig::Endpoint> endpoint;

    auto hostname = config["hostname"].value<std::string>();
    if (!hostname) {
        return std::nullopt;
    }

    auto custom_sni = config["custom_sni"].value_or(std::string{});

    if (const auto *x = config["addresses"].as_array(); x != nullptr) {
        for (const auto &a : *x) {
            if (std::optional addr = a.value<std::string_view>(); addr.has_value() && !addr->empty()) {
                location.endpoints.emplace_back(TrustTunnelConfig::Endpoint{
                        .hostname = *hostname, .address = std::string(addr.value()), .custom_sni = custom_sni});
            }
        }
    }

    if (location.endpoints.empty()) {
        errlog(g_logger, "Endpoint addresses are invalid or not specified");
        return std::nullopt;
    }

    if (auto username = config["username"].value<std::string>()) {
        location.username = *username;
    } else {
        errlog(g_logger, "Username is not specified");
        return std::nullopt;
    }
    if (auto password = config["password"].value<std::string>()) {
        location.password = *password;
    } else {
        errlog(g_logger, "Password is not specified");
        return std::nullopt;
    }
    location.skip_verification = config["skip_verification"].value_or(false);
    location.anti_dpi = config["anti_dpi"].value_or(false);
    location.has_ipv6 = config["has_ipv6"].value_or(true);
    if (std::optional x = config["certificate"].value<std::string>();
            !location.skip_verification && x.has_value() && !x->empty()) {
        location.ca_store = load_certificate(*x);
    }

    // A missing key keeps the HTTP/2 default. An old config has no such key.
    if (config.contains("upstream_protocol")) {
        auto upstream_protocol = config["upstream_protocol"].value<std::string_view>();
        if (upstream_protocol && UPSTREAM_PROTO_MAP.contains(*upstream_protocol)) {
            location.upstream_protocol = UPSTREAM_PROTO_MAP.at(*upstream_protocol);
        } else {
            errlog(g_logger, "upstream_protocol must be \"auto\", \"http2\", or \"http3\"; got {}",
                    streamable_to_string(config["upstream_protocol"]));
            return std::nullopt;
        }
    }

    if (config.contains("timeout_ms")) {
        const auto *timeout_ms = config["timeout_ms"].as_integer();
        if (timeout_ms == nullptr || timeout_ms->get() < 0 || timeout_ms->get() > MAX_ENDPOINT_TIMEOUT_MS) {
            errlog(g_logger, "timeout_ms must be an integer from 0 to {}", MAX_ENDPOINT_TIMEOUT_MS);
            return std::nullopt;
        }
        location.timeout_ms = static_cast<uint32_t>(timeout_ms->get());
    }
    if (config.contains("health_check_timeout_ms")) {
        const auto *health_check_timeout_ms = config["health_check_timeout_ms"].as_integer();
        if (health_check_timeout_ms == nullptr || health_check_timeout_ms->get() < 0
                || health_check_timeout_ms->get() > MAX_ENDPOINT_TIMEOUT_MS) {
            errlog(g_logger, "health_check_timeout_ms must be an integer from 0 to {}", MAX_ENDPOINT_TIMEOUT_MS);
            return std::nullopt;
        }
        location.health_check_timeout_ms = static_cast<uint32_t>(health_check_timeout_ms->get());
    }

    // TLS fingerprint profile is optional and defaults to Chrome.
    if (auto tls_profile = config["tls_profile"].value<std::string_view>(); tls_profile && !tls_profile->empty()) {
        auto profile_it = TLS_PROFILE_MAP.find(*tls_profile);
        if (profile_it == TLS_PROFILE_MAP.end()) {
            errlog(g_logger, "Unexpected endpoint tls_profile value: {}", streamable_to_string(config["tls_profile"]));
            return std::nullopt;
        }
        if (auto deprecated_it = DEPRECATED_TLS_PROFILES.find(*tls_profile);
                deprecated_it != DEPRECATED_TLS_PROFILES.end()) {
            warnlog(g_logger, R"(The endpoint tls_profile value "{}" is deprecated, use "{}" instead)", *tls_profile,
                    deprecated_it->second);
        }
        location.tls_profile = profile_it->second;
    }

    // Parse client random (format: "prefix[/mask]")
    if (auto client_random = config["client_random"].value<std::string>()) {
        if (auto slash_pos = client_random->find('/'); slash_pos != std::string::npos) {
            location.client_random = client_random->substr(0, slash_pos);
            location.client_random_mask = client_random->substr(slash_pos + 1);
            if (location.client_random_mask.empty()) {
                errlog(g_logger, "Invalid client_random format: mask can't be empty");
                return std::nullopt;
            }
        } else {
            location.client_random = *client_random;
        }
    }

    // Parse TLS client random auth key (hex string)
    if (auto auth_key = config["client_random_auth_key"].value<std::string>()) {
        location.client_random_auth_key = *auth_key;
    }

    if (const auto *x = config["dns_upstreams"].as_array()) {
        std::vector<std::string> dns_upstreams;
        dns_upstreams.reserve(x->size());
        for (const auto &a : *x) {
            if (std::optional addr = a.value<std::string_view>(); addr.has_value() && !addr->empty()) {
                dns_upstreams.emplace_back(addr.value());
            }
        }
        location.dns_upstreams = std::move(dns_upstreams);
    }

    return location;
}

static std::optional<TrustTunnelConfig::SocksListener> parse_socks_listener_config(const toml::table &config) {
    const toml::table *socks_config = config["socks"].as_table();
    if (socks_config == nullptr) {
        return std::nullopt;
    }
    auto address = (*socks_config)["address"].value<std::string>();
    if (!address) {
        return std::nullopt;
    }

    return TrustTunnelConfig::SocksListener{
            .username = (*socks_config)["username"].value_or<std::string>({}),
            .password = (*socks_config)["password"].value_or<std::string>({}),
            .address = std::move(*address),
    };
}

static std::optional<TrustTunnelConfig::TunListener> parse_tun_listener_config(const toml::table &config) {
    const toml::table *tun_config = config["tun"].as_table();
    if (tun_config == nullptr) {
        return std::nullopt;
    }

    std::string bound_if;
#if defined(_WIN32) || defined(__linux__) || defined(__APPLE__)
    bound_if = (*tun_config)["bound_if"].value_or<std::string>({});
#else
    errlog(g_logger, "Outbound interface is not specified");
    return std::nullopt;
#endif

    bool use_existing = (*tun_config)["use_existing"].value_or<bool>(false);
    std::string device_name = (*tun_config)["device_name"].value_or<std::string>({});

    if (use_existing && device_name.empty()) {
        errlog(g_logger, "listener.tun: use_existing = true requires device_name to be set");
        return std::nullopt;
    }

    TrustTunnelConfig::TunListener tun = {
            .device_name = std::move(device_name),
            .mtu_size = (*tun_config)["mtu_size"].value<uint32_t>().value_or(DEFAULT_MTU),
            .tcp_recv_buf_size = (*tun_config)["tcp_recv_buf_size"].value<uint32_t>().value_or(0),
            .tcp_send_buf_size = (*tun_config)["tcp_send_buf_size"].value<uint32_t>().value_or(0),
            .bound_if = std::move(bound_if),
            .change_system_dns = (*tun_config)["change_system_dns"].value_or<bool>(true),
            .use_existing = use_existing,
            .netns = (*tun_config)["netns"].value<std::string>(),
    };

    if (const auto *x = (*tun_config)["included_routes"].as_array(); x != nullptr) {
        tun.included_routes.reserve(x->size());
        for (const auto &a : *x) {
            if (std::optional addr = a.value<std::string_view>(); addr.has_value() && !addr->empty()) {
                tun.included_routes.emplace_back(addr.value());
            }
        }
    }

    if (const auto *x = (*tun_config)["excluded_routes"].as_array(); x != nullptr) {
        tun.excluded_routes.reserve(x->size());
        for (const auto &a : *x) {
            if (std::optional addr = a.value<std::string_view>(); addr.has_value() && !addr->empty()) {
                tun.excluded_routes.emplace_back(addr.value());
            }
        }
    }

    return tun;
}

static std::optional<TrustTunnelConfig::Listener> build_listener_config(const toml::table &config) {
    std::optional socks = parse_socks_listener_config(config);
    std::optional tun = parse_tun_listener_config(config);

    if (socks.has_value() == tun.has_value()) {
        if (socks.has_value()) {
            errlog(g_logger, "Several listener types are specified simultaneously");
            return std::nullopt;
        } else {
            errlog(g_logger, "Listener type is not specified or unexpected");
            return std::nullopt;
        }
    }

    if (socks.has_value()) {
        return socks;
    }

    return tun;
}

std::optional<TrustTunnelConfig> TrustTunnelConfig::build_config(const toml::table &config) {
    TrustTunnelConfig result;
    UniquePtr<VpnDefaultSettings, &vpn_free_default_settings> default_settings{vpn_get_default_settings()};

    if (std::optional lvl = config["loglevel"].value<std::string_view>(); lvl.has_value()) {
        if (auto loglevel = TrustTunnelCliUtils::parse_loglevel(lvl.value())) {
            result.loglevel = loglevel.value();
        } else {
            errlog(g_logger, "Unexpected log level: {}", lvl.value());
            return std::nullopt;
        }
    }

    if (auto mode = config["vpn_mode"].value<std::string_view>(); mode && VPN_MODE_MAP.contains(*mode)) {
        result.mode = VPN_MODE_MAP.at(*mode);
    } else {
        errlog(g_logger, "Unexpected VPN mode: {}", streamable_to_string(config["vpn_mode"]));
        return std::nullopt;
    }

    result.killswitch_enabled = config["killswitch_enabled"].value_or<bool>(false);
    if (const auto *x = config["killswitch_allow_ports"].as_array(); x != nullptr) {
        for (const auto &a : *x) {
            if (const auto *i = a.as_integer()) {
                result.killswitch_allow_ports += std::to_string(i->get());
                result.killswitch_allow_ports += "|";
            }
        }
        if (!result.killswitch_allow_ports.empty()) {
            result.killswitch_allow_ports.pop_back();
        }
    }
    result.post_quantum_group_enabled =
            config["post_quantum_group_enabled"].value_or(default_settings->post_quantum_group_enabled);
    result.exclusions_tcp_early_ack_enabled =
            config["exclusions_tcp_early_ack_enabled"].value_or(default_settings->exclusions_tcp_early_ack_enabled);
    result.exclusions_preresolve_enabled =
            config["exclusions_preresolve_enabled"].value_or(default_settings->exclusions_preresolve_enabled);
    result.exclusions_preresolve_max_queries = config["exclusions_preresolve_max_queries"].value_or<uint32_t>(
            uint32_t{default_settings->exclusions_preresolve_max_queries});
    result.exclusions_scannable_ports =
            config["exclusions_scannable_ports"].value_or<std::string>(default_settings->exclusions_scannable_ports);

    result.ssl_session_storage_path = config["ssl_session_cache_path"].value<std::string_view>();

    if (const auto *x = config["exclusions"].as_array(); x != nullptr) {
        for (const auto &e : *x) {
            if (std::optional ex = e.value<std::string_view>(); ex.has_value() && !ex->empty()) {
                result.exclusions.append(ex.value());
                result.exclusions.push_back(' ');
            }
        }
    }

    if (const auto *x = config["dns_upstreams"].as_array(); x != nullptr) {
        result.legacy_dns_upstreams.reserve(x->size());
        for (const auto &a : *x) {
            if (std::optional addr = a.value<std::string_view>(); addr.has_value() && !addr->empty()) {
                result.legacy_dns_upstreams.emplace_back(addr.value());
            }
        }
    }

    const toml::table *endpoint_config = config["endpoint"].as_table();
    if (endpoint_config == nullptr) {
        errlog(g_logger, "Endpoint configuration is not a table: {}", streamable_to_string(config["endpoint"]));
        return std::nullopt;
    }
    if (auto endpoint = build_endpoint(*endpoint_config)) {
        result.location = std::move(*endpoint);
    } else {
        errlog(g_logger, "Failed to parse endpoint part of the config");
        return std::nullopt;
    }

    const toml::table *listener_config = config["listener"].as_table();
    if (listener_config == nullptr) {
        errlog(g_logger, "Endpoint configuration is not a table: {}", streamable_to_string(config["endpoint"]));
        return std::nullopt;
    }
    if (auto listener = build_listener_config(*listener_config)) {
        result.listener = std::move(*listener);
    } else {
        errlog(g_logger, "Failed to parse listener part of the config");
        return std::nullopt;
    }

    return result;
}
