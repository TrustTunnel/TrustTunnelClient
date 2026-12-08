#include "util.h"

#include <algorithm>
#include <cassert>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <set>
#include <span>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

#ifndef _WIN32
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <resolv.h>
#else
#include "vpn/platform.h" // Unbreak build
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define NOCRYPT
#include <iphlpapi.h>
#include <netioapi.h>
#include <winreg.h>

#include "common/guid_utils.h"
#endif

#include <magic_enum/magic_enum.hpp>
#include <openssl/ssl.h>

#include "common/cache.h"
#include "common/logger.h"
#include "common/net_utils.h"
#include "common/tls/make_ssl.h"
#include "common/utils.h"
#include "net/http_header.h"
#include "net/http_session.h"
#include "net/network_manager.h"
#include "net/tls_client_random_auth_key.h"
#include "net/utils.h"
#include "vpn/platform.h"
#include "vpn/utils.h"

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers,readability-magic-numbers)
namespace ag {

static const Logger g_logger("NET_UTILS");

#ifdef _WIN32

static void *retrieve_func_pointer(HMODULE module, const char *name) {
    void *func = GetProcAddress(module, name);
    if (func == nullptr) {
        int err = sys::last_error();
        dbglog(g_logger, "GetProcAddress(): name={}, error='{}' ({})", name, sys::strerror(err), err);
    }
    return func;
}

using GetInterfaceDnsSettingsFunc = DWORD(WINAPI *)(GUID, DNS_INTERFACE_SETTINGS *);
static GetInterfaceDnsSettingsFunc GetInterfaceDnsSettings_func = (GetInterfaceDnsSettingsFunc) retrieve_func_pointer(
        GetModuleHandleA("iphlpapi.dll"), "GetInterfaceDnsSettings");

using FreeInterfaceDnsSettingsFunc = void(WINAPI *)(DNS_INTERFACE_SETTINGS *);
static FreeInterfaceDnsSettingsFunc FreeInterfaceDnsSettings_func =
        (FreeInterfaceDnsSettingsFunc) retrieve_func_pointer(
                GetModuleHandleA("iphlpapi.dll"), "FreeInterfaceDnsSettings");

#endif // _WIN32

std::string http_headers_to_http1_message(const HttpHeaders *headers, bool one_line) {
    if (headers == nullptr) {
        return "";
    }

    std::string out = {};
    const char *line_delimiter = !one_line ? "\r\n" : " ";

    std::string http_version =
            AG_FMT("HTTP/{}.{}", http_version_get_major(headers->version), http_version_get_minor(headers->version));

    if (!headers->status_string.empty() && headers->status_code != 0) {
        out += AG_FMT("{} {} {}{}", http_version, headers->status_code, headers->status_string, line_delimiter);
    } else if (headers->status_code != 0) {
        out += AG_FMT("{} {}{}", http_version, headers->status_code, line_delimiter);
    } else {
        std::string_view url = !headers->path.empty() ? headers->path : std::string_view{"*"};
        std::string_view method = !headers->method.empty() ? headers->method : std::string_view{"OPTIONS"};
        out += AG_FMT("{} {} {}{}", method, url, http_version, line_delimiter);
    }

    if (!headers->authority.empty() && !headers->contains_field("Host")) {
        out += AG_FMT("Host: {}{}", headers->authority, line_delimiter);
    }

    for (const HttpHeaderField &f : headers->fields) {
        out += AG_FMT("{}: {}{}", f.name, f.value, line_delimiter);
    }

    out += line_delimiter;
    return out;
}

static void nv_list_add_header(std::vector<NameValue> &nva, std::string_view name, std::string_view value) {
    nva.emplace_back(NameValue{{(uint8_t *) name.data(), (uint8_t *) name.data() + name.size()},
            {(uint8_t *) value.data(), (uint8_t *) value.data() + value.size()}});
}

#ifdef __clang__
/* Workaround for clang optimization bug in NDK 15 */
__attribute((optnone))
#endif //__clang__
std::vector<NameValue> http_headers_to_nv_list(const HttpHeaders *headers) {
    size_t max_field_count = headers->fields.size() + 4;
    std::vector<NameValue> nva;
    nva.reserve(max_field_count);

    if (headers->status_code != 0) {
        nv_list_add_header(nva, STATUS_PH_FIELD, std::to_string(headers->status_code));
    } else {
        if (!headers->method.empty()) {
            nv_list_add_header(nva, METHOD_PH_FIELD, headers->method);
        }
        if (!headers->scheme.empty()) {
            nv_list_add_header(nva, SCHEME_PH_FIELD, headers->scheme);
        }
        if (!headers->authority.empty()) {
            nv_list_add_header(nva, AUTHORITY_PH_FIELD, headers->authority);
        }
        if (!headers->path.empty()) {
            nv_list_add_header(nva, PATH_PH_FIELD, headers->path);
        }
    }

    for (const HttpHeaderField &field : headers->fields) {
        if (case_equals(field.name, "connection") || case_equals(field.name, "transfer-encoding")) {
            // Ignore deprecated header fields
            continue;
        }
        nv_list_add_header(nva, field.name, field.value);
    }

    return nva;
}

HttpVersion http_make_version(int major, int minor) {
    return (HttpVersion) (((major & 0xff) << 8) | (minor & 0xff));
}

int http_version_get_major(HttpVersion v) {
    return (v >> 8) & 0xff;
}

int http_version_get_minor(HttpVersion v) {
    return v & 0xff;
}

// NOLINTBEGIN(cppcoreguidelines-no-malloc,hicpp-no-malloc)
// Duplicate an AG_ARRAY_OF byte array; a null/empty source produces a null/empty
// destination. AG_ARRAY_OF(T) expands to a fresh anonymous struct at every use,
// so the field types across different structs are unrelated — a template over the
// {data, size} shape is the only way to accept them without (ptr, size) argument pairs.
template <typename BytesArray>
static void array_of_copy(BytesArray &dst, const BytesArray &src) {
    if (src.size == 0 || src.data == nullptr) {
        dst.data = nullptr;
        dst.size = 0;
        return;
    }
    dst.data = static_cast<uint8_t *>(std::malloc(src.size));
    std::memcpy(dst.data, src.data, src.size);
    dst.size = src.size;
}

AutoVpnEndpoint vpn_endpoint_clone(const VpnEndpoint *src) {
    AutoVpnEndpoint dst;
    std::memcpy(dst.get(), src, sizeof(*src));
    dst->name = safe_strdup(src->name);
    dst->remote_id = safe_strdup(src->remote_id);

    array_of_copy(dst->additional_data, src->additional_data);
    array_of_copy(dst->tls_client_random, src->tls_client_random);
    array_of_copy(dst->tls_client_random_mask, src->tls_client_random_mask);
    array_of_copy(dst->tls_client_random_auth_key, src->tls_client_random_auth_key);

    return dst;
}

void vpn_endpoint_destroy(VpnEndpoint *endpoint) {
    if (endpoint == nullptr) {
        return;
    }

    free((char *) endpoint->name);
    free((char *) endpoint->remote_id);
    free(endpoint->additional_data.data);
    free(endpoint->tls_client_random.data);
    free(endpoint->tls_client_random_mask.data);
    if (endpoint->tls_client_random_auth_key.data != nullptr) {
        // The auth key is a secret credential used for derivation, cleanse it before freeing
        OPENSSL_cleanse(endpoint->tls_client_random_auth_key.data, endpoint->tls_client_random_auth_key.size);
        free(endpoint->tls_client_random_auth_key.data);
    }
    std::memset(endpoint, 0, sizeof(*endpoint));
}

template <typename BytesArray>
static bool array_of_equals(const BytesArray &lh, const BytesArray &rh) {
    if (lh.size == 0 || rh.size == 0) {
        return lh.size == rh.size;
    }
    // Uint8View::operator== is size + memcmp. The empty/null guard above keeps
    // a potential memcmp(nullptr, ...) of length zero unreachable.
    return Uint8View{lh.data, lh.size} == Uint8View{rh.data, rh.size};
}

bool vpn_endpoint_equals(const VpnEndpoint *lh, const VpnEndpoint *rh) {
    return SocketAddress(lh->address) == SocketAddress(rh->address)
            && ((lh->name == nullptr && rh->name == lh->name) || 0 == strcmp(lh->name, rh->name))
            && ((lh->remote_id == nullptr && rh->remote_id == nullptr) || 0 == strcmp(lh->remote_id, rh->remote_id))
            && array_of_equals(lh->tls_client_random, rh->tls_client_random)
            && array_of_equals(lh->tls_client_random_mask, rh->tls_client_random_mask)
            && array_of_equals(lh->tls_client_random_auth_key, rh->tls_client_random_auth_key);
}

void vpn_relay_destroy(VpnRelay *relay) {
    if (relay == nullptr) {
        return;
    }
    free(relay->additional_data.data);
    relay->additional_data.data = nullptr;
    relay->additional_data.size = 0;
    free(relay->tls_client_random.data);
    relay->tls_client_random.data = nullptr;
    relay->tls_client_random.size = 0;
    free(relay->tls_client_random_mask.data);
    relay->tls_client_random_mask.data = nullptr;
    relay->tls_client_random_mask.size = 0;
    if (relay->tls_client_random_auth_key.data != nullptr) {
        // The auth key is a secret credential used for derivation, cleanse it before freeing
        OPENSSL_cleanse(relay->tls_client_random_auth_key.data, relay->tls_client_random_auth_key.size);
        free(relay->tls_client_random_auth_key.data);
        relay->tls_client_random_auth_key.data = nullptr;
        relay->tls_client_random_auth_key.size = 0;
    }
    std::memset(&relay->address, 0, sizeof(relay->address));
}

using AutoVpnRelay = AutoPod<VpnRelay, vpn_relay_destroy>;

AutoVpnRelay vpn_relay_clone(const VpnRelay *src) {
    AutoVpnRelay dst;
    std::memcpy(&dst.get()->address, &src->address, sizeof(SocketAddressStorage));
    array_of_copy(dst->additional_data, src->additional_data);
    array_of_copy(dst->tls_client_random, src->tls_client_random);
    array_of_copy(dst->tls_client_random_mask, src->tls_client_random_mask);
    array_of_copy(dst->tls_client_random_auth_key, src->tls_client_random_auth_key);
    dst->tls_profile = src->tls_profile;

    return dst;
}

AutoVpnLocation vpn_location_clone(const VpnLocation *src) {
    AutoVpnLocation dst;
    std::memcpy(dst.get(), src, sizeof(*src));
    dst->id = safe_strdup(src->id);

    // Clone endpoints
    dst->endpoints = {};
    static_assert(std::is_trivial_v<VpnEndpoint>);
    dst->endpoints.data = (VpnEndpoint *) malloc(src->endpoints.size * sizeof(VpnEndpoint));
    for (size_t i = 0; i < src->endpoints.size; ++i) {
        AutoVpnEndpoint e = vpn_endpoint_clone(&src->endpoints.data[i]);
        std::memcpy(&dst->endpoints.data[dst->endpoints.size++], e.get(), sizeof(*e.get()));
        e.release();
    }

    // Clone relays
    dst->relays = {};
    dst->relays.data = (VpnRelay *) malloc(src->relays.size * sizeof(VpnRelay));
    dst->relays.size = src->relays.size;
    for (size_t i = 0; i < src->relays.size; ++i) {
        AutoVpnRelay r = vpn_relay_clone(&src->relays.data[i]);
        std::memcpy(&dst->relays.data[i], r.get(), sizeof(VpnRelay));
        r.release();
    }

    return dst;
}

void vpn_endpoints_destroy(VpnEndpoints *endpoints) {
    if (endpoints == nullptr) {
        return;
    }

    for (size_t i = 0; i < endpoints->size; ++i) {
        vpn_endpoint_destroy(&endpoints->data[i]);
    }
    free(endpoints->data);
    std::memset(endpoints, 0, sizeof(*endpoints));
}

void vpn_relays_destroy(VpnRelays *relays) {
    if (relays == nullptr) {
        return;
    }
    for (size_t i = 0; i < relays->size; ++i) {
        vpn_relay_destroy(&relays->data[i]);
    }
    free(relays->data);
    std::memset(relays, 0, sizeof(*relays));
}

void vpn_location_destroy(VpnLocation *location) {
    if (location == nullptr) {
        return;
    }

    free((char *) location->id);
    vpn_endpoints_destroy(&location->endpoints);
    vpn_relays_destroy(&location->relays);

    std::memset(location, 0, sizeof(*location));
}
// NOLINTEND(cppcoreguidelines-no-malloc,hicpp-no-malloc)

#ifdef __MACH__
std::vector<uint32_t> collect_operable_network_interfaces() {
    std::unordered_set<uint32_t> ifs;
    ifaddrs *addrs = nullptr;
    getifaddrs(&addrs);
    for (ifaddrs *it = addrs; it; it = it->ifa_next) {
        if (!(it->ifa_flags & IFF_UP)) {
            continue;
        }
        if (std::string_view name = safe_to_string_view(it->ifa_name); name.empty() || name.starts_with("lo")
                || name.starts_with("utun") || name.starts_with("tun") || name.starts_with("ipsec")) {
            continue;
        }
        if (it->ifa_addr == nullptr || (it->ifa_addr->sa_family != AF_INET && it->ifa_addr->sa_family != AF_INET6)) {
            continue;
        }
        if (it->ifa_addr->sa_family == AF_INET6) {
            uint16_t first_group = ntohs(((uint16_t *) &((sockaddr_in6 *) it->ifa_addr)->sin6_addr)[0]);
            // Skip interfaces without unicast and ULA addresses:
            // 2000::/3 Global unicast
            // fc00::/7 ULA
            if ((first_group & ~(uint16_t(~0) >> 3)) != 0x2000 && (first_group & ~(uint16_t(~0) >> 7)) != 0xfc00) {
                continue;
            }
        }
        uint32_t ifindex = if_nametoindex(it->ifa_name);
        ifs.insert(ifindex);
    }
    freeifaddrs(addrs);
    return {ifs.begin(), ifs.end()};
}
#endif // ifdef __MACH__

#ifndef IN6_IS_ADDR_UNIQUE_LOCAL
static bool IN6_IS_ADDR_UNIQUE_LOCAL(const in6_addr *address) {
    // NOLINTNEXTLINE(cppcoreguidelines-avoid-magic-numbers,readability-magic-numbers)
    return (address->s6_addr[0] & 0xfe) == 0xfc;
}
#endif

int ipv6_source_preference(const in6_addr &address, const in6_addr &peer) {
    if (IN6_IS_ADDR_UNSPECIFIED(&address) || IN6_IS_ADDR_LOOPBACK(&address) || IN6_IS_ADDR_MULTICAST(&address)) {
        return -1;
    }
    if (IN6_IS_ADDR_LINKLOCAL(&address)) {
        return IN6_IS_ADDR_LINKLOCAL(&peer) ? 4 : -1;
    }
    if (IN6_IS_ADDR_LINKLOCAL(&peer)) {
        // Routers never forward fe80::/10, so a routed address is only a
        // fallback and is not expected to work for a link-local destination.
        return 1;
    }
    if (IN6_IS_ADDR_SITELOCAL(&address)) {
        return 2;
    }
    // A globally routable address wins over a unique local one: RFC 6724 gives
    // ::/0 precedence 40 and fc00::/7 precedence 3.
    return IN6_IS_ADDR_UNIQUE_LOCAL(&address) ? 3 : 4;
}

#ifndef _WIN32
int ipv6_source_candidate_preference(unsigned int interface_flags, const in6_addr &address, const in6_addr &peer) {
    if (0 == (interface_flags & IFF_UP)) {
        return -1;
    }
    return ipv6_source_preference(address, peer);
}
#endif

// A socket bound to a device with `SO_BINDTODEVICE` can still get a source
// address that belongs to another interface, when that device has no address of
// a scope that suits the peer. The tunnel's address is such an address, so the
// library's own connections (to the endpoint, to DNS servers) left the physical
// interface with the tunnel's address as the source and did not work.
// Windows binds a source address itself, Apple restricts the interface with
// `IPV6_BOUND_IF`, and Android protects the socket with `VpnService.protect`,
// so the function is a no-op there.
bool bind_ipv6_source_address(evutil_socket_t fd, const sockaddr *peer) {
#if defined(__linux__) && !defined(__ANDROID__)
    if (peer == nullptr || peer->sa_family != AF_INET6) {
        return true;
    }

    // Keep the source address that the application has already chosen.
    sockaddr_storage bound{};
    socklen_t bound_len = static_cast<socklen_t>(sizeof(bound));
    if (0 == getsockname(fd, (sockaddr *) &bound, &bound_len) && bound.ss_family == AF_INET6
            && !IN6_IS_ADDR_UNSPECIFIED(&((const sockaddr_in6 *) &bound)->sin6_addr)) {
        return true;
    }

    if (!vpn_network_manager_get_tunnel_active()) {
        return true;
    }

    const uint32_t if_index = vpn_network_manager_get_outbound_interface();
    if (0 == if_index) {
        // The physical interface is not known yet; keep the system choice.
        return true;
    }

    ifaddrs *addrs = nullptr;
    if (0 != getifaddrs(&addrs)) {
        warnlog(g_logger, "getifaddrs() failed: {}", strerror(errno));
        return true;
    }

    const auto *peer_address = &((const sockaddr_in6 *) peer)->sin6_addr;
    int best_preference = -1;
    sockaddr_in6 best{};
    for (ifaddrs *it = addrs; it != nullptr; it = it->ifa_next) {
        if (it->ifa_addr == nullptr || it->ifa_addr->sa_family != AF_INET6) {
            continue;
        }
        if (if_nametoindex(it->ifa_name) != if_index) {
            continue;
        }
        const auto *candidate = (const sockaddr_in6 *) it->ifa_addr;
        int preference = ipv6_source_candidate_preference(it->ifa_flags, candidate->sin6_addr, *peer_address);
        if (preference > best_preference) {
            best_preference = preference;
            best = *candidate;
        }
    }
    freeifaddrs(addrs);

    if (best_preference < 0) {
        dbglog(g_logger, "No usable IPv6 source address on the interface with index {}", if_index);
        return false;
    }

    best.sin6_port = 0;
    if (IN6_IS_ADDR_LINKLOCAL(&best.sin6_addr)) {
        best.sin6_scope_id = if_index;
    }
    if (0 != bind(fd, (const sockaddr *) &best, static_cast<socklen_t>(sizeof(best)))) {
        warnlog(g_logger, "Failed to bind the source address: {} ({})", strerror(errno), errno);
        return false;
    }
    return true;
#else
    (void) fd;
    (void) peer;
    return true;
#endif
}

#ifdef _WIN32

static std::unordered_map<std::string, std::string> load_doh_well_known_servers() {
    constexpr const char *DOH_WELL_KNOWN_SERVERS_PATH =
            R"(SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers)";
    constexpr const char *DOH_SERVER_TEMPLATE_VALUE_NAME = "Template";
    // https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-element-size-limits
    constexpr size_t MAX_KEY_LENGTH = 255;
    // https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-element-size-limits
    constexpr size_t MAX_VALUE_NAME = 16383;

    HKEY key{};
    DWORD ret = RegOpenKeyExA(HKEY_LOCAL_MACHINE, DOH_WELL_KNOWN_SERVERS_PATH, 0, KEY_ENUMERATE_SUB_KEYS, &key);
    if (ret != ERROR_SUCCESS) {
        warnlog(g_logger, "RegOpenKeyEx({}): {} ({})", DOH_WELL_KNOWN_SERVERS_PATH, sys::strerror(ret), ret);
        return {};
    }

    std::unordered_map<std::string, std::string> result;
    for (DWORD index = 0;; ++index) {
        char name[MAX_KEY_LENGTH];
        DWORD name_len = std::size(name);
        ret = RegEnumKeyExA(key, index, name, &name_len, nullptr, nullptr, nullptr, nullptr);
        if (ret == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (ret != ERROR_SUCCESS) {
            warnlog(g_logger, "RegEnumKeyEx(): {} ({})", sys::strerror(ret), ret);
            break;
        }

        std::string subkey_path = AG_FMT("{}\\{}", DOH_WELL_KNOWN_SERVERS_PATH, std::string_view{name, name_len});
        HKEY subkey{};
        ret = RegOpenKeyExA(HKEY_LOCAL_MACHINE, subkey_path.c_str(), 0, KEY_QUERY_VALUE, &subkey);
        if (ret != ERROR_SUCCESS) {
            warnlog(g_logger, "RegOpenKeyEx({}): {} ({})", subkey_path, sys::strerror(ret), ret);
            continue;
        }

        DWORD value_type = 0;
        uint8_t data[MAX_VALUE_NAME];
        DWORD data_len = std::size(data);
        ret = RegQueryValueExA(subkey, DOH_SERVER_TEMPLATE_VALUE_NAME, nullptr, &value_type, data, &data_len);
        if (ret != ERROR_SUCCESS) {
            warnlog(g_logger, "RegQueryValueExA(): {} ({})", sys::strerror(ret), ret);
            goto continue_loop;
        }
        if (value_type != REG_SZ) {
            dbglog(g_logger, "Skipping value of unexpected type: name={}, type={} (expected={}), data={}",
                    std::string_view{name, name_len}, value_type, REG_SZ, encode_to_hex({data, data_len}));
            goto continue_loop;
        }

        result.emplace(std::piecewise_construct, std::forward_as_tuple(name, name_len),
                std::forward_as_tuple((char *) data, data_len - 1));

    continue_loop:
        RegCloseKey(subkey);
    }

    RegCloseKey(key);

    dbglog(g_logger, "Found well-known servers: {}", result);
    return result;
}

static std::optional<SystemDnsServers> retrieve_interface_dns_servers_with_doh(const GUID &guid, int ip_family) {
    if (GetInterfaceDnsSettings_func == nullptr || FreeInterfaceDnsSettings_func == nullptr) {
        return std::nullopt;
    }

    DNS_INTERFACE_SETTINGS3 settings = {
            .Version = DNS_INTERFACE_SETTINGS_VERSION3,
            .Flags = (ip_family == AF_INET) ? ULONG64(0) : DNS_SETTING_IPV6,
    };
    DWORD ret = GetInterfaceDnsSettings_func(guid, (DNS_INTERFACE_SETTINGS *) &settings);
    if (ret != ERROR_SUCCESS) {
        warnlog(g_logger, "GetInterfaceDnsSettings(): {} ({})", sys::strerror(ret), ret);
        return std::nullopt;
    }

    std::string server_list = utils::from_wstring((settings.NameServer != nullptr) ? settings.NameServer : L"");
    std::vector<std::string_view> server_views = utils::split_by_any_of(server_list, " ,");
    assert(server_views.size() >= settings.cServerProperties);

    SystemDnsServers servers;
    servers.main.reserve(server_views.size());
    std::transform(server_views.begin(), server_views.end(), std::back_inserter(servers.main),
            [](std::string_view s) -> SystemDnsServer {
                return {
                        .address = std::string{s},
                };
            });

    std::vector<std::pair<size_t, std::string>> resolved_hosts;
    resolved_hosts.reserve(settings.cServerProperties);
    for (ULONG i = 0; i < settings.cServerProperties; ++i) {
        const DNS_SERVER_PROPERTY *server_property = &settings.ServerProperties[i];
        switch (server_property->Type) {
        case DnsServerDohProperty: {
            const DNS_DOH_SERVER_SETTINGS *doh_settings = server_property->Property.DohSettings;
            SystemDnsServer &server = servers.main.at(server_property->ServerIndex);
            if (doh_settings->Flags & DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO) {
                static const std::unordered_map<std::string, std::string> WELL_KNOWN_DOH_SERVERS =
                        load_doh_well_known_servers();

                auto it = WELL_KNOWN_DOH_SERVERS.find(server.address);
                if (it != WELL_KNOWN_DOH_SERVERS.end()) {
                    resolved_hosts.emplace_back(std::piecewise_construct,
                            std::forward_as_tuple(server_property->ServerIndex),
                            std::forward_as_tuple(std::exchange(server.address, it->second)));
                } else {
                    warnlog(g_logger, "Found non-well-known server without template: {}", server.address);
                }
            } else if (doh_settings->Flags & DNS_DOH_SERVER_SETTINGS_ENABLE) {
                resolved_hosts.emplace_back(std::piecewise_construct,
                        std::forward_as_tuple(server_property->ServerIndex),
                        std::forward_as_tuple(
                                std::exchange(server.address, utils::from_wstring(doh_settings->Template))));
            }
            if (doh_settings->Flags & DNS_DOH_SERVER_SETTINGS_FALLBACK_TO_UDP) {
                servers.fallback.emplace_back(resolved_hosts.at(resolved_hosts.size() - 1).second);
            }
            break;
        }
        default:
            warnlog(g_logger, "Server has unexpected property type, assuming it's plain UDP: type={}, server={}",
                    magic_enum::enum_name(server_property->Type),
                    servers.main.at(server_property->ServerIndex).address);
            break;
        }
    }

    FreeInterfaceDnsSettings_func((DNS_INTERFACE_SETTINGS *) &settings);

    for (auto &[idx, resolved_host] : resolved_hosts) {
        if (!(servers.main.at(idx).resolved_host = SocketAddress(resolved_host, 0))->valid()) {
            warnlog(g_logger, "Skipping server due to resolved address is malformed: url={}, resolved={}",
                    servers.main.at(idx).address, resolved_host);
            continue;
        }
    }

    std::erase_if(servers.main, [](const SystemDnsServer &s) {
        return s.resolved_host.has_value() && !s.resolved_host->valid();
    });

    return servers;
}

Result<SystemDnsServers, RetrieveInterfaceDnsError> retrieve_interface_dns_servers(uint32_t if_index) {
    constexpr ULONG FLAGS =
            GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;

    ULONG buffer_size = 0;
    DWORD ret = GetAdaptersAddresses(AF_UNSPEC, FLAGS, nullptr, nullptr, &buffer_size);
    if (ret != ERROR_BUFFER_OVERFLOW) {
        return make_error(RetrieveInterfaceDnsError::AE_ADAPTERS_ADDRESSES, AG_FMT("{} ({})", sys::strerror(ret), ret));
    }

    std::vector<uint8_t> buffer(buffer_size);
    ret = GetAdaptersAddresses(AF_UNSPEC, FLAGS, nullptr, (IP_ADAPTER_ADDRESSES *) buffer.data(), &buffer_size);
    if (ret != NO_ERROR) {
        return make_error(RetrieveInterfaceDnsError::AE_ADAPTERS_ADDRESSES, AG_FMT("{} ({})", sys::strerror(ret), ret));
    }

    const IP_ADAPTER_ADDRESSES *adapter = nullptr;
    for (const auto *i = (IP_ADAPTER_ADDRESSES *) buffer.data(); i != nullptr; i = i->Next) {
        if (i->IfIndex == if_index) {
            adapter = i;
            break;
        }
    }

    if (adapter == nullptr) {
        return make_error(RetrieveInterfaceDnsError::AE_IF_NOT_FOUND);
    }

    GUID guid;
    ret = ConvertInterfaceLuidToGuid(&adapter->Luid, &guid);
    if (ret != ERROR_SUCCESS) {
        return make_error(RetrieveInterfaceDnsError::AE_LUID_TO_GUID, AG_FMT("{} ({})", sys::strerror(ret), ret));
    }

    SystemDnsServers servers;
    static const bool IS_WINDOWS_11_OR_GREATER = sys::is_windows_11_or_greater();
    if (IS_WINDOWS_11_OR_GREATER) {
        for (int family : {AF_INET, AF_INET6}) {
            if ((family == AF_INET && !adapter->Ipv4Enabled) || (family == AF_INET6 && !adapter->Ipv6Enabled)) {
                continue;
            }

            std::optional r = retrieve_interface_dns_servers_with_doh(guid, family);
            if (!r.has_value()) {
                continue;
            }

            SystemDnsServers &s = r.value();
            servers.main.insert(
                    servers.main.end(), std::make_move_iterator(s.main.begin()), std::make_move_iterator(s.main.end()));
            servers.fallback.insert(servers.fallback.end(), std::make_move_iterator(s.fallback.begin()),
                    std::make_move_iterator(s.fallback.end()));
        }
    }

    if (!servers.main.empty()) {
        return servers;
    }
    assert(servers.fallback.empty());
    servers.fallback.clear();

    // `GetInterfaceDnsSettings` does not return automatically configured (via DHCP) servers,
    // so empty servers at this point mean that the found `IP_ADAPTER_ADDRESSES` contains them
    for (const IP_ADAPTER_DNS_SERVER_ADDRESS *i = adapter->FirstDnsServerAddress; i != nullptr; i = i->Next) {
        servers.main.emplace_back(SystemDnsServer{
                .address = SocketAddress(i->Address.lpSockaddr).host_str(),
        });
    }

    return servers;
}

uint32_t vpn_win_detect_active_if() {
    return utils::win_detect_active_if();
}

#endif // #ifdef _WIN32

bool is_private_or_linklocal_ipv4_address(const in_addr *ip_ptr) {
    const uint32_t ip_int = ntohl(ip_ptr->s_addr);
    return ((ip_int & 0xFF000000) == 0x0A000000)      // 10.0.0.0/8
            || ((ip_int & 0xFFFF0000) == 0xA9FE0000)  // 169.254.0.0/12
            || ((ip_int & 0xFFF00000) == 0xAC100000)  // 172.16.0.0/12
            || ((ip_int & 0xFFFF0000) == 0xC0A80000); // 192.168.0.0/16
}

static constexpr auto SESSION_LIFETIME = std::chrono::hours(24);

static bool check_session_timings(SSL_SESSION *session) {
#ifdef OPENSSL_IS_BORINGSSL
    auto session_created = std::chrono::seconds(SSL_SESSION_get_time(session));
#else
    // BoringSSL does not provide SSL_SESSION_get_time_ex.
    auto session_created = std::chrono::seconds(SSL_SESSION_get_time_ex(session));
#endif
    auto now = std::chrono::system_clock::now().time_since_epoch();
    auto session_timeout = std::chrono::seconds(SSL_SESSION_get_timeout(session));
    if (now > session_created + SESSION_LIFETIME) {
        return false;
    }
    return now < session_created + session_timeout;
}

/**
 * Helper class that allows to store
 * multiple SSL sessions as a single unit.
 */
class SessionAccumulator {
private:
    size_t m_max_size;
    mutable std::list<DeclPtr<SSL_SESSION, &SSL_SESSION_free>> m_list;
    static constexpr auto DEFAULT_MAX_SIZE = 9;

public:
    explicit SessionAccumulator(size_t max_size = DEFAULT_MAX_SIZE)
            : m_max_size(max_size) {
    }
    void insert(DeclPtr<SSL_SESSION, &SSL_SESSION_free> session) const {
        if (m_list.size() >= m_max_size && !m_list.empty()) {
            m_list.pop_back();
        }
        m_list.emplace_front(std::move(session));
    }
    DeclPtr<SSL_SESSION, &SSL_SESSION_free> pop() const {
        while (!m_list.empty()) {
            auto session = std::move(m_list.front());
            m_list.pop_front();
            if (session && check_session_timings(session.get())) {
                return session;
            }
        }
        return nullptr;
    }
    const auto &list() const {
        return m_list;
    }
    size_t size() const {
        return m_list.size();
    }
};

static std::mutex g_session_cache_mutex;
static LruCache<std::string, SessionAccumulator> g_session_cache;

static std::string session_cache_key(std::string_view sni, bool quic) {
    uint8_t sni_hash[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char *) sni.data(), sni.length(), sni_hash);

    std::string key;
    key.reserve(SHA256_DIGEST_LENGTH * 2 + 1);

    static constexpr char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i != sizeof(sni_hash); i++) {
        key += hex[sni_hash[i] >> 4];
        key += hex[sni_hash[i] & 0x0f];
    }

    key += quic ? "Q" : "T";

    return key;
}

static int cache_session(SSL *ssl, SSL_SESSION *session, bool quic) {
    std::lock_guard l{g_session_cache_mutex};
    if (const char *hostname = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name)) {
        auto key = session_cache_key(hostname, quic);
        if (auto accum = g_session_cache.get(key)) {
            accum->insert(DeclPtr<SSL_SESSION, &SSL_SESSION_free>{session});
            dbglog(g_logger, "{} sessions remaining for SNI: {}, QUIC: {}", accum->list().size(), hostname, quic);
        } else {
            SessionAccumulator session_accum;
            session_accum.insert(DeclPtr<SSL_SESSION, &SSL_SESSION_free>{session});
            dbglog(g_logger, "{} sessions remaining for SNI: {}, QUIC: {}", session_accum.list().size(), hostname,
                    quic);
            g_session_cache.insert(key, std::move(session_accum));
        }
        return 1;
    }
    return 0;
}

static int cache_session_quic_cb(SSL *ssl, SSL_SESSION *session) {
    return cache_session(ssl, session, /*quic*/ true);
}

static int cache_session_tcp_cb(SSL *ssl, SSL_SESSION *session) {
    return cache_session(ssl, session, /*quic*/ false);
}

static DeclPtr<SSL_SESSION, &SSL_SESSION_free> pop_session_from_cache(const std::string &sni, bool quic) {
    auto key = session_cache_key(sni, quic);
    std::lock_guard l{g_session_cache_mutex};
    if (auto it = g_session_cache.get(key)) {
        auto session = it->pop();
        dbglog(g_logger, "{} sessions remaining for SNI: {}, QUIC: {}", it->list().size(), sni, quic);
        if (it->size() == 0) {
            g_session_cache.erase(key);
        }
        return session;
    }
    return nullptr;
}

class SessionStorage {
public:
    explicit SessionStorage(std::filesystem::path path)
            : m_dir(std::move(path)) {
    }
    void load_ssl_cache() {
        if (!exists(m_dir)) {
            warnlog(g_logger,
                    "SSL sessions won't be loaded and stored on disk because provided path doesn't exists: {}",
                    m_dir.string());
            return;
        }
        std::lock_guard l{g_session_cache_mutex};
        std::map<size_t, std::pair<std::string, std::map<size_t, DeclPtr<SSL_SESSION, &SSL_SESSION_free>>>>
                sorted_cache;
        std::set<std::filesystem::path> files_to_remove;
        size_t sessions_counter = 0;

        for (const auto &entry : std::filesystem::directory_iterator(m_dir)) {
            auto filename = entry.path().filename().string();
            auto parsed_filename = parse_filename(filename);
            if (!parsed_filename) {
                continue;
            }
            files_to_remove.emplace(entry.path());
            auto session = read_session(entry.path());
            if (session && check_session_timings(session.get())) {
                sessions_counter++;
                auto entry = sorted_cache.find(parsed_filename->index);
                if (entry == sorted_cache.end()) {
                    entry = sorted_cache
                                    .insert(std::pair{parsed_filename->index,
                                            std::pair{parsed_filename->key,
                                                    std::map<size_t, DeclPtr<SSL_SESSION, &SSL_SESSION_free>>{}}})
                                    .first;
                    entry->second.first = parsed_filename->key;
                }
                entry->second.second.insert({parsed_filename->session_index, std::move(session)});
            }
        }
        dbglog(g_logger, "Loaded {} SSL sessions for {} domains from disk cache", sessions_counter,
                sorted_cache.size());
        for (const auto &file : files_to_remove) {
            std::error_code ec;
            std::filesystem::remove(file, ec);
        }
        // Reversly build cache so last inserted session will become MRU
        for (auto itr = sorted_cache.rbegin(); itr != sorted_cache.rend(); itr++) {
            auto &[cache_key, sessions] = itr->second;
            SessionAccumulator session_accum;
            for (auto s_itr = sessions.rbegin(); s_itr != sessions.rend(); s_itr++) {
                session_accum.insert(std::move(s_itr->second));
            }
            g_session_cache.insert(cache_key, std::move(session_accum));
        }
    }

    void save_ssl_cache() {
        if (!exists(m_dir)) {
            return;
        }
        std::lock_guard l{g_session_cache_mutex};
        size_t sessions_counter = 0;
        size_t key_index = 0;
        g_session_cache.iterate_values([&](const std::string &cache_key, const SessionAccumulator &accum) {
            size_t session_index = 0;
            for (const auto &session : accum.list()) {
                if (session && check_session_timings(session.get())) {
                    auto key = std::string(FILE_PREFIX) + std::to_string(key_index) + INDEX_DELIMETER
                            + std::to_string(session_index) + INDEX_DELIMETER + cache_key;
                    write_session(m_dir / key, session.get());
                    session_index++;
                }
            }
            key_index++;
            sessions_counter += session_index;
            return true;
        });
        dbglog(g_logger, "Cached {} SSL sessions on disk", sessions_counter);
    }

private:
    static constexpr std::string_view FILE_PREFIX = "cache_";
    static constexpr char INDEX_DELIMETER = '_';

    struct FileNameEntry {
        size_t index;
        size_t session_index;
        std::string_view key;
    };
    std::optional<FileNameEntry> parse_filename(std::string_view filename) {
        if (!filename.starts_with(FILE_PREFIX)) {
            return std::nullopt;
        }
        filename.remove_prefix(FILE_PREFIX.size());
        auto index_str = filename.substr(0, filename.find_first_of(INDEX_DELIMETER));
        size_t index = 0;
        auto ec = std::from_chars(index_str.data(), index_str.data() + index_str.size(), index).ec;
        if (ec != std::errc()) {
            return std::nullopt;
        }
        filename.remove_prefix(index_str.size() + 1);
        auto session_index_str = filename.substr(0, filename.find_first_of(INDEX_DELIMETER));
        size_t session_index = 0;
        ec = std::from_chars(
                session_index_str.data(), session_index_str.data() + session_index_str.size(), session_index)
                     .ec;
        if (ec != std::errc()) {
            return std::nullopt;
        }
        auto hash = filename.substr(session_index_str.size() + 1);
        return FileNameEntry{index, session_index, hash};
    }

    DeclPtr<SSL_SESSION, &SSL_SESSION_free> read_session(const std::filesystem::path &path) {
        if (!exists(path)) {
            return nullptr;
        }
        auto path_str = path.string();
        ag::UniquePtr<FILE, &fclose> f(fopen(path_str.c_str(), "r"));
        if (!f) {
            return nullptr;
        }
        SSL_SESSION *session = nullptr;
        if (PEM_read_SSL_SESSION(f.get(), &session, nullptr, nullptr)) {
            return DeclPtr<SSL_SESSION, &SSL_SESSION_free>{session};
        }
        return nullptr;
    }
    void write_session(const std::filesystem::path &path, SSL_SESSION *session) {
        auto path_str = path.string();
        ag::UniquePtr<FILE, &fclose> f(fopen(path_str.c_str(), "w"));
        if (!f) {
            return;
        }
        if (!PEM_write_SSL_SESSION(f.get(), session)) {
            remove(path);
        }
    }

    std::filesystem::path m_dir;
};

void dump_session_cache(const std::string &path) {
    SessionStorage(path).save_ssl_cache();
}

void load_session_cache(const std::string &path) {
    SessionStorage(path).load_ssl_cache();
}

/* Converts group NID in library-independent way */
std::string kex_group_name_by_nid(int kex_group_nid) {
    switch (kex_group_nid) {
    case NID_secp224r1:
        return "P-224";
    case NID_X9_62_prime256v1:
        return "P-256";
    case NID_secp384r1:
        return "P-384";
    case NID_secp521r1:
        return "P-521";
    case NID_X25519:
        return "X25519";
#ifdef NID_X25519MLKEM768
    case NID_X25519MLKEM768:
        return "X25519MLKEM768";
#endif
    default:
        return AG_FMT("Unknown {:04x}", kex_group_nid);
    }
}

// `VpnTlsProfile` mirrors `ag::tls::TlsClientProfile` member for member and in the same order, so
// that the two enums can be read side by side in `to_tls_client_profile()`. These assertions make
// an out-of-order or one-sided addition fail the build instead of silently renumbering the C enum,
// which external consumers compile against.
static_assert(static_cast<int>(VPN_TLS_PROFILE_CHROME) == static_cast<int>(ag::tls::TlsClientProfile::CHROME));
static_assert(
        static_cast<int>(VPN_TLS_PROFILE_CHROME_CANARY) == static_cast<int>(ag::tls::TlsClientProfile::CHROME_CANARY));
static_assert(static_cast<int>(VPN_TLS_PROFILE_SAFARI) == static_cast<int>(ag::tls::TlsClientProfile::SAFARI));
static_assert(static_cast<int>(VPN_TLS_PROFILE_FIREFOX) == static_cast<int>(ag::tls::TlsClientProfile::FIREFOX));
static_assert(static_cast<int>(VPN_TLS_PROFILE_OKHTTP) == static_cast<int>(ag::tls::TlsClientProfile::OKHTTP));
static_assert(static_cast<int>(VPN_TLS_PROFILE_OPENSSL_DEFAULT)
        == static_cast<int>(ag::tls::TlsClientProfile::OPENSSL_DEFAULT));
static_assert(static_cast<int>(VPN_TLS_PROFILE_BORINGSSL_DEFAULT)
        == static_cast<int>(ag::tls::TlsClientProfile::BORINGSSL_DEFAULT));

ag::tls::TlsClientProfile to_tls_client_profile(VpnTlsProfile profile) {
    switch (profile) {
    case VPN_TLS_PROFILE_CHROME_CANARY:
        return ag::tls::TlsClientProfile::CHROME_CANARY;
    case VPN_TLS_PROFILE_SAFARI:
        return ag::tls::TlsClientProfile::SAFARI;
    case VPN_TLS_PROFILE_FIREFOX:
        return ag::tls::TlsClientProfile::FIREFOX;
    case VPN_TLS_PROFILE_OKHTTP:
        return ag::tls::TlsClientProfile::OKHTTP;
    case VPN_TLS_PROFILE_OPENSSL_DEFAULT:
        return ag::tls::TlsClientProfile::OPENSSL_DEFAULT;
    case VPN_TLS_PROFILE_BORINGSSL_DEFAULT:
        return ag::tls::TlsClientProfile::BORINGSSL_DEFAULT;
    case VPN_TLS_PROFILE_CHROME:
        break;
    }
    return ag::tls::TlsClientProfile::CHROME;
}

// Return the ex_data index that holds the TLS ClientHello profile of an SSL object.
static int tls_client_profile_ex_index() {
    static const int INDEX = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return INDEX;
}

// Return a pointer to static storage that holds the profile, to keep in the SSL ex_data,
// which stores a pointer and does not own it.
static void *tls_client_profile_ex_data(ag::tls::TlsClientProfile profile) {
    static auto profiles = magic_enum::enum_values<ag::tls::TlsClientProfile>();
    std::optional<size_t> index = magic_enum::enum_index(profile);
    return index.has_value() ? &profiles[*index] : nullptr;
}

std::string_view ssl_get_tls_client_profile_name(const SSL *ssl) {
    const auto *profile = static_cast<const ag::tls::TlsClientProfile *>(
            (ssl != nullptr) ? SSL_get_ex_data(ssl, tls_client_profile_ex_index()) : nullptr);
    return (profile != nullptr) ? magic_enum::enum_name(*profile) : "unknown";
}

std::variant<SslPtr, std::string> make_ssl(int (*verification_callback)(X509_STORE_CTX *, void *), void *arg,
        U8View alpn_protos, const char *sni, MakeSslProtocolType type, U8View endpoint_data, U8View tls_client_random,
        U8View tls_client_random_mask, U8View tls_client_random_auth_key, ag::tls::TlsClientProfile profile) {
    bool quic = type == MSPT_NGTCP2;

    // Session resumption persistence stays in the client;
    // the shared factory only needs the new-session callback and, if any, a session to resume.
    // The popped session must outlive the make_ssl() call: SSL_set_session() up-refs it.
    auto resume_session = pop_session_from_cache(sni, quic);

    // auth-key mode takes priority over the raw tls_client_random/mask: derive the full
    // 32-byte ClientRandom from the key and the SNI and feed it to the shared
    // factory as a plain custom ClientRandom. With no mask, ag::tls::make_ssl()
    // passes it through to SSL_set_custom_client_random() byte-for-byte.
    // The derived buffer must outlive the ag::tls::make_ssl() call below: the
    // factory only copies it when building the SSL object.
    U8View client_random = tls_client_random;
    U8View client_random_mask = tls_client_random_mask;
#ifdef SSL_set_custom_client_random
    std::optional<std::array<uint8_t, SSL3_RANDOM_SIZE>> derived_random;
    if (!tls_client_random_auth_key.empty()) {
        if (!tls_client_random.empty()) {
            warnlog(g_logger,
                    "Both tls_client_random and tls_client_random_auth_key are set; "
                    "auth key takes priority, tls_client_random will be ignored");
        }
        derived_random = derive_client_random_from_auth_key(tls_client_random_auth_key, sni);
        if (!derived_random.has_value()) {
            return "Failed to derive client_random from auth key";
        }
        client_random = Uint8View{derived_random->data(), derived_random->size()};
        client_random_mask = {};
    }
#else
    if (!tls_client_random_auth_key.empty()) {
        warnlog(g_logger,
                "tls_client_random_auth_key is set but SSL_set_custom_client_random is unavailable "
                "in this build; auth key-derived client_random authentication will not work");
    }
#endif

    ag::tls::SslInitParameters params{
            .profile = profile,
            .protocol = quic ? ag::tls::SslProtocol::NGTCP2 : ag::tls::SslProtocol::TLS,
            .alpn_protos = alpn_protos,
            .sni = sni,
            .verify_callback = verification_callback,
            .verify_arg = arg,
            .post_quantum = vpn_post_quantum_group_enabled(),
            .tls_client_random = client_random,
            .tls_client_random_mask = client_random_mask,
            .endpoint_data = endpoint_data,
            .new_session_cb = quic ? cache_session_quic_cb : cache_session_tcp_cb,
            .resume_session = resume_session.get(),
    };

    auto result = ag::tls::make_ssl(params);
    if (std::holds_alternative<std::string>(result)) {
        return std::move(std::get<std::string>(result));
    }
    SslPtr ssl{std::get<ag::tls::SslPtr>(result).release()};
    SSL_set_ex_data(ssl.get(), tls_client_profile_ex_index(), tls_client_profile_ex_data(profile));

#ifdef __mips__
    if (!SSL_set_cipher_list(ssl.get(), "CHACHA20")
            || !SSL_set_ciphersuites(ssl.get(), "TLS_CHACHA20_POLY1305_SHA256")) {
        return "Failed to set CHACHA20 cipher";
    }
#endif

    return ssl;
}
// NOLINTEND(cppcoreguidelines-avoid-magic-numbers,readability-magic-numbers)

} // namespace ag