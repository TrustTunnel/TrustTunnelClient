#include <gtest/gtest.h>

#ifndef _WIN32
#include <net/if.h>
#endif

#include <cstdint>
#include <event2/util.h>
#include <list>
#include <string>
#include <utility>
#include <vector>

#include "common/defs.h"
#include "common/socket_address.h"
#include "net/quic_utils.h"
#include "net/utils.h"
#include "vpn/utils.h"

#include <magic_enum/magic_enum.hpp>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include "ja4.h"

#ifdef _WIN32

TEST(NetUtils, RetrieveSystemDnsServers) {
    WSADATA wsa_data;
    ASSERT_EQ(0, WSAStartup(MAKEWORD(2, 2), &wsa_data));

    uint32_t iface = ag::vpn_win_detect_active_if();
    ASSERT_NE(iface, 0);

    auto result = ag::retrieve_interface_dns_servers(iface);
    ASSERT_FALSE(result.has_error()) << result.error()->str();
    ASSERT_FALSE(result.value().main.empty());
    ASSERT_TRUE(ag::SocketAddress{result.value().main.front().address}.valid());
}

#endif // _WIN32

static std::vector<uint8_t> prepare_client_hello(const char *sni, ag::tls::TlsClientProfile profile, bool with_alpn);
static std::list<std::vector<uint8_t>> prepare_quic_initials_ngtcp2(const char *sni);

struct TestDatum {
    std::string sni;
    std::vector<std::string> allowed_fingerprints;
};

// Fingerprint: Chrome stable (captured November 2026), no session resumption, source: Wireshark.
static const TestDatum TEST_DATA_TCP[] = {
        {"example.org", {"t13d1517h2_8daaf6152771_cb7bf5808d99"}},
};

// Fingerprint: Chrome 135.0.7049.85 (Official Build) (arm64), source: Wireshark,
// plus the `trust_anchors` extension that the native_libs_common 8.2.0 Chrome profile also sends over QUIC.
static const TestDatum TEST_DATA_QUIC[] = {
        {"example.org", {"q13d0312h3_55b375c5d22e_178839b6cec1"}},
};

TEST(NetUtils, JA4Tcp) {
    ag::vpn_post_quantum_group_set_enabled(true);
    for (const auto &[sni, fingerprints] : TEST_DATA_TCP) {
        auto client_hello = prepare_client_hello(sni.c_str(), ag::tls::TlsClientProfile::CHROME, /*with_alpn*/ true);
        auto fingerprint = ag::ja4::compute({client_hello.data(), client_hello.size()}, /*quic*/ false);
        ASSERT_NE(fingerprints.end(), std::find(fingerprints.begin(), fingerprints.end(), fingerprint)) << fingerprint;
    }
}

// Drives make_ssl() for each configurable TLS fingerprint profile and pins the resulting JA4.
// Verifies both the NLC make_ssl migration and that the linked BoringSSL carries the
// browser-imitation patches. References captured from wreq / openssl s_client (see
// native-libs-common tls/test/make_ssl_test.cpp).
TEST(NetUtils, JA4TlsProfiles) {
    ag::vpn_post_quantum_group_set_enabled(true);
    struct Case {
        ag::tls::TlsClientProfile profile;
        const char *name;
        const char *expected;
        bool with_alpn;
    };
    const Case cases[] = {
            {ag::tls::TlsClientProfile::CHROME, "Chrome", "t13d1517h2_8daaf6152771_cb7bf5808d99", true},
            {ag::tls::TlsClientProfile::CHROME_CANARY, "Canary", "t13d1517h2_8daaf6152771_cb7bf5808d99", true},
            {ag::tls::TlsClientProfile::SAFARI, "Safari", "t13d2013h2_a09f3c656075_7f0f34a4126d", true},
            // Reference captured from Firefox 159.0.1 (November 2026).
            {ag::tls::TlsClientProfile::FIREFOX, "Firefox", "t13d1517h2_8daaf6152771_3cbfd9057e0d", true},
            {ag::tls::TlsClientProfile::OKHTTP, "OkHttp", "t13d1613h2_46e7e9700bed_eca864cca44a", true},
            // The default openssl s_client sends no ALPN, so its JA4 is measured without one.
            {ag::tls::TlsClientProfile::OPENSSL_DEFAULT, "OpenSSL", "t13d301100_1d37bd780c83_8e6e362c5eac", false},
    };
    for (const auto &c : cases) {
        auto client_hello = prepare_client_hello("example.org", c.profile, c.with_alpn);
        auto fingerprint = ag::ja4::compute({client_hello.data(), client_hello.size()}, /*quic*/ false);
        fprintf(stderr, "[JA4 %-8s] %s\n", c.name, fingerprint.c_str());
        EXPECT_EQ(c.expected, fingerprint) << c.name;
    }
}

TEST(NetUtils, ToTlsClientProfile) {
    EXPECT_EQ(ag::tls::TlsClientProfile::CHROME, ag::to_tls_client_profile(ag::VPN_TLS_PROFILE_CHROME));
    EXPECT_EQ(ag::tls::TlsClientProfile::CHROME_CANARY, ag::to_tls_client_profile(ag::VPN_TLS_PROFILE_CHROME_CANARY));
    EXPECT_EQ(ag::tls::TlsClientProfile::SAFARI, ag::to_tls_client_profile(ag::VPN_TLS_PROFILE_SAFARI));
    EXPECT_EQ(ag::tls::TlsClientProfile::FIREFOX, ag::to_tls_client_profile(ag::VPN_TLS_PROFILE_FIREFOX));
    EXPECT_EQ(ag::tls::TlsClientProfile::OKHTTP, ag::to_tls_client_profile(ag::VPN_TLS_PROFILE_OKHTTP));
    EXPECT_EQ(
            ag::tls::TlsClientProfile::OPENSSL_DEFAULT, ag::to_tls_client_profile(ag::VPN_TLS_PROFILE_OPENSSL_DEFAULT));
    EXPECT_EQ(ag::tls::TlsClientProfile::BORINGSSL_DEFAULT,
            ag::to_tls_client_profile(ag::VPN_TLS_PROFILE_BORINGSSL_DEFAULT));
}

TEST(NetUtils, RelayCloneKeepsTheTlsProfile) {
    ag::VpnRelay relay{};
    relay.tls_profile = ag::VPN_TLS_PROFILE_SAFARI;

    ag::AutoVpnRelay clone = ag::vpn_relay_clone(&relay);
    EXPECT_EQ(clone->tls_profile, ag::VPN_TLS_PROFILE_SAFARI);

    // A zero-initialized relay has the default profile.
    ag::VpnRelay empty{};
    ag::AutoVpnRelay zero = ag::vpn_relay_clone(&empty);
    EXPECT_EQ(zero->tls_profile, ag::VPN_TLS_PROFILE_CHROME);
}

TEST(NetUtils, SslGetTlsClientProfileName) {
    static constexpr uint8_t ALPN[] = {2, 'h', '2'};
    for (auto type : {ag::MSPT_TLS, ag::MSPT_NGTCP2}) {
        for (auto profile : {ag::tls::TlsClientProfile::CHROME, ag::tls::TlsClientProfile::FIREFOX,
                     ag::tls::TlsClientProfile::BORINGSSL_DEFAULT}) {
            auto r = ag::make_ssl(
                    nullptr, nullptr, {ALPN, std::size(ALPN)}, "example.org", type, {}, {}, {}, {}, profile);
            ASSERT_TRUE(std::holds_alternative<ag::SslPtr>(r)) << std::get<std::string>(r);
            EXPECT_EQ(
                    magic_enum::enum_name(profile), ag::ssl_get_tls_client_profile_name(std::get<ag::SslPtr>(r).get()));
        }
    }

    // An SSL object that make_ssl() did not create has no profile
    ag::DeclPtr<SSL_CTX, SSL_CTX_free> ctx{SSL_CTX_new(TLS_client_method())};
    ASSERT_NE(nullptr, ctx);
    ag::SslPtr ssl{SSL_new(ctx.get())};
    ASSERT_NE(nullptr, ssl);
    EXPECT_EQ("unknown", ag::ssl_get_tls_client_profile_name(ssl.get()));
    EXPECT_EQ("unknown", ag::ssl_get_tls_client_profile_name(nullptr));
}

// Capture TLS handshake bytes from BoringSSL QUIC callbacks
struct QuicCapture {
    std::vector<uint8_t> initial_data;
};

static int capture_set_read_secret(SSL *, ssl_encryption_level_t, const SSL_CIPHER *, const uint8_t *, size_t) {
    return 1;
}
static int capture_set_write_secret(SSL *, ssl_encryption_level_t, const SSL_CIPHER *, const uint8_t *, size_t) {
    return 1;
}
static int capture_add_handshake_data(SSL *ssl, ssl_encryption_level_t level, const uint8_t *data, size_t len) {
    if (level == ssl_encryption_initial) {
        auto *cap = static_cast<QuicCapture *>(SSL_get_app_data(ssl));
        if (cap) {
            cap->initial_data.insert(cap->initial_data.end(), data, data + len);
        }
    }
    return 1;
}
static int capture_flush_flight(SSL *) {
    return 1;
}
static int capture_send_alert(SSL *, ssl_encryption_level_t, uint8_t) {
    return 1;
}
static const SSL_QUIC_METHOD g_capture_quic_method = {
        .set_read_secret = capture_set_read_secret,
        .set_write_secret = capture_set_write_secret,
        .add_handshake_data = capture_add_handshake_data,
        .flush_flight = capture_flush_flight,
        .send_alert = capture_send_alert,
};

// Measures raw TLS ClientHello bytes produced by make_ssl(MSPT_NGTCP2) + PQ groups
// to diagnose why the ngtcp2 path generates a different ClientHello than Quiche.
TEST(NetUtils, JA4Ngtcp2Quic) {
    ag::vpn_post_quantum_group_set_enabled(true);
    for (const auto &[sni, fingerprints] : TEST_DATA_QUIC) {
        auto initials = prepare_quic_initials_ngtcp2(sni.c_str());
        std::vector<uint8_t> handshake;
        for (const std::vector<uint8_t> &initial : initials) {
            auto header = ag::quic_utils::parse_quic_header({initial.data(), initial.size()});
            ASSERT_TRUE(header);
            // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
            auto decrypted = ag::quic_utils::decrypt_initial({initial.data(), initial.size()}, *header);
            ASSERT_TRUE(decrypted);
            // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
            auto reassembled = ag::quic_utils::reassemble_initial_crypto_frames({decrypted->data(), decrypted->size()});
            ASSERT_TRUE(reassembled);
            // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
            handshake.insert(handshake.end(), reassembled->begin(), reassembled->end());
        }
        auto fingerprint = ag::ja4::compute({handshake.data(), handshake.size()}, /*quic*/ true);
        ASSERT_NE(fingerprints.end(), std::find(fingerprints.begin(), fingerprints.end(), fingerprint)) << fingerprint;
    }
}

TEST(NetUtils, JA4Ngtcp2ClientHelloSize) {
    ag::vpn_post_quantum_group_set_enabled(true);
    static constexpr uint8_t H3_ALPN[] = {2, 'h', '3'};
    auto r = ag::make_ssl(nullptr, nullptr, {H3_ALPN, std::size(H3_ALPN)}, "example.org", ag::MSPT_NGTCP2, {}, {}, {},
            {}, ag::tls::TlsClientProfile::CHROME);
    ASSERT_TRUE(std::holds_alternative<ag::SslPtr>(r)) << "make_ssl(MSPT_NGTCP2) failed";
    auto &ssl = std::get<ag::SslPtr>(r);

    QuicCapture capture;
    SSL_set_app_data(ssl.get(), &capture);
    ASSERT_EQ(1, SSL_set_quic_method(ssl.get(), &g_capture_quic_method));
    // Minimal transport params so BoringSSL includes quic_transport_params extension
    static constexpr uint8_t kDummyParams[] = {0x00};
    ASSERT_EQ(1, SSL_set_quic_transport_params(ssl.get(), kDummyParams, sizeof(kDummyParams)));

    // Trigger ClientHello generation; returns SSL_ERROR_WANT_READ waiting for server
    SSL_do_handshake(ssl.get());

    ASSERT_FALSE(capture.initial_data.empty()) << "No TLS data was captured";

    auto fingerprint = ag::ja4::compute({capture.initial_data.data(), capture.initial_data.size()}, /*quic*/ true);
    // Expected to match the Chrome QUIC fingerprint, same as the JA4Ngtcp2Quic test
    EXPECT_EQ("q13d0312h3_55b375c5d22e_178839b6cec1", fingerprint) << "Ngtcp2 fingerprint mismatch";
}

std::vector<uint8_t> prepare_client_hello(const char *sni, ag::tls::TlsClientProfile profile, bool with_alpn) {
    static constexpr uint8_t HTTP2_ALPN[] = {2, 'h', '2'};
    ag::U8View alpn = with_alpn ? ag::U8View{HTTP2_ALPN, std::size(HTTP2_ALPN)} : ag::U8View{};
    auto r = ag::make_ssl(nullptr, nullptr, alpn, sni, ag::MSPT_TLS, {}, {}, {}, {}, profile);
    assert(std::holds_alternative<ag::SslPtr>(r));
    ag::SslPtr ssl = std::move(std::get<ag::SslPtr>(r));
    SSL_set0_wbio(ssl.get(), BIO_new(BIO_s_mem()));
    SSL_connect(ssl.get());
    std::vector<uint8_t> initial;
    initial.resize(UINT16_MAX);
    auto ret = BIO_read(SSL_get_wbio(ssl.get()), initial.data(), (int) initial.size());
    assert(ret > 0);
    initial.resize(ret);
    return initial;
}

// ngtcp2_crypto_conn_ref glue: allows BoringSSL QUIC callbacks to reach ngtcp2_conn
struct Ngtcp2TestCtx {
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_conn *conn = nullptr;
};

std::list<std::vector<uint8_t>> prepare_quic_initials_ngtcp2(const char *sni) {
    static constexpr uint8_t H3_ALPN[] = {2, 'h', '3'};
    auto r = ag::make_ssl(nullptr, nullptr, {H3_ALPN, std::size(H3_ALPN)}, sni, ag::MSPT_NGTCP2, {}, {}, {}, {},
            ag::tls::TlsClientProfile::CHROME);
    assert(std::holds_alternative<ag::SslPtr>(r));
    ag::SslPtr ssl = std::move(std::get<ag::SslPtr>(r));

    Ngtcp2TestCtx ctx;
    ctx.conn_ref.get_conn = [](ngtcp2_crypto_conn_ref *ref) {
        return static_cast<Ngtcp2TestCtx *>(ref->user_data)->conn;
    };
    ctx.conn_ref.user_data = &ctx;
    // ngtcp2 crypto callbacks require SSL_get_app_data to return ngtcp2_crypto_conn_ref*
    SSL_set_app_data(ssl.get(), &ctx.conn_ref);

    ngtcp2_callbacks callbacks{};
    callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
    callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.rand = [](uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *) {
        RAND_bytes(dest, (int) destlen);
    };
    callbacks.get_new_connection_id = [](ngtcp2_conn *, ngtcp2_cid *cid, uint8_t *token, size_t cidlen, void *) -> int {
        cid->datalen = cidlen;
        RAND_bytes(cid->data, (int) cidlen);
        RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN);
        return 0;
    };

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_pkt_num = 1;
    settings.initial_ts = 1;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = 256 * 1024;
    params.initial_max_stream_data_bidi_remote = 256 * 1024;
    params.initial_max_stream_data_uni = 256 * 1024;
    params.initial_max_data = 1024 * 1024;
    params.initial_max_streams_bidi = 100;
    params.initial_max_streams_uni = 3;

    ag::SocketAddress local{"0.0.0.0", 0};
    ag::SocketAddress remote{"0.0.0.0", 443};
    ngtcp2_path path{
            .local = {.addr = (sockaddr *) local.c_sockaddr(), .addrlen = local.c_socklen()},
            .remote = {.addr = (sockaddr *) remote.c_sockaddr(), .addrlen = remote.c_socklen()},
    };

    uint8_t dcid_buf[NGTCP2_MAX_CIDLEN];
    uint8_t scid_buf[NGTCP2_MAX_CIDLEN];
    RAND_bytes(dcid_buf, sizeof(dcid_buf));
    RAND_bytes(scid_buf, sizeof(scid_buf));
    ngtcp2_cid dcid;
    ngtcp2_cid scid;
    ngtcp2_cid_init(&dcid, dcid_buf, sizeof(dcid_buf));
    ngtcp2_cid_init(&scid, scid_buf, sizeof(scid_buf));

    ngtcp2_conn *conn_ptr = nullptr;
    [[maybe_unused]] int rv = ngtcp2_conn_client_new(
            &conn_ptr, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params, nullptr, &ctx);
    assert(rv == 0 && conn_ptr != nullptr);
    ag::DeclPtr<ngtcp2_conn, &ngtcp2_conn_del> conn{conn_ptr};
    ctx.conn = conn_ptr;

    ngtcp2_conn_set_tls_native_handle(conn.get(), ssl.get());

    std::list<std::vector<uint8_t>> initials;
    ngtcp2_pkt_info pi{};
    for (;;) {
        std::vector<uint8_t> &pkt = initials.emplace_back();
        pkt.resize(UINT16_MAX);
        ngtcp2_ssize ret = ngtcp2_conn_write_pkt(conn.get(), nullptr, &pi, pkt.data(), pkt.size(), settings.initial_ts);
        assert(ret >= 0);
        if (ret == 0) {
            initials.pop_back();
            break;
        }
        pkt.resize((size_t) ret);
        // Skip non-Initial long-header packets (type bits [5:4] != 0)
        if ((pkt[0] & 0x30) != 0x00) {
            initials.pop_back();
        }
    }
    return initials;
}

static in6_addr parse_ipv6(const char *text) {
    in6_addr address{};
    EXPECT_EQ(1, evutil_inet_pton(AF_INET6, text, &address)) << text;
    return address;
}

TEST(NetUtils, Ipv6SourcePreference) {
    const in6_addr global = parse_ipv6("2001:db8::1");
    const in6_addr unique_local = parse_ipv6("fd00::1");
    const in6_addr site_local = parse_ipv6("fec0::1");
    const in6_addr link_local = parse_ipv6("fe80::1");

    // A globally reachable peer prefers a globally routable source address.
    EXPECT_GT(ag::ipv6_source_preference(global, global), ag::ipv6_source_preference(unique_local, global));
    EXPECT_GT(ag::ipv6_source_preference(unique_local, global), ag::ipv6_source_preference(site_local, global));
    EXPECT_GT(ag::ipv6_source_preference(site_local, global), 0);
    EXPECT_EQ(-1, ag::ipv6_source_preference(link_local, global));

    // A link-local peer prefers a link-local source address.
    EXPECT_GT(ag::ipv6_source_preference(link_local, link_local), ag::ipv6_source_preference(global, link_local));
    EXPECT_GT(ag::ipv6_source_preference(global, link_local), 0);

    // These addresses cannot be a source address at all.
    for (const in6_addr &address : {parse_ipv6("::"), parse_ipv6("::1"), parse_ipv6("ff02::1")}) {
        EXPECT_EQ(-1, ag::ipv6_source_preference(address, global));
        EXPECT_EQ(-1, ag::ipv6_source_preference(address, link_local));
    }
}

#ifndef _WIN32
TEST(NetUtils, Ipv6SourceCandidatePreference) {
    const in6_addr global = parse_ipv6("2001:db8::1");
    const in6_addr link_local = parse_ipv6("fe80::1");

    // `getifaddrs()` reports the interface flags here. An oper-up interface has
    // IFF_RUNNING set, and it must not exclude the address: the value shares a
    // bit with IFA_F_TENTATIVE, which does not belong to this field.
    EXPECT_GT(ag::ipv6_source_candidate_preference(IFF_UP | IFF_RUNNING, global, global), 0);
    EXPECT_GT(ag::ipv6_source_candidate_preference(IFF_UP | IFF_RUNNING, link_local, link_local), 0);

    // A down interface provides no source address.
    EXPECT_EQ(-1, ag::ipv6_source_candidate_preference(IFF_RUNNING, global, global));

    // The ranking applies on top of the interface state.
    EXPECT_EQ(-1, ag::ipv6_source_candidate_preference(IFF_UP, link_local, global));
}
#endif // _WIN32
