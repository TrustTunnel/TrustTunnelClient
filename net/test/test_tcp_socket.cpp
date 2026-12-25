// Regression tests for the `on_sent_event` callback of a TLS `TcpSocket` (AG-64447).
//
// When the TLS handshake is complete, the socket wraps its plain bufferevent in an OpenSSL filter
// bufferevent. The plain (inner) bufferevent must not keep `on_sent_event`: otherwise every sent
// byte is reported twice (plaintext and ciphertext), and the inner bufferevent calls the callback
// with a deleted `TcpSocket` when it flushes pending output after `tcp_socket_destroy()`.

// Must precede openssl includes to avoid conflicts on Windows
#include "vpn/platform.h" // IWYU pragma: keep

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

#include <event2/util.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <gtest/gtest.h>

#include "common/defs.h"
#include "common/logger.h"
#include "common/socket_address.h"
#include "net/socket_manager.h"
#include "net/tcp_socket.h"
#include "vpn/event_loop.h"

using namespace ag;
using namespace std::chrono_literals;

static constexpr auto TEST_TIMEOUT = 10s;
// Small kernel socket buffers, so that most of the test data stays in the bufferevents.
static constexpr int SOCKET_BUFFER_SIZE = 16 * 1024;

static void set_int_option(evutil_socket_t fd, int name, int value) {
    setsockopt(fd, SOL_SOCKET, name, (const char *) &value, sizeof(value));
}

static int get_int_option(evutil_socket_t fd, int name) {
    int value = 0;
    ev_socklen_t len = sizeof(value);
    getsockopt(fd, SOL_SOCKET, name, (char *) &value, &len);
    return value;
}

static void set_recv_timeout(evutil_socket_t fd, std::chrono::seconds timeout) {
#ifdef _WIN32
    DWORD value = DWORD(std::chrono::milliseconds{timeout}.count());
#else
    timeval value = {.tv_sec = time_t(timeout.count()), .tv_usec = 0};
#endif
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *) &value, sizeof(value));
}

static sockaddr_in make_loopback_address(uint16_t port) {
    sockaddr_in sa = {};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    return sa;
}

// Create a listening socket bound to an arbitrary loopback port.
static evutil_socket_t tcp_listen(uint16_t *out_port) {
    evutil_socket_t fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd == EVUTIL_INVALID_SOCKET) {
        return EVUTIL_INVALID_SOCKET;
    }
    evutil_make_listen_socket_reuseable(fd);
    // An accepted socket inherits the receive buffer size of the listening socket.
    set_int_option(fd, SO_RCVBUF, SOCKET_BUFFER_SIZE);
    sockaddr_in sa = make_loopback_address(0);
    if (0 != ::bind(fd, (sockaddr *) &sa, sizeof(sa)) || 0 != ::listen(fd, 1)) {
        evutil_closesocket(fd);
        return EVUTIL_INVALID_SOCKET;
    }
    ev_socklen_t len = sizeof(sa);
    getsockname(fd, (sockaddr *) &sa, &len);
    *out_port = ntohs(sa.sin_port);
    return fd;
}

// Make a server TLS context with a self-signed P-256 certificate.
static SSL_CTX *make_server_ctx() {
    DeclPtr<EVP_PKEY_CTX, &EVP_PKEY_CTX_free> key_ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr)};
    EVP_PKEY *raw_key = nullptr;
    if (!key_ctx || 1 != EVP_PKEY_keygen_init(key_ctx.get())
            || 1 != EVP_PKEY_CTX_set_ec_paramgen_curve_nid(key_ctx.get(), NID_X9_62_prime256v1)
            || 1 != EVP_PKEY_keygen(key_ctx.get(), &raw_key)) {
        return nullptr;
    }
    DeclPtr<EVP_PKEY, &EVP_PKEY_free> key{raw_key};

    DeclPtr<X509, &X509_free> cert{X509_new()};
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    const auto *cn = reinterpret_cast<const uint8_t *>("localhost");
    if (!cert || !X509_set_version(cert.get(), X509_VERSION_3)
            || !ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1)
            || !X509_NAME_add_entry_by_txt(X509_get_subject_name(cert.get()), "CN", MBSTRING_UTF8, cn, -1, -1, 0)
            || !X509_set_issuer_name(cert.get(), X509_get_subject_name(cert.get()))
            || !X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0)
            || !X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) || !X509_set_pubkey(cert.get(), key.get())
            || !X509_sign(cert.get(), key.get(), EVP_sha256())) {
        return nullptr;
    }

    DeclPtr<SSL_CTX, &SSL_CTX_free> ctx{SSL_CTX_new(TLS_server_method())};
    if (!ctx || 1 != SSL_CTX_use_certificate(ctx.get(), cert.get())
            || 1 != SSL_CTX_use_PrivateKey(ctx.get(), key.get())) {
        return nullptr;
    }
    return ctx.release();
}

class TcpSocketTest : public ::testing::Test {
protected:
    DeclPtr<VpnEventLoop, &vpn_event_loop_destroy> m_loop{vpn_event_loop_create()};
    SocketManager *m_socket_manager = socket_manager_create();
    DeclPtr<SSL_CTX, &SSL_CTX_free> m_server_ctx;
    DeclPtr<SSL_CTX, &SSL_CTX_free> m_client_ctx{SSL_CTX_new(TLS_client_method())};
    std::thread m_loop_thread;
    std::thread m_server_thread;
    evutil_socket_t m_listen_fd = EVUTIL_INVALID_SOCKET;
    std::atomic<evutil_socket_t> m_server_fd = EVUTIL_INVALID_SOCKET;
    uint16_t m_port = 0;

    // Accessed only on the event loop thread.
    TcpSocket *m_socket = nullptr;
    bool m_destroyed = false;

    std::mutex m_guard;
    std::condition_variable m_cv;
    bool m_connected = false;
    bool m_failed = false;
    size_t m_sent_bytes = 0;
    size_t m_events_after_destroy = 0;
    bool m_server_may_read = false;
    bool m_server_corrupt = false;
    size_t m_server_received = 0;
    bool m_server_done = false;

    void SetUp() override {
#ifdef _WIN32
        WSADATA wsa_data = {};
        ASSERT_EQ(0, WSAStartup(MAKEWORD(2, 2), &wsa_data));
#endif
        Logger::set_log_level(LOG_LEVEL_DEBUG);
        ASSERT_NE(m_loop, nullptr);
        m_server_ctx.reset(make_server_ctx());
        ASSERT_NE(m_server_ctx, nullptr);
        ASSERT_NE(m_client_ctx, nullptr);
        m_listen_fd = tcp_listen(&m_port);
        ASSERT_NE(m_listen_fd, EVUTIL_INVALID_SOCKET);

        m_loop_thread = std::thread([loop = m_loop.get()] {
            vpn_event_loop_run(loop);
        });
        m_server_thread = std::thread([this] {
            run_server();
        });
    }

    void TearDown() override {
        allow_server_reads();
        event_loop::dispatch_sync(m_loop.get(), [this] {
            if (m_socket != nullptr) {
                tcp_socket_destroy(std::exchange(m_socket, nullptr));
            }
            socket_manager_complete_all(m_socket_manager);
        });
        vpn_event_loop_stop(m_loop.get());
        if (m_loop_thread.joinable()) {
            m_loop_thread.join();
        }
        if (m_server_thread.joinable()) {
            if (m_server_fd == EVUTIL_INVALID_SOCKET) {
                wake_up_accept();
            }
            m_server_thread.join();
        }
        // Close the listening socket only now: Winsock does not allow `closesocket()` while
        // another thread waits in `accept()` on the same socket.
        evutil_closesocket(m_listen_fd);
        socket_manager_destroy(m_socket_manager);
#ifdef _WIN32
        WSACleanup();
#endif
    }

    // Accept one TLS connection and wait for a command. On `m_server_corrupt`, send a bad TLS record,
    // wait for permission to read, then read raw bytes. On `m_server_may_read`, read TLS data.
    // Read until EOF, error or the read timeout.
    void run_server() {
        evutil_socket_t fd = ::accept(m_listen_fd, nullptr, nullptr);
        if (fd == EVUTIL_INVALID_SOCKET) {
            return;
        }
        m_server_fd = fd;
        set_recv_timeout(fd, 1s);

        DeclPtr<SSL, &SSL_free> ssl{SSL_new(m_server_ctx.get())};
        SSL_set_fd(ssl.get(), int(fd));
        if (1 == SSL_accept(ssl.get())) {
            bool corrupt = false;
            {
                std::unique_lock l(m_guard);
                m_cv.wait(l, [this] {
                    return m_server_may_read || m_server_corrupt;
                });
                corrupt = m_server_corrupt;
            }
            if (corrupt) {
                // An application data record that does not decrypt: the client fails with a fatal alert.
                static constexpr uint8_t BAD_RECORD[] = {0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5};
                ASSERT_EQ(::send(fd, (const char *) BAD_RECORD, sizeof(BAD_RECORD), 0), int(sizeof(BAD_RECORD)));
                std::unique_lock l(m_guard);
                m_cv.wait(l, [this] {
                    return m_server_may_read;
                });
            }
            std::vector<uint8_t> buf(64 * 1024);
            for (;;) {
                int ret = corrupt ? int(::recv(fd, (char *) buf.data(), int(buf.size()), 0))
                                  : SSL_read(ssl.get(), buf.data(), int(buf.size()));
                if (ret <= 0) {
                    break;
                }
                std::scoped_lock l(m_guard);
                m_server_received += size_t(ret);
                m_cv.notify_all();
            }
        }
        ssl.reset();
        evutil_closesocket(fd);

        std::scoped_lock l(m_guard);
        m_server_done = true;
        m_cv.notify_all();
    }

    // Make `accept()` in the server thread return: a test failed before the client connected.
    // The server thread then fails the TLS handshake on this connection and stops.
    void wake_up_accept() const {
        evutil_socket_t fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd == EVUTIL_INVALID_SOCKET) {
            return;
        }
        sockaddr_in sa = make_loopback_address(m_port);
        // On a loopback listener with a free backlog, the connect succeeds. There is no other way to wake up
        // `accept()` here, so a failure is not handled.
        // NOLINTNEXTLINE(bugprone-unused-return-value)
        ::connect(fd, (sockaddr *) &sa, sizeof(sa));
        evutil_closesocket(fd);
    }

    void allow_server_reads() {
        std::scoped_lock l(m_guard);
        m_server_may_read = true;
        m_cv.notify_all();
    }

    static void socket_handler(void *arg, TcpSocketEvent what, void *data) {
        auto *self = (TcpSocketTest *) arg;
        std::scoped_lock l(self->m_guard);
        if (self->m_destroyed) {
            ++self->m_events_after_destroy;
            return;
        }
        switch (what) {
        case TCP_SOCKET_EVENT_CONNECTED:
            self->m_connected = true;
            self->m_sent_bytes = 0; // Do not count the handshake
            break;
        case TCP_SOCKET_EVENT_SENT:
            self->m_sent_bytes += ((TcpSocketSentEvent *) data)->bytes;
            break;
        case TCP_SOCKET_EVENT_ERROR:
            self->m_failed = true;
            break;
        default:
            break;
        }
        self->m_cv.notify_all();
    }

    // Connect a TLS socket that uses the socket manager to the test server.
    void connect() {
        VpnError error{};
        event_loop::dispatch_sync(m_loop.get(), [&] {
            TcpSocketParameters parameters = {
                    .ev_loop = m_loop.get(),
                    .handler = {socket_handler, this},
                    .timeout = Millis{},
                    .socket_manager = m_socket_manager,
                    .read_threshold = 0,
                    .log_prefix = "test-tls",
            };
            m_socket = tcp_socket_create(&parameters);
            SocketAddress peer("127.0.0.1", m_port);
            SSL *ssl = SSL_new(m_client_ctx.get());
            TcpSocketConnectParameters connect_parameters = {.peer = &peer, .ssl = ssl};
            error = tcp_socket_connect(m_socket, &connect_parameters);
            if (error.code != 0) {
                SSL_free(ssl);
            }
        });
        ASSERT_EQ(error.code, 0) << error.text;

        std::unique_lock l(m_guard);
        ASSERT_TRUE(m_cv.wait_for(l, TEST_TIMEOUT, [this] {
            return m_connected || m_failed;
        }));
        ASSERT_TRUE(m_connected);
    }

    void write(size_t size) {
        std::vector<uint8_t> data(size, 'x');
        VpnError error{};
        event_loop::dispatch_sync(m_loop.get(), [&] {
            error = tcp_socket_write(m_socket, data.data(), data.size());
        });
        ASSERT_EQ(error.code, 0) << error.text;
    }
};

// The socket reports each plaintext byte once, not once more for the ciphertext.
TEST_F(TcpSocketTest, TlsSentEventCountsPlaintextOnce) {
    static constexpr size_t DATA_SIZE = 256 * 1024;
    ASSERT_NO_FATAL_FAILURE(connect());
    ASSERT_NO_FATAL_FAILURE(write(DATA_SIZE));
    allow_server_reads();

    {
        std::unique_lock l(m_guard);
        ASSERT_TRUE(m_cv.wait_for(l, TEST_TIMEOUT, [this] {
            return m_server_received >= DATA_SIZE || m_server_done;
        }));
        ASSERT_EQ(m_server_received, DATA_SIZE);
    }

    // All ciphertext is on the wire now. Let the loop run the callbacks that are still queued.
    event_loop::dispatch_sync(m_loop.get(), [] {});
    std::scoped_lock l(m_guard);
    ASSERT_FALSE(m_failed);
    ASSERT_EQ(m_sent_bytes, DATA_SIZE);
}

// After a TLS error, `SSL_write` fails and the plaintext stays in the output of the OpenSSL filter.
// `tcp_socket_destroy()` then gives the filter to the socket manager to complete the write, deletes
// the `TcpSocket`, and the plain bufferevent continues to send the ciphertext that it already has.
// It must not call the socket's handler then. Without the fix, it calls `on_sent_event` with the
// deleted `TcpSocket` (AddressSanitizer reports a heap-use-after-free).
TEST_F(TcpSocketTest, TlsDestroyWithPendingOutputAfterError) {
    // Much more than the kernel socket buffers can hold, so that ciphertext stays in the plain bufferevent.
    static constexpr size_t DATA_SIZE = 4 * 1024 * 1024;
    ASSERT_NO_FATAL_FAILURE(connect());

    // The bytes that the kernel can hold for this connection, client and server sides together.
    size_t kernel_capacity = 0;
    event_loop::dispatch_sync(m_loop.get(), [&] {
        // On Windows, this also replaces the large send buffer that the socket sets on connect.
        evutil_socket_t fd = tcp_socket_get_fd(m_socket);
        set_int_option(fd, SO_SNDBUF, SOCKET_BUFFER_SIZE);
        kernel_capacity = size_t(get_int_option(fd, SO_SNDBUF)) + size_t(get_int_option(m_server_fd, SO_RCVBUF));
    });
    ASSERT_LT(kernel_capacity, DATA_SIZE / 4);

    ASSERT_NO_FATAL_FAILURE(write(DATA_SIZE));

    {
        std::scoped_lock l(m_guard);
        m_server_corrupt = true;
        m_cv.notify_all();
    }
    event_loop::dispatch_sync(m_loop.get(), [this] {
        tcp_socket_set_read_enabled(m_socket, true);
    });
    {
        std::unique_lock l(m_guard);
        ASSERT_TRUE(m_cv.wait_for(l, TEST_TIMEOUT, [this] {
            return m_failed;
        }));
    }

    // `SSL_write` fails now, so this data stays in the output of the OpenSSL filter.
    ASSERT_NO_FATAL_FAILURE(write(1024));
    event_loop::dispatch_sync(m_loop.get(), [this] {
        {
            std::scoped_lock l(m_guard);
            m_destroyed = true;
        }
        tcp_socket_destroy(std::exchange(m_socket, nullptr));
    });
    allow_server_reads();

    {
        std::unique_lock l(m_guard);
        ASSERT_TRUE(m_cv.wait_for(l, TEST_TIMEOUT, [this] {
            return m_server_done;
        }));
        // The server got more than the kernel could hold at destroy time: the plain bufferevent
        // continued to send its ciphertext after the socket was deleted, which is the trigger condition.
        ASSERT_GT(m_server_received, kernel_capacity);
    }

    event_loop::dispatch_sync(m_loop.get(), [] {});
    std::scoped_lock l(m_guard);
    ASSERT_EQ(m_events_after_destroy, 0);
}
