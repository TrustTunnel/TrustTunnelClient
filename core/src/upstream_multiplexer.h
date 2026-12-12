#pragma once

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "common/logger.h"
#include "multiplexable_upstream.h"

namespace ag {

struct UpstreamInfo;

class UpstreamMultiplexer : public ServerUpstream {
public:
    // Maximum number of upstreams, if the configured number is 0
    static constexpr size_t DEFAULT_UPSTREAMS_NUM = VPN_DEFAULT_HTTP2_SESSIONS_NUM;
    // Connection count per upstream at which a new upstream will be opened
    static constexpr size_t NEW_UPSTREAM_CONNECTIONS_NUM_THRESHOLD = VPN_HTTP2_SESSION_CONNECTIONS_THRESHOLD;

    using MakeUpstream = std::unique_ptr<MultiplexableUpstream> (*)(
            const VpnUpstreamProtocolConfig &protocol_config, int id, VpnClient *vpn, ServerHandler handler);

    UpstreamMultiplexer(
            int id, const VpnUpstreamProtocolConfig &protocol_config, size_t upstreams_num, MakeUpstream make_upstream);
    ~UpstreamMultiplexer() override;

    UpstreamMultiplexer() = delete;
    UpstreamMultiplexer(const UpstreamMultiplexer &) = delete;
    UpstreamMultiplexer &operator=(const UpstreamMultiplexer &) = delete;
    UpstreamMultiplexer(UpstreamMultiplexer &&) = delete;
    UpstreamMultiplexer &operator=(UpstreamMultiplexer &&) = delete;

private:
    struct Connection {
        int upstream_id;
    };

    struct PendingConnection : public Connection {
        TunnelAddressPair addr;
        int proto;
        std::string app_name;
    };

    std::unordered_map<uint64_t, Connection> m_connections;
    std::unordered_map<int, std::unique_ptr<UpstreamInfo>> m_upstreams_pool;
    // Closed children stay alive until the next loop turn, but they are not selectable.
    std::unordered_map<int, std::unique_ptr<UpstreamInfo>> m_closing_upstreams;
    size_t m_max_upstreams_num = DEFAULT_UPSTREAMS_NUM;
    std::unordered_map<uint64_t, PendingConnection> m_pending_connections;
    MakeUpstream m_make_upstream;
    std::optional<VpnError> m_pending_error;
    bool m_session_open = false; // True if session has been opened at least once.

    ag::Logger m_log{"UPSTREAM_MUX"};
    // Declared last so it is cancelled before `m_closing_upstreams` is destroyed.
    event_loop::AutoTaskId m_deferred_close;

    bool init(VpnClient *vpn, ServerHandler handler) override;
    void deinit() override;
    bool open_session(std::optional<Millis> timeout) override;
    void close_session() override;
    uint64_t open_connection(const TunnelAddressPair *addr, int proto, std::string_view app_name) override;
    void close_connection(uint64_t id, bool graceful, bool async) override;
    ssize_t send(uint64_t id, const uint8_t *data, size_t length) override;
    void consume(uint64_t id, size_t length) override;
    size_t available_to_send(uint64_t id) override;
    void update_flow_control(uint64_t id, TcpFlowCtrlInfo info) override;
    void do_health_check() override;
    void cancel_health_check() override;
    [[nodiscard]] VpnConnectionStats get_connection_stats() const override;
    void on_icmp_request(IcmpEchoRequestEvent &event) override;

    static void child_upstream_handler(void *arg, ServerEvent what, void *data);

    [[nodiscard]] MultiplexableUpstream *get_upstream_by_conn(uint64_t id) const;
    [[nodiscard]] std::optional<int> select_existing_upstream(
            std::optional<int> ignored_upstream, bool allow_underflow) const;
    int select_upstream_for_connection();
    bool open_new_upstream(int id, std::optional<Millis> timeout);
    bool open_connection(
            int upstream_id, uint64_t conn_id, const TunnelAddressPair *addr, int proto, std::string_view app_name);
    void proceed_pending_connection(int upstream_id, uint64_t conn_id, const PendingConnection *conn);
    [[nodiscard]] size_t connections_num_by_upstream(int upstream_id) const;
    void close_upstream(int upstream_id);
    void schedule_deferred_close();
    void complete_deferred_close();
    void handle_sleep() override;
    void handle_wake() override;
    int kex_group_nid() const override;
};

} // namespace ag
