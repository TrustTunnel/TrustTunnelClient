#ifdef __APPLE__
#include <net/if.h>
#include <netinet/in.h>
#endif // __APPLE__

#ifdef __linux__
// clang-format off
#include <net/if.h>

#include <linux/if.h>
#include <linux/if_tun.h>
// clang-format on
#endif // __linux__

#ifdef _WIN32
#include <WinSock2.h>
#endif // _WIN32

#include "common/logger.h"
#include "net/network_manager.h"
#include "vpn/trusttunnel/auto_network_monitor.h"

namespace ag {

static const Logger g_netmon_log("AUTO_NETMON");

AutoNetworkMonitor::AutoNetworkMonitor(
        TrustTunnelClient *client, std::string bound_if, std::optional<std::string> device_name)
        : m_client(client)
        , m_bound_if(std::move(bound_if))
        , m_device_name(std::move(device_name)) {
}

bool AutoNetworkMonitor::is_own_tunnel(std::string_view if_name) const {
    // No tun listener: a host tun0 is a real interface.
    if (!m_device_name.has_value()) {
        return false;
    }
    // A configured name matches that string only, so tt0 is ours and tunl0 is not.
    if (!m_device_name->empty()) {
        return if_name == *m_device_name;
    }
    // Empty device_name: the kernel assigns tun plus digits. Not tunl0, tunnel0, or utun.
    if (if_name.size() < 4 || if_name.compare(0, 3, "tun") != 0) {
        return false;
    }
    for (char c : if_name.substr(3)) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    return true;
}

AutoNetworkMonitor::~AutoNetworkMonitor() {
    stop();
}

static bool update_interface(std::string_view if_name) {
    uint32_t if_index = if_nametoindex(if_name.data());
    if (if_index != 0) {
        vpn_network_manager_set_outbound_interface(if_index);
        return true;
    }
#ifdef _WIN32
    if (auto idx = ag::utils::to_integer<uint32_t>(if_name)) {
        vpn_network_manager_set_outbound_interface(*idx);
        return true;
    }
#endif
    return false;
}

bool AutoNetworkMonitor::start() {
    m_network_monitor_loop.reset(vpn_event_loop_create());
    m_network_monitor_loop_thread = std::thread([this]() {
        vpn_event_loop_run(m_network_monitor_loop.get());
    });

    bool is_bound_if_override = !m_bound_if.empty();

    m_network_monitor = ag::utils::create_network_monitor(
            [this, is_bound_if_override](const std::string &if_name, bool is_connected) {
                {
                    std::lock_guard lock(m_last_mu);
                    if (is_own_tunnel(if_name)) {
                        dbglog(g_netmon_log, "ignore tunnel iface change: {} connected={}", if_name, is_connected);
                        return;
                    }
                    if (is_connected && m_last_connected && if_name == m_last_if_name) {
                        dbglog(g_netmon_log, "ignore redundant CONNECTED on {}", if_name);
                        return;
                    }
                    if (!is_bound_if_override) {
                        update_interface(if_name);
                    }
                    m_last_if_name = if_name;
                    m_last_connected = is_connected;
                    m_uplink_known = true;
                }
                m_client->notify_network_change(is_connected ? ag::VPN_NS_CONNECTED : ag::VPN_NS_NOT_CONNECTED);
            });

    if (is_bound_if_override && !update_interface(m_bound_if)) {
        return false;
    }

    // Read the default on this loop after start(), and do not overwrite a callback that already ran.
    event_loop::dispatch_sync(m_network_monitor_loop.get(), [this, is_bound_if_override]() {
        m_network_monitor->start(vpn_event_loop_get_base(m_network_monitor_loop.get()));
        std::lock_guard lock(m_last_mu);
        if (!m_uplink_known) {
            std::string initial_if = m_network_monitor->get_default_interface();
            if (!initial_if.empty() && !is_own_tunnel(initial_if)
                    && (is_bound_if_override || update_interface(initial_if))) {
                m_last_if_name = std::move(initial_if);
                m_last_connected = true;
                m_uplink_known = true;
            }
        }
        dbglog(g_netmon_log, "initial uplink {} connected={}", m_last_if_name, m_last_connected);
    });

    return true;
}

void AutoNetworkMonitor::stop() {
    if (m_network_monitor_loop) {
        event_loop::dispatch_sync(m_network_monitor_loop.get(), [this]() {
            m_network_monitor->stop();
        });
        vpn_event_loop_stop(m_network_monitor_loop.get());
        if (m_network_monitor_loop_thread.joinable()) {
            m_network_monitor_loop_thread.join();
        }
        m_network_monitor_loop.reset();
    }
}

} // namespace ag
