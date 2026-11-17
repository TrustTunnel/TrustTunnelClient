#pragma once

#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include <common/network_monitor.h>

#include "vpn/trusttunnel/client.h"

namespace ag {
/**
 * Automatic network monitoring.
 *
 * Monitors the active network interface and network availability, calls
 * `TrustTunnelClient::notify_network_change` and `vpn_network_manager_set_outbound_interface` respectively.
 * Respects the forced network interface if `bound_if` is not empty.
 */
class AutoNetworkMonitor {
public:
    // device_name is listener.tun.device_name. nullopt means this client has no tun device.
    explicit AutoNetworkMonitor(
            TrustTunnelClient *client, std::string bound_if, std::optional<std::string> device_name);
    ~AutoNetworkMonitor();

    bool start();
    void stop();

private:
    // Configured tun name, or the kernel name tun<digits> when the configured name is empty.
    bool is_own_tunnel(std::string_view if_name) const;

    TrustTunnelClient *m_client = nullptr;
    std::string m_bound_if;
    std::optional<std::string> m_device_name;
    std::unique_ptr<ag::utils::NetworkMonitor> m_network_monitor;
    UniquePtr<VpnEventLoop, &vpn_event_loop_destroy> m_network_monitor_loop = nullptr;
    std::thread m_network_monitor_loop_thread;
    // Last uplink reported to the client. A repeat CONNECTED on it is not a path change.
    std::mutex m_last_mu;
    std::string m_last_if_name;
    bool m_last_connected = false;
    // Set once the callback or the initial snapshot has recorded an uplink verdict.
    bool m_uplink_known = false;
};
} // namespace ag
