#include <gtest/gtest.h>

#include <chrono>
#include <string_view>
#include <thread>
#include <vector>

#include "net/mac_dns_settings_manager.h"

// Regression test for a use-after-free: `SystemConfiguration` may deliver a
// callback that was already scheduled on the manager's dispatch queue after the
// manager is destroyed. The destructor must drain that queue before the object
// goes away, otherwise the callback dereferences freed memory.
//
// An empty DNS server list is used on purpose: the manager then never sets the
// tunnel DNS servers, so the test only exercises the object lifetime. The
// destructor still touches the system preferences, which is what schedules the
// callbacks in the first place.
TEST(VpnMacDnsSettingsManagerTest, CallbackDoesNotOutliveTheManager) {
    const std::vector<std::string_view> dns_servers;

    for (int i = 0; i < 100; ++i) {
        auto manager = ag::VpnMacDnsSettingsManager::create(dns_servers);
        ASSERT_NE(manager, nullptr);
        manager.reset();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}
