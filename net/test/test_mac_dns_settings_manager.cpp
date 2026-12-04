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
// A non-empty DNS server list is used on purpose: it makes the callback write
// the DNS settings synchronously, so the callback stays in flight long enough
// for the destruction to overlap with it. The varying delay sweeps the window
// between "callback not started yet" and "callback already finished".
TEST(VpnMacDnsSettingsManagerTest, CallbackDoesNotOutliveTheManager) {
    const std::vector<std::string_view> dns_servers{"1.1.1.1"};

    for (int i = 0; i < 200; ++i) {
        auto manager = ag::VpnMacDnsSettingsManager::create(dns_servers);
        ASSERT_NE(manager, nullptr);
        std::this_thread::sleep_for(std::chrono::microseconds(100 * (i % 10)));
        manager.reset();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
