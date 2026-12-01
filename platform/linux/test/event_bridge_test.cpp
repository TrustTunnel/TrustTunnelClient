#include <gtest/gtest.h>

#include <atomic>
#include <cerrno>
#include <thread>
#include <vector>

#include <poll.h>
#include <unistd.h>

#include "daemon/event_bridge.h"

using namespace ag::trusttunnel_linux;

TEST(EventBridgeTest, WakeMakesFdReadable) {
    EventBridge bridge;
    ASSERT_GE(bridge.fd(), 0);

    bridge.wake();

    struct pollfd pfd = {};
    pfd.fd = bridge.fd();
    pfd.events = POLLIN;
    ASSERT_EQ(poll(&pfd, 1, 0), 1);
    EXPECT_TRUE((pfd.revents & POLLIN) != 0);
}

TEST(EventBridgeTest, DrainConsumesTheWakeup) {
    EventBridge bridge;
    bridge.wake();

    bridge.drain();

    // The counter was reset by drain(), so a non-blocking read finds nothing
    uint64_t value = 1;
    EXPECT_EQ(read(bridge.fd(), &value, sizeof(value)), -1);
    EXPECT_EQ(errno, EAGAIN);
}

TEST(EventBridgeTest, ConcurrentPushesRunEveryHandlerOnce) {
    EventBridge bridge;
    constexpr int kThreads = 4;
    constexpr int kPerThread = 250;
    std::atomic<int> ran{0};

    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&bridge, &ran]() {
            for (int i = 0; i < kPerThread; ++i) {
                bridge.push([&ran]() {
                    ran.fetch_add(1);
                });
            }
        });
    }
    for (std::thread &thread : threads) {
        thread.join();
    }

    bridge.drain();
    EXPECT_EQ(ran.load(), kThreads * kPerThread);
}

TEST(EventBridgeTest, WakeFromAQueuedHandlerIsNotLost) {
    EventBridge bridge;
    bool handler_ran = false;
    bridge.push([&bridge, &handler_ran]() {
        handler_ran = true;
        // A completion arriving while the loop is draining its queue must stay observable
        bridge.wake();
    });

    bridge.drain();
    EXPECT_TRUE(handler_ran);

    struct pollfd pfd = {};
    pfd.fd = bridge.fd();
    pfd.events = POLLIN;
    ASSERT_EQ(poll(&pfd, 1, 0), 1);
    EXPECT_TRUE((pfd.revents & POLLIN) != 0);
}
