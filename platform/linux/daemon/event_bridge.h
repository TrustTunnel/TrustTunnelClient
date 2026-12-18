#pragma once

#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <utility>

#include "common/autofd.h"

namespace ag::trusttunnel_linux {

/**
 * Passes work from arbitrary threads to the single-threaded event loop.
 *
 * `push()` may be called from any thread: it queues the handler and wakes the loop through an
 * eventfd. The loop thread later calls `drain()`, which invokes every queued handler in order.
 * Handlers must only run on the loop thread.
 */
class EventBridge {
public:
    using Handler = std::function<void()>;

    EventBridge();
    ~EventBridge();

    EventBridge(const EventBridge &) = delete;
    EventBridge &operator=(const EventBridge &) = delete;

    /// Queue a handler to run on the loop thread; thread-safe
    void push(Handler handler);

    /// Wake the loop without queueing a handler; allocation-free and safe to call on error paths
    void wake();

    /// The eventfd that becomes readable when handlers are queued; owned by the bridge
    int fd() const;

    /// Run all queued handlers; must be called on the loop thread
    void drain();

private:
    /// Wake the event loop
    void notify();

    std::mutex m_mutex;
    std::deque<Handler> m_queue;
    ag::AutoFd m_event_fd;
};

} // namespace ag::trusttunnel_linux
