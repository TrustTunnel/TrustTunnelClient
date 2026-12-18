#include "daemon/event_bridge.h"

#include <sys/eventfd.h>
#include <unistd.h>

namespace ag::trusttunnel_linux {

EventBridge::EventBridge()
        : m_event_fd(AutoFd::adopt_fd(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK))) {
}

EventBridge::~EventBridge() = default;

void EventBridge::push(Handler handler) {
    {
        std::lock_guard lock(m_mutex);
        m_queue.push_back(std::move(handler));
    }
    notify();
}

int EventBridge::fd() const {
    return m_event_fd.get();
}

void EventBridge::wake() {
    notify();
}

void EventBridge::drain() {
    uint64_t counter = 0;
    (void) read(m_event_fd.get(), &counter, sizeof(counter));

    while (true) {
        Handler handler;
        {
            std::lock_guard lock(m_mutex);
            if (m_queue.empty()) {
                return;
            }
            handler = std::move(m_queue.front());
            m_queue.pop_front();
        }
        handler();
    }
}

void EventBridge::notify() {
    uint64_t wakeup = 1;
    // The only possible failure is EAGAIN when the counter is about to overflow, which still
    // means a wakeup is pending, so the result can be safely ignored
    (void) write(m_event_fd.get(), &wakeup, sizeof(wakeup));
}

} // namespace ag::trusttunnel_linux
