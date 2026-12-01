#pragma once

#include <atomic>
#include <memory>
#include <string>
#include <thread>

#include <sys/signalfd.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-event.h>

#include "common/logger.h"
#include "daemon/event_bridge.h"
#include "trusttunnel/trusttunnel.h"

namespace ag::trusttunnel_linux {

/// Logger shared by the daemon implementation and the startup code; defined in daemon.cpp
extern const Logger g_logger;

struct PendingRequest;

/**
 * The daemon: owns the D-Bus service, the event loop, the VPN client instance and the worker
 * thread used for the blocking library calls.
 *
 * All D-Bus methods and Polkit callbacks run on the loop thread. `trusttunnel_start_ex()` and
 * `trusttunnel_stop_ex()` block, so they run on a worker thread; their results are delivered back
 * to the loop thread through the EventBridge.
 */
class Daemon {
public:
    /// Result of a worker-thread operation, consumed once on the loop thread
    enum class WorkerResult : int {
        None = 0,
        StartDone,
        StopDone,
        StopFailed,
    };

    explicit Daemon(bool session_bus);
    ~Daemon();

    Daemon(const Daemon &) = delete;
    Daemon &operator=(const Daemon &) = delete;

    int run();

private:
    // D-Bus method handlers
    int on_start(sd_bus_message *m, sd_bus_error *ret_error);
    int on_stop(sd_bus_message *m, sd_bus_error *ret_error);
    int on_get_state(sd_bus_message *m, sd_bus_error *ret_error);

    // Request processing
    void submit(std::unique_ptr<PendingRequest> pending);
    void authorize(PendingRequest &pending);
    void perform(PendingRequest &pending);
    void start_session(const std::string &config, PendingRequest &pending);
    void stop_session(PendingRequest &pending);
    void on_start_finished(trusttunnel_t *vpn);
    void on_stop_finished(bool ok);
    /// Drop the adopted session handle reference and forget its ConnectionInfo recipient
    void clear_session();
    /// Release the session, the bus and the event loop; idempotent, runs on the loop thread
    void teardown();

    // Polkit
    void send_check_authorization(PendingRequest &pending);
    static int on_polkit_result(sd_bus_message *reply, void *userdata, sd_bus_error *ret_error);
    bool caller_is_root(sd_bus_message *m) const;

    // Client callbacks, invoked from the library's threads
    static void on_state_changed(void *arg, int state);
    static void on_connection_info(void *arg, const char *json);
    void handle_state_changed(int state);
    void handle_connection_info(const std::string &json);

    // D-Bus signals
    void emit_state_changed(int state);
    void emit_connection_info(const std::string &json);
    /**
     * Emit a signal; an empty destination broadcasts. For `'s'` pass the string itself
     * (`const char *`), for `'i'` a pointer to the value (`const int *`). Returns false when the
     * message could not be sent.
     */
    bool emit_signal(const char *member, char type, const void *arg, const char *destination) const;

    // Event loop
    int on_bridge_event(sd_event_source *source, int fd, uint32_t revents);
    /// Dispatch a worker completion marker; runs on the loop thread
    void handle_worker_result(WorkerResult result);
    int on_signal(sd_event_source *source, const struct signalfd_siginfo *si, void *userdata);
    /// Cancel the in-flight Polkit call; `m_pending` stays alive until it is reset
    void cancel_pending_calls();
    /// Log a startup failure, release the partially initialized resources and return the exit code
    int fail_start(const std::string &what);

    // D-Bus and sd-event trampolines
    static int method_start_cb(sd_bus_message *m, void *userdata, sd_bus_error *ret_error);
    static int method_stop_cb(sd_bus_message *m, void *userdata, sd_bus_error *ret_error);
    static int method_get_state_cb(sd_bus_message *m, void *userdata, sd_bus_error *ret_error);
    static int on_bridge_event_cb(sd_event_source *source, int fd, uint32_t revents, void *userdata);
    static int on_signal_cb(sd_event_source *source, const struct signalfd_siginfo *si, void *userdata);

    void reply_success(sd_bus_message *m) const;
    void reply_error(sd_bus_message *m, const char *error_name, const std::string &message) const;

private:
    sd_bus *m_bus = nullptr;
    sd_event *m_event = nullptr;
    EventBridge m_bridge;
    trusttunnel_t *m_vpn = nullptr;
    /// Unique bus name of the session initiator; ConnectionInfo is delivered to it only
    std::string m_owner_sender;
    /// Set by the worker as soon as `trusttunnel_start_ex()` returns
    std::atomic<trusttunnel_t *> m_started{nullptr};
    /// Completion marker consumed by the loop thread; the worker never queues handlers itself
    std::atomic<WorkerResult> m_worker_result{WorkerResult::None};
    /// Last state reported by the library; it may already have changed when read
    int m_state;
    bool m_session_bus = true;
    /// The single in-flight Start/Stop request, from `submit()` until the client is answered
    std::unique_ptr<PendingRequest> m_pending;
    std::thread m_worker;

    static const sd_bus_vtable m_vtable[];
};

} // namespace ag::trusttunnel_linux
