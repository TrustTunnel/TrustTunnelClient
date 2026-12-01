#include <pthread.h>
#include <signal.h>
#include <sys/epoll.h>

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <systemd/sd-bus.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-event.h>
#include <thread>
#include <utility>

#include <magic_enum/magic_enum.hpp>

#include "common/logger.h"
#include "daemon/config_sanitize.h"
#include "daemon/daemon.h"
#include "daemon/dbus_interface.h"
#include "trusttunnel/trusttunnel.h"
#include "vpn/vpn.h"

namespace ag::trusttunnel_linux {

const Logger g_logger("TRUSTTUNNELD");

// ---------------------------------------------------------------------------
// Polkit
// ---------------------------------------------------------------------------

// Details of the authority's D-Bus API; internal to this implementation
static constexpr const char *POLKIT_SERVICE = "org.freedesktop.PolicyKit1";
static constexpr const char *POLKIT_PATH = "/org/freedesktop/PolicyKit1/Authority";
static constexpr const char *POLKIT_INTERFACE = "org.freedesktop.PolicyKit1.Authority";
static constexpr const char *POLKIT_ACTION = "com.adguard.TrustTunnel.vpn.control";
// AllowUserInteraction: polkitd may raise the admin authentication dialog
static constexpr uint32_t POLKIT_ALLOW_USER_INTERACTION = 0x1;
// The admin may need time to enter credentials in the authentication dialog
static constexpr uint64_t POLKIT_TIMEOUT_USEC = 120ULL * 1000000ULL;

/**
 * The single Start/Stop request in flight, owned by `Daemon::m_pending`.
 *
 * It lives from `submit()` until the client is answered (by the Polkit verdict or by the worker
 * completion), so the static Polkit callback always finds a valid object. `slot` tracks the
 * pending `CheckAuthorization` call and is released by whoever finishes the request.
 */
struct PendingRequest {
    sd_bus_message *request = nullptr;
    /// Slot of the in-flight `CheckAuthorization` call, if any
    sd_bus_slot *slot = nullptr;
    /// Raw TOML configuration; sanitized after authorization, only used by Start
    std::string config;
    /// Distinguishes Start from Stop
    bool is_start = false;

    ~PendingRequest() {
        if (slot != nullptr) {
            sd_bus_slot_unref(slot);
        }
        sd_bus_message_unref(request);
    }
};

Daemon::Daemon(bool session_bus)
        : m_state(VPN_SS_DISCONNECTED)
        , m_session_bus(session_bus) {
}

Daemon::~Daemon() {
    teardown();
}

const sd_bus_vtable Daemon::m_vtable[] = {
        SD_BUS_VTABLE_START(0),
        SD_BUS_METHOD(METHOD_START, "s", "", method_start_cb, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_METHOD(METHOD_STOP, "", "", method_stop_cb, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_METHOD(METHOD_GET_STATE, "", "i", method_get_state_cb, SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_SIGNAL(SIGNAL_STATE_CHANGED, "i", 0),
        SD_BUS_SIGNAL(SIGNAL_CONNECTION_INFO, "s", 0),
        SD_BUS_VTABLE_END,
};

// ---------------------------------------------------------------------------
// D-Bus method handlers
// ---------------------------------------------------------------------------

int Daemon::on_start(sd_bus_message *m, sd_bus_error *ret_error) {
    const char *config = nullptr;
    int r = sd_bus_message_read(m, "s", &config);
    if (r < 0) {
        return sd_bus_error_setf(ret_error, SD_BUS_ERROR_INVALID_ARGS, "Expected string config argument");
    }

    infolog(g_logger, "Start requested");
    const char *raw_config = config != nullptr ? config : "";
    // Reject oversized documents before parsing them on the loop thread
    if (!daemon_config_within_limit(raw_config)) {
        warnlog(g_logger, "Rejecting a configuration that exceeds {} bytes", TT_MAX_CONFIG_BYTES);
        return sd_bus_error_setf(ret_error, SD_BUS_ERROR_INVALID_ARGS, "Configuration exceeds the size limit");
    }
    bool blank = true;
    for (const char *c = raw_config; *c != '\0'; ++c) {
        if (std::isspace(static_cast<unsigned char>(*c)) == 0) {
            blank = false;
            break;
        }
    }
    if (blank) {
        return sd_bus_error_setf(ret_error, ERROR_INVALID_CONFIG, "The configuration is empty");
    }

    auto pending = std::make_unique<PendingRequest>();
    pending->request = sd_bus_message_ref(m);
    // Sanitizing and parsing happen in perform(), after the caller is authorized
    pending->config = raw_config;
    pending->is_start = true;
    submit(std::move(pending));
    // A positive return value tells sd-bus that the reply is sent later
    return 1;
}

int Daemon::on_stop(sd_bus_message *m, sd_bus_error *ret_error) {
    (void) ret_error;
    infolog(g_logger, "Stop requested");
    auto pending = std::make_unique<PendingRequest>();
    pending->request = sd_bus_message_ref(m);
    pending->is_start = false;
    submit(std::move(pending));
    // A positive return value tells sd-bus that the reply is sent later
    return 1;
}

int Daemon::on_get_state(sd_bus_message *m, sd_bus_error *ret_error) {
    (void) ret_error;
    // Reports the last state seen from the library; it is not a live query
    return sd_bus_reply_method_return(m, "i", m_state);
}

// ---------------------------------------------------------------------------
// Request processing
// ---------------------------------------------------------------------------

void Daemon::submit(std::unique_ptr<PendingRequest> pending) {
    // Exactly one request may be in flight: the one already waiting for a Polkit verdict or running
    // on the worker cannot be aborted, so the new request is rejected
    if (m_pending != nullptr) {
        warnlog(g_logger, "Rejecting Start/Stop while another request is in progress");
        reply_error(pending->request, ERROR_FAILED, "Another Start/Stop request is already in progress");
        return;
    }

    m_pending = std::move(pending);
    authorize(*m_pending);
}

void Daemon::authorize(PendingRequest &pending) {
    // Root and session-bus callers skip Polkit; on the system bus it is the real gate
    if (m_session_bus || caller_is_root(pending.request)) {
        perform(pending);
        return;
    }
    send_check_authorization(pending);
}

void Daemon::perform(PendingRequest &pending) {
    if (pending.is_start) {
        if (m_vpn != nullptr && m_state != VPN_SS_DISCONNECTED) {
            dbglog(g_logger, "Rejecting Start: the session is already running");
            reply_error(pending.request, ERROR_ALREADY_RUNNING, "The VPN session is already running");
            m_pending.reset();
            return;
        }
        // The caller is authorized at this point; only now is the document parsed on the loop thread
        std::optional<std::string> sanitized = sanitize_daemon_config(pending.config);
        if (!sanitized) {
            reply_error(pending.request, ERROR_INVALID_CONFIG, "Failed to parse or validate the TOML config");
            m_pending.reset();
            return;
        }
        start_session(*sanitized, pending);
        return;
    }

    if (m_vpn == nullptr) {
        dbglog(g_logger, "Rejecting Stop: no session is running");
        reply_error(pending.request, ERROR_NOT_RUNNING, "No VPN session is running");
        m_pending.reset();
        return;
    }
    stop_session(pending);
}

void Daemon::start_session(const std::string &config, PendingRequest &pending) {
    // A previous session that ended on its own is released before the new one starts
    trusttunnel_t *old = m_vpn;
    clear_session();
    // Record the owner before the worker starts: the library may deliver ConnectionInfo while
    // `trusttunnel_start_ex()` is still connecting, before on_start_finished() runs
    const char *sender = sd_bus_message_get_sender(pending.request);
    m_owner_sender = sender != nullptr ? sender : "";
    try {
        m_worker = std::thread([this, config, old]() {
            try {
                if (old != nullptr) {
                    trusttunnel_stop_ex(old);
                }
                trusttunnel_t *vpn =
                        trusttunnel_start_ex(config.c_str(), false, on_state_changed, this, on_connection_info, this);
                m_started.store(vpn);
            } catch (const std::exception &e) {
                errlog(g_logger, "The session worker failed: {}", e.what());
                if (trusttunnel_t *started = m_started.exchange(nullptr)) {
                    trusttunnel_stop_ex(started);
                }
            } catch (...) {
                errlog(g_logger, "The session worker failed");
                if (trusttunnel_t *started = m_started.exchange(nullptr)) {
                    trusttunnel_stop_ex(started);
                }
            }
            m_worker_result.store(WorkerResult::StartDone);
            // Allocation-free notification: on_start_finished() runs on the loop thread
            m_bridge.wake();
        });
    } catch (...) {
        // Defensive: the worker never started, so no completion will arrive
        m_worker_result.store(WorkerResult::None);
        // The old session was already taken out of m_vpn: release it here
        if (old != nullptr) {
            trusttunnel_stop_ex(old);
        }
        // The worker never started, so no ConnectionInfo will arrive for this request
        clear_session();
        warnlog(g_logger, "Failed to start the VPN session");
        reply_error(pending.request, ERROR_FAILED, "Failed to start the VPN session");
        m_pending.reset();
    }
}

void Daemon::stop_session(PendingRequest &pending) {
    // The owner stays recorded until the verdict: `trusttunnel_stop_ex()` takes ownership of the
    // handle and destroys it even if it reports a failure, so there is nothing to re-adopt.
    trusttunnel_t *vpn = std::exchange(m_vpn, nullptr);
    try {
        m_worker = std::thread([this, vpn]() {
            bool ok = true;
            try {
                trusttunnel_stop_ex(vpn);
            } catch (const std::exception &e) {
                // Defensive only: trusttunnel_stop_ex() swallows exceptions internally
                errlog(g_logger, "The session worker failed: {}", e.what());
                ok = false;
            } catch (...) {
                errlog(g_logger, "The session worker failed");
                ok = false;
            }
            m_worker_result.store(ok ? WorkerResult::StopDone : WorkerResult::StopFailed);
            // Allocation-free notification: on_stop_finished() runs on the loop thread
            m_bridge.wake();
        });
    } catch (...) {
        // Defensive: the worker never started, so no completion will arrive
        m_worker_result.store(WorkerResult::None);
        // Put the handle back: the destructor or a signal will stop it
        m_vpn = vpn;
        warnlog(g_logger, "Failed to stop the VPN session");
        reply_error(pending.request, ERROR_FAILED, "Failed to stop the VPN session");
        m_pending.reset();
    }
}

void Daemon::on_start_finished(trusttunnel_t *vpn) {
    if (m_worker.joinable()) {
        m_worker.join();
    }
    PendingRequest *pending = m_pending.get();
    if (pending == nullptr) {
        // Defensive: normally unreachable, because a running worker keeps m_pending set. Kept so no
        // completion can ever be dropped. Release the handle if one was published without a
        // request to answer for it.
        if (trusttunnel_t *started = m_started.exchange(nullptr)) {
            trusttunnel_stop_ex(started);
        }
        m_owner_sender.clear();
        return;
    }
    // The handle published by the worker may already have been released by shutdown
    trusttunnel_t *started = vpn != nullptr ? m_started.exchange(nullptr) : nullptr;
    if (started == nullptr) {
        // The configuration parsed, but the client failed to start (DNS/TUN, permissions, ...),
        // or shutdown released the handle first
        if (vpn != nullptr) {
            warnlog(g_logger, "The session handle was released before the daemon could adopt it");
        } else {
            warnlog(g_logger, "Failed to start the VPN session");
        }
        m_owner_sender.clear();
        reply_error(pending->request, ERROR_FAILED, "Failed to start the VPN session");
    } else {
        // Publish the handle and remember who may receive its telemetry
        m_vpn = started;
        const char *sender = sd_bus_message_get_sender(pending->request);
        m_owner_sender = sender != nullptr ? sender : "";
        reply_success(pending->request);
    }
    m_pending.reset();
}

void Daemon::on_stop_finished(bool ok) {
    if (m_worker.joinable()) {
        m_worker.join();
    }
    // The session is gone either way: drop the handle reference and the telemetry recipient
    clear_session();
    PendingRequest *pending = m_pending.get();
    if (pending == nullptr) {
        // Defensive: normally unreachable, see on_start_finished()
        return;
    }
    if (ok) {
        reply_success(pending->request);
    } else {
        // Defensive only: trusttunnel_stop_ex() takes ownership and always destroys the handle,
        // so there is nothing to adopt back even if it reported a failure
        warnlog(g_logger, "Failed to stop the VPN session");
        reply_error(pending->request, ERROR_FAILED, "Failed to stop the VPN session");
    }
    m_pending.reset();
}

void Daemon::clear_session() {
    m_vpn = nullptr;
    m_owner_sender.clear();
}

void Daemon::teardown() {
    cancel_pending_calls();
    // The worker may be inside a blocking start/stop; it must finish before the handles are released
    if (m_worker.joinable()) {
        m_worker.join();
    }
    // Invariant: a handle is either adopted (m_vpn) or published-but-not-adopted (m_started), never
    // both. `trusttunnel_stop_ex()` takes ownership, so stopping the same handle twice would free it
    // twice; the invariant above guarantees that cannot happen.
    trusttunnel_t *vpn = m_vpn;
    clear_session();
    if (vpn != nullptr) {
        trusttunnel_stop_ex(vpn);
    }
    if (trusttunnel_t *started = m_started.exchange(nullptr)) {
        trusttunnel_stop_ex(started);
    }
    // Deliver the final state changes emitted by the teardown before the bus goes away
    m_bridge.drain();
    // Answer the in-flight request, if any: cancel_pending_calls() only dropped its Polkit call, so
    // without this the caller would be left without a reply. flush_close_unref() flushes first.
    if (m_bus != nullptr) {
        if (m_pending != nullptr) {
            reply_error(m_pending->request, ERROR_FAILED, "The daemon is shutting down");
        }
        sd_bus_flush_close_unref(m_bus);
        m_bus = nullptr;
    }
    m_pending.reset();
    if (m_event != nullptr) {
        sd_event_unref(m_event);
        m_event = nullptr;
    }
}

// ---------------------------------------------------------------------------
// Polkit
// ---------------------------------------------------------------------------

void Daemon::send_check_authorization(PendingRequest &pending) {
    sd_bus_message *request = nullptr;
    int r = sd_bus_message_new_method_call(
            m_bus, &request, POLKIT_SERVICE, POLKIT_PATH, POLKIT_INTERFACE, "CheckAuthorization");
    if (r < 0) {
        warnlog(g_logger, "Denying access: failed to create the Polkit request: {}", strerror(-r));
        reply_error(pending.request, ERROR_ACCESS_DENIED, "Failed to create the Polkit request");
        m_pending.reset();
        return;
    }

    // CheckAuthorization(in (sa{sv}) subject, in s action_id, in a{ss} details,
    //                    in u flags, in s cancellation_id, out (bba{ss}) result)
    const char *sender = sd_bus_message_get_sender(pending.request);
    r = sd_bus_message_open_container(request, SD_BUS_TYPE_STRUCT, "sa{sv}");
    if (r >= 0) {
        r = sd_bus_message_append(request, "s", "system-bus-name");
    }
    if (r >= 0) {
        r = sd_bus_message_open_container(request, SD_BUS_TYPE_ARRAY, "{sv}");
    }
    if (r >= 0) {
        r = sd_bus_message_append(request, "{sv}", "name", "s", sender != nullptr ? sender : "");
    }
    if (r >= 0) {
        r = sd_bus_message_close_container(request); // a{sv}
    }
    if (r >= 0) {
        r = sd_bus_message_close_container(request); // (sa{sv})
    }
    if (r >= 0) {
        r = sd_bus_message_append(request, "s", POLKIT_ACTION);
    }
    if (r >= 0) {
        r = sd_bus_message_open_container(request, SD_BUS_TYPE_ARRAY, "{ss}");
    }
    if (r >= 0) {
        r = sd_bus_message_close_container(request); // a{ss}
    }
    if (r >= 0) {
        r = sd_bus_message_append(request, "u", POLKIT_ALLOW_USER_INTERACTION);
    }
    if (r >= 0) {
        r = sd_bus_message_append(request, "s", "");
    }
    if (r < 0) {
        warnlog(g_logger, "Denying access: failed to build the Polkit request: {}", strerror(-r));
        sd_bus_message_unref(request);
        reply_error(pending.request, ERROR_ACCESS_DENIED, "Failed to build the Polkit request");
        m_pending.reset();
        return;
    }

    r = sd_bus_call_async(m_bus, &pending.slot, request, on_polkit_result, this, POLKIT_TIMEOUT_USEC);
    sd_bus_message_unref(request);
    if (r < 0) {
        warnlog(g_logger, "Denying access: failed to call Polkit: {}", strerror(-r));
        pending.slot = nullptr;
        reply_error(pending.request, ERROR_ACCESS_DENIED, "Failed to check the authorization");
        m_pending.reset();
    }
}

int Daemon::on_polkit_result(sd_bus_message *reply, void *userdata, sd_bus_error *ret_error) {
    auto *self = static_cast<Daemon *>(userdata);
    PendingRequest *pending = self->m_pending.get();
    // Defensive only: the Polkit slot is cancelled together with the request, so the callback
    // cannot outlive it
    if (pending == nullptr) {
        return 1;
    }

    // The call is over; release its slot before the request is answered or destroyed
    if (pending->slot != nullptr) {
        sd_bus_slot_unref(pending->slot);
        pending->slot = nullptr;
    }

    if (reply == nullptr) {
        const char *name = ret_error != nullptr && ret_error->name != nullptr ? ret_error->name : ERROR_ACCESS_DENIED;
        const char *message =
                ret_error != nullptr && ret_error->message != nullptr ? ret_error->message : "Polkit check failed";
        warnlog(g_logger, "Denying access: the Polkit call returned no reply");
        self->reply_error(pending->request, name, message);
        self->m_pending.reset();
        return 1;
    }

    if (sd_bus_message_is_method_error(reply, nullptr)) {
        const sd_bus_error *error = sd_bus_message_get_error(reply);
        const char *name = error != nullptr && error->name != nullptr ? error->name : ERROR_ACCESS_DENIED;
        const char *message = error != nullptr && error->message != nullptr ? error->message : "Polkit check failed";
        errlog(g_logger, "Polkit returned an error: {}: {}", name, message);
        self->reply_error(pending->request, name, message);
        self->m_pending.reset();
        return 1;
    }

    int authorized = 0;
    // The challenge flag is part of the reply but not used by the daemon
    int is_challenge = 0;
    // The reply body is a (bba{ss}) structure; skip the empty details array
    int r = sd_bus_message_enter_container(reply, SD_BUS_TYPE_STRUCT, "bba{ss}");
    if (r >= 0) {
        r = sd_bus_message_read(reply, "bb", &authorized, &is_challenge);
    }
    if (r >= 0) {
        r = sd_bus_message_skip(reply, "a{ss}");
    }
    if (r >= 0) {
        r = sd_bus_message_exit_container(reply);
    }
    if (r < 0) {
        errlog(g_logger, "Failed to read the Polkit reply: {}", strerror(-r));
        self->reply_error(pending->request, ERROR_ACCESS_DENIED, "Failed to read the Polkit reply");
        self->m_pending.reset();
        return 1;
    }

    if (!authorized) {
        warnlog(g_logger, "Polkit denied the request");
        self->reply_error(pending->request, ERROR_ACCESS_DENIED, "Not authorized to control the VPN");
        self->m_pending.reset();
        return 1;
    }
    // `perform()` owns the request from here: it either answers it directly or finishes it in the
    // worker's completion handler.
    self->perform(*pending);
    return 1;
}

bool Daemon::caller_is_root(sd_bus_message *m) const {
    sd_bus_creds *creds = nullptr;
    if (sd_bus_query_sender_creds(m, SD_BUS_CREDS_UID, &creds) < 0) {
        return false;
    }
    uid_t uid = (uid_t) -1;
    bool root = sd_bus_creds_get_uid(creds, &uid) >= 0 && uid == 0;
    sd_bus_creds_unref(creds);
    return root;
}

// ---------------------------------------------------------------------------
// Client callbacks
// ---------------------------------------------------------------------------

void Daemon::on_state_changed(void *arg, int state) {
    auto *self = static_cast<Daemon *>(arg);
    try {
        self->m_bridge.push([self, state]() {
            self->handle_state_changed(state);
        });
    } catch (const std::exception &e) {
        errlog(g_logger, "Failed to queue the state change: {}", e.what());
    } catch (...) {
        errlog(g_logger, "Failed to queue the state change");
    }
}

void Daemon::on_connection_info(void *arg, const char *json) {
    auto *self = static_cast<Daemon *>(arg);
    try {
        std::string payload = json != nullptr ? json : "";
        self->m_bridge.push([self, payload]() {
            self->handle_connection_info(payload);
        });
    } catch (const std::exception &e) {
        errlog(g_logger, "Failed to queue the connection info: {}", e.what());
    } catch (...) {
        errlog(g_logger, "Failed to queue the connection info");
    }
}

void Daemon::handle_state_changed(int state) {
    infolog(g_logger, "State -> {}", magic_enum::enum_name(static_cast<ag::VpnSessionState>(state)));
    m_state = state;
    emit_state_changed(state);
}

void Daemon::handle_connection_info(const std::string &json) {
    emit_connection_info(json);
}

// ---------------------------------------------------------------------------
// D-Bus signals
// ---------------------------------------------------------------------------

bool Daemon::emit_signal(const char *member, char type, const void *arg, const char *destination) const {
    if (m_bus == nullptr) {
        return false;
    }
    sd_bus_message *signal = nullptr;
    int r = sd_bus_message_new_signal(m_bus, &signal, OBJECT_PATH, INTERFACE_NAME, member);
    if (r >= 0) {
        r = sd_bus_message_append_basic(signal, type, arg);
    }
    if (r >= 0 && destination != nullptr) {
        r = sd_bus_message_set_destination(signal, destination);
    }
    if (r >= 0) {
        r = sd_bus_send(m_bus, signal, nullptr);
    }
    sd_bus_message_unref(signal);
    if (r < 0) {
        errlog(g_logger, "Failed to emit {}: {}", member, strerror(-r));
        return false;
    }
    return true;
}

void Daemon::emit_state_changed(int state) {
    // The state carries no user data, so it stays broadcast for compatibility
    (void) emit_signal(SIGNAL_STATE_CHANGED, 'i', &state, nullptr);
}

void Daemon::emit_connection_info(const std::string &json) {
    // After the bus is gone (shutdown) there is nothing to deliver to and nobody to fail against
    if (m_bus == nullptr || m_owner_sender.empty()) {
        // Telemetry is never broadcast: without an initiator there is nobody to deliver it to
        return;
    }
    if (!emit_signal(SIGNAL_CONNECTION_INFO, 's', json.c_str(), m_owner_sender.c_str())) {
        warnlog(g_logger, "Failed to deliver ConnectionInfo to the session owner; dropping it as a recipient");
        m_owner_sender.clear();
    }
}

// ---------------------------------------------------------------------------
// Event loop
// ---------------------------------------------------------------------------

void Daemon::handle_worker_result(WorkerResult result) {
    switch (result) {
    case WorkerResult::StartDone:
        on_start_finished(m_started.load());
        break;
    case WorkerResult::StopDone:
        on_stop_finished(true);
        break;
    case WorkerResult::StopFailed:
        on_stop_finished(false);
        break;
    case WorkerResult::None:
        break;
    }
}

int Daemon::on_bridge_event(sd_event_source *, int, uint32_t) {
    // The worker completion is consumed before the queued library callbacks, so the session handle
    // is adopted before any state/telemetry event is processed.
    WorkerResult result = m_worker_result.exchange(WorkerResult::None);
    if (result != WorkerResult::None) {
        handle_worker_result(result);
    }
    while (true) {
        m_bridge.drain();
        // A store+wake racing with this drain is acknowledged by it, so the slot must be
        // re-checked afterwards; otherwise such a completion would be lost and the daemon stays
        // busy forever. The drain -> exchange order is critical; it is pinned by
        // EventBridgeTest.WakeFromAQueuedHandlerIsNotLost.
        result = m_worker_result.exchange(WorkerResult::None);
        if (result == WorkerResult::None) {
            return 0;
        }
        handle_worker_result(result);
    }
}

int Daemon::on_signal(sd_event_source *, const struct signalfd_siginfo *, void *userdata) {
    auto *self = static_cast<Daemon *>(userdata);
    // Do not touch the session or the bus here: the teardown runs on the loop thread right after
    // sd_event_loop() returns, where it can wait for the worker and flush final signals
    sd_event_exit(self->m_event, 0);
    return 0;
}

void Daemon::cancel_pending_calls() {
    if (m_pending != nullptr && m_pending->slot != nullptr) {
        sd_bus_slot_unref(m_pending->slot);
        m_pending->slot = nullptr;
    }
}

void Daemon::reply_success(sd_bus_message *m) const {
    if (sd_bus_reply_method_return(m, nullptr) < 0) {
        errlog(g_logger, "Failed to reply to the request");
    }
}

void Daemon::reply_error(sd_bus_message *m, const char *error_name, const std::string &message) const {
    int r = sd_bus_reply_method_errorf(m, error_name, "%s", message.c_str());
    if (r < 0) {
        errlog(g_logger, "Failed to reply with an error: {}", strerror(-r));
    }
}

// ---------------------------------------------------------------------------
// Static trampolines
// ---------------------------------------------------------------------------

int Daemon::method_start_cb(sd_bus_message *m, void *userdata, sd_bus_error *ret_error) {
    return static_cast<Daemon *>(userdata)->on_start(m, ret_error);
}

int Daemon::method_stop_cb(sd_bus_message *m, void *userdata, sd_bus_error *ret_error) {
    return static_cast<Daemon *>(userdata)->on_stop(m, ret_error);
}

int Daemon::method_get_state_cb(sd_bus_message *m, void *userdata, sd_bus_error *ret_error) {
    return static_cast<Daemon *>(userdata)->on_get_state(m, ret_error);
}

int Daemon::on_bridge_event_cb(sd_event_source *source, int fd, uint32_t revents, void *userdata) {
    return static_cast<Daemon *>(userdata)->on_bridge_event(source, fd, revents);
}

int Daemon::on_signal_cb(sd_event_source *source, const struct signalfd_siginfo *si, void *userdata) {
    return static_cast<Daemon *>(userdata)->on_signal(source, si, userdata);
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

int Daemon::fail_start(const std::string &what) {
    errlog(g_logger, "{}", what);
    if (m_bus != nullptr) {
        sd_bus_flush_close_unref(m_bus);
        m_bus = nullptr;
    }
    if (m_event != nullptr) {
        sd_event_unref(m_event);
        m_event = nullptr;
    }
    return 1;
}

int Daemon::run() {
    int r = sd_event_default(&m_event);
    if (r < 0) {
        return fail_start(std::string("Failed to allocate the event loop: ") + strerror(-r));
    }

    if (m_session_bus) {
        r = sd_bus_open_user(&m_bus);
    } else {
        r = sd_bus_open_system(&m_bus);
    }
    if (r < 0) {
        return fail_start(std::string("Failed to connect to the bus: ") + strerror(-r));
    }

    // Exit when the bus goes away so that systemd restarts the daemon
    if (sd_bus_set_exit_on_disconnect(m_bus, true) < 0) {
        warnlog(g_logger, "Failed to enable exit on disconnect");
    }
    // sd-bus closes the bus automatically when the event loop exits. The teardown below must still
    // emit the final state changes and answer the in-flight request, so it closes the bus itself
    if (sd_bus_set_close_on_exit(m_bus, false) < 0) {
        warnlog(g_logger, "Failed to disable close on exit");
    }

    r = sd_bus_attach_event(m_bus, m_event, SD_EVENT_PRIORITY_NORMAL);
    if (r < 0) {
        return fail_start(std::string("Failed to attach the bus to the event loop: ") + strerror(-r));
    }

    if (m_bridge.fd() < 0) {
        return fail_start("Failed to create the event bridge");
    }

    // Wake up the loop whenever the library or a worker thread queues a handler
    r = sd_event_add_io(m_event, nullptr, m_bridge.fd(), EPOLLIN, on_bridge_event_cb, this);
    if (r < 0) {
        return fail_start(std::string("Failed to subscribe to the event bridge: ") + strerror(-r));
    }

    r = sd_bus_add_object_vtable(m_bus, nullptr, OBJECT_PATH, INTERFACE_NAME, m_vtable, this);
    if (r < 0) {
        return fail_start(std::string("Failed to register the object vtable: ") + strerror(-r));
    }

    r = sd_bus_request_name(m_bus, BUS_NAME, 0);
    if (r < 0) {
        return fail_start(std::string("Failed to acquire the bus name '") + BUS_NAME + "': " + strerror(-r));
    }

    // sd-event receives signals through signalfd, so they must be blocked first
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &mask, nullptr);

    r = sd_event_add_signal(m_event, nullptr, SIGINT, on_signal_cb, this);
    if (r < 0) {
        return fail_start(std::string("Failed to subscribe to SIGINT: ") + strerror(-r));
    }
    r = sd_event_add_signal(m_event, nullptr, SIGTERM, on_signal_cb, this);
    if (r < 0) {
        return fail_start(std::string("Failed to subscribe to SIGTERM: ") + strerror(-r));
    }

    sd_notify(0, "READY=1\nSTATUS=TrustTunnel daemon running");
    infolog(g_logger, "Service ready at {} {}", BUS_NAME, OBJECT_PATH);

    r = sd_event_loop(m_event);

    sd_notify(0, "STOPPING=1");
    teardown();

    if (r != 0) {
        warnlog(g_logger, "Daemon event loop exited with code {}", r);
    } else {
        infolog(g_logger, "Daemon exited gracefully");
    }
    // sd_event_exit() passes its code through sd_event_loop(), so a positive value must not be
    // turned into a success exit status (otherwise systemd would not restart the daemon)
    return r == 0 ? 0 : 1;
}

} // namespace ag::trusttunnel_linux
