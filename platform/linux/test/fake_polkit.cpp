// A minimal stand-in for polkitd used by the daemon smoke test.
//
// It owns the org.freedesktop.PolicyKit1 name, validates the CheckAuthorization request and
// answers with the configured verdict, so the test can confirm that the daemon really talks to
// Polkit and sends the request in the shape the real authority expects.
//
// Modes: --allow (default), --deny, --error, --delay N (answer after N seconds).

#include <pthread.h>
#include <signal.h>

#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <systemd/sd-bus.h>
#include <systemd/sd-event.h>

static constexpr const char *BUS_NAME = "org.freedesktop.PolicyKit1";
static constexpr const char *OBJECT_PATH = "/org/freedesktop/PolicyKit1/Authority";
static constexpr const char *INTERFACE_NAME = "org.freedesktop.PolicyKit1.Authority";
static constexpr const char *ACTION_ID = "com.adguard.TrustTunnel.vpn.control";

static bool g_allow = true;
static bool g_error = false;
static unsigned g_delay_seconds = 0;
static sd_bus *g_bus = nullptr;
static sd_event *g_event = nullptr;

/// A reply postponed by --delay; keeps the request alive until the timer fires.
struct DelayedReply {
    sd_bus_message *request = nullptr;
    sd_event_source *timer = nullptr;
    bool allow = true;
    bool error = false;
};

static int on_delay_elapsed(sd_event_source *, uint64_t, void *userdata) {
    auto *reply = static_cast<DelayedReply *>(userdata);
    if (reply->timer != nullptr) {
        sd_event_source_unref(reply->timer);
        reply->timer = nullptr;
    }
    if (reply->error) {
        sd_bus_reply_method_errorf(reply->request, "org.freedesktop.PolicyKit1.Error.Failed", "Simulated failure");
    } else {
        sd_bus_message *message = nullptr;
        if (sd_bus_message_new_method_return(reply->request, &message) >= 0) {
            sd_bus_message_open_container(message, SD_BUS_TYPE_STRUCT, "bba{ss}");
            sd_bus_message_append(message, "bb", reply->allow ? 1 : 0, 0);
            sd_bus_message_open_container(message, SD_BUS_TYPE_ARRAY, "{ss}");
            sd_bus_message_close_container(message); // a{ss}
            sd_bus_message_close_container(message); // (bba{ss})
            sd_bus_send(g_bus, message, nullptr);
            sd_bus_message_unref(message);
        }
    }
    sd_bus_message_unref(reply->request);
    delete reply;
    return 0;
}

/// Validate the request and answer it, or schedule a delayed answer.
static int on_check_authorization(sd_bus_message *m, void *, sd_bus_error *ret_error) {
    // Read the request body: (sa{sv})sa{ss}us
    std::string kind;
    std::string subject_name;
    std::string action;
    uint32_t flags = 0;

    int r = sd_bus_message_enter_container(m, SD_BUS_TYPE_STRUCT, "sa{sv}");
    if (r >= 0) {
        const char *value = nullptr;
        if (sd_bus_message_read(m, "s", &value) >= 0) {
            kind = value != nullptr ? value : "";
        }
    }
    if (r >= 0) {
        r = sd_bus_message_enter_container(m, SD_BUS_TYPE_ARRAY, "{sv}");
    }
    while (r > 0) {
        r = sd_bus_message_enter_container(m, SD_BUS_TYPE_DICT_ENTRY, "sv");
        if (r <= 0) {
            break;
        }
        const char *key = nullptr;
        sd_bus_message_read(m, "s", &key);
        if (key != nullptr && std::strcmp(key, "name") == 0) {
            if (sd_bus_message_enter_container(m, SD_BUS_TYPE_VARIANT, "s") >= 0) {
                const char *value = nullptr;
                sd_bus_message_read(m, "s", &value);
                subject_name = value != nullptr ? value : "";
                sd_bus_message_exit_container(m);
            }
        } else {
            sd_bus_message_skip(m, "v");
        }
        sd_bus_message_exit_container(m); // dict entry
    }
    if (r >= 0) {
        r = sd_bus_message_exit_container(m); // a{sv}
    }
    if (r >= 0) {
        r = sd_bus_message_exit_container(m); // (sa{sv})
    }
    if (r >= 0) {
        const char *value = nullptr;
        if (sd_bus_message_read(m, "s", &value) >= 0) {
            action = value != nullptr ? value : "";
        }
        r = sd_bus_message_skip(m, "a{ss}");
    }
    if (r >= 0) {
        r = sd_bus_message_read(m, "u", &flags);
    }
    if (r >= 0) {
        r = sd_bus_message_skip(m, "s");
    }

    if (r < 0 || kind != "system-bus-name" || subject_name.empty() || action != ACTION_ID || flags != 1) {
        std::cerr << "unexpected CheckAuthorization request: kind=" << kind << " name=" << subject_name
                  << " action=" << action << " flags=" << flags << std::endl;
        return sd_bus_error_setf(ret_error, SD_BUS_ERROR_INVALID_ARGS, "Unexpected request");
    }

    std::cout << "CheckAuthorization request received" << std::endl;

    if (g_delay_seconds > 0) {
        // The message is released when this handler returns; take a reference for the timer
        auto *reply = new DelayedReply{sd_bus_message_ref(m), nullptr, g_allow, g_error};
        uint64_t now = 0;
        if (sd_event_now(g_event, CLOCK_MONOTONIC, &now) < 0) {
            sd_bus_message_unref(reply->request);
            delete reply;
            return sd_bus_error_setf(ret_error, SD_BUS_ERROR_FAILED, "Failed to schedule the reply");
        }
        sd_event_source *timer = nullptr;
        if (sd_event_add_time(g_event, &timer, CLOCK_MONOTONIC,
                    now + static_cast<uint64_t>(g_delay_seconds) * 1000ULL * 1000ULL, 0, on_delay_elapsed, reply)
                < 0) {
            sd_bus_message_unref(reply->request);
            delete reply;
            return sd_bus_error_setf(ret_error, SD_BUS_ERROR_FAILED, "Failed to schedule the reply");
        }
        reply->timer = timer;
        return 1;
    }

    if (g_error) {
        return sd_bus_error_setf(ret_error, "org.freedesktop.PolicyKit1.Error.Failed", "Simulated failure");
    }

    sd_bus_message *reply = nullptr;
    if (sd_bus_message_new_method_return(m, &reply) < 0) {
        return -1;
    }
    sd_bus_message_open_container(reply, SD_BUS_TYPE_STRUCT, "bba{ss}");
    sd_bus_message_append(reply, "bb", g_allow ? 1 : 0, 0);
    sd_bus_message_open_container(reply, SD_BUS_TYPE_ARRAY, "{ss}");
    sd_bus_message_close_container(reply); // a{ss}
    sd_bus_message_close_container(reply); // (bba{ss})
    sd_bus_send(g_bus, reply, nullptr);
    sd_bus_message_unref(reply);
    return 1;
}

static int on_signal(sd_event_source *, const struct signalfd_siginfo *, void *userdata) {
    sd_event_exit(static_cast<sd_event *>(userdata), 0);
    return 0;
}

static const sd_bus_vtable g_vtable[] = {
        SD_BUS_VTABLE_START(0),
        SD_BUS_METHOD("CheckAuthorization", "(sa{sv})sa{ss}us", "(bba{ss})", on_check_authorization,
                SD_BUS_VTABLE_UNPRIVILEGED),
        SD_BUS_VTABLE_END,
};

int main(int argc, char **argv) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--allow") {
            g_allow = true;
        } else if (arg == "--deny") {
            g_allow = false;
        } else if (arg == "--error") {
            g_error = true;
        } else if (arg == "--delay" && i + 1 < argc) {
            try {
                g_delay_seconds = static_cast<unsigned>(std::stoul(argv[++i]));
            } catch (const std::exception &) {
                std::cerr << "Invalid --delay value: " << argv[i] << std::endl;
                return 1;
            }
        }
    }

    if (sd_event_default(&g_event) < 0) {
        std::cerr << "Failed to create the event loop" << std::endl;
        return 1;
    }

    if (sd_bus_open_system(&g_bus) < 0) {
        std::cerr << "Failed to connect to the system bus" << std::endl;
        return 1;
    }
    sd_bus_attach_event(g_bus, g_event, SD_EVENT_PRIORITY_NORMAL);

    if (sd_bus_add_object_vtable(g_bus, nullptr, OBJECT_PATH, INTERFACE_NAME, g_vtable, nullptr) < 0) {
        std::cerr << "Failed to register the vtable" << std::endl;
        return 1;
    }
    if (sd_bus_request_name(g_bus, BUS_NAME, 0) < 0) {
        std::cerr << "Failed to acquire the bus name" << std::endl;
        return 1;
    }

    std::cout << "fake polkitd: allow=" << (g_allow ? 1 : 0) << " error=" << (g_error ? 1 : 0)
              << " delay=" << g_delay_seconds << std::endl;

    // Terminate on SIGINT/SIGTERM through signalfd, like the daemon does
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &mask, nullptr);
    sd_event_add_signal(g_event, nullptr, SIGINT, on_signal, g_event);
    sd_event_add_signal(g_event, nullptr, SIGTERM, on_signal, g_event);

    int r = sd_event_loop(g_event);
    sd_bus_flush_close_unref(g_bus);
    sd_event_unref(g_event);
    return r == 0 ? 0 : 1;
}
