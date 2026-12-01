#include <iostream>
#include <string>

#include "common/logger.h"
#include "daemon/daemon.h"

namespace ag::trusttunnel_linux {

static void print_usage(const char *prog_name) {
    std::cerr << "Usage: " << prog_name << " [OPTIONS]\n"
              << "Options:\n"
              << "  --system         Connect to system D-Bus (default)\n"
              << "  --session, -s    Connect to session/user D-Bus\n"
              << "  --help, -h       Show this help message\n";
}

} // namespace ag::trusttunnel_linux

int main(int argc, char **argv) {
    using namespace ag::trusttunnel_linux;

    bool use_session_bus = false;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--session" || arg == "-s") {
            use_session_bus = true;
        } else if (arg == "--system") {
            use_session_bus = false;
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            errlog(g_logger, "Unknown argument: {}", arg);
            print_usage(argv[0]);
            return 1;
        }
    }

    infolog(g_logger, "Starting daemon ({})...", use_session_bus ? "session bus" : "system bus");
    if (use_session_bus) {
        warnlog(g_logger,
                "Running on the session bus: Polkit authorization is disabled, any local user can control the VPN");
    }
    Daemon daemon(use_session_bus);
    return daemon.run();
}
