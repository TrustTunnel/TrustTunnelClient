#ifdef __APPLE__
#include <TargetConditionals.h>
#endif

#if defined(__APPLE__) && !TARGET_OS_IPHONE

#include "vpn/trusttunnel/trusttunnel_sysext.h"

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <CoreFoundation/CoreFoundation.h>

#include "common/base64.h"
#include "common/logger.h"

using namespace ag; // NOLINT(google-build-using-namespace)

static const Logger g_logger("TRUSTTUNNEL_CLIENT_SYSEXT"); // NOLINT(readability-identifier-naming)

/// Host app command that activates the system extension after the bundle has been staged.
static constexpr std::string_view HOST_APP_INSTALL_COMMAND = "install";
/// Host app command that deactivates the system extension before the bundle is removed.
static constexpr std::string_view HOST_APP_UNINSTALL_COMMAND = "uninstall";
/// Start command that requires additional `config` and `config-bookmark` arguments.
static constexpr std::string_view HOST_APP_START_COMMAND = "start";

/**
 * Serialize a bookmark of the given directory. A plain bookmark (no security-scope creation
 * options) embeds an implicit security scope, so resolving it in the sandboxed host app grants
 * access to the directory.
 * @return Base64-encoded bookmark data, or `std::nullopt` on failure (the reason is logged).
 */
static std::optional<std::string> encode_directory_bookmark(const std::filesystem::path &directory) {
    std::string path = directory.string();
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault,
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
            reinterpret_cast<const UInt8 *>(path.data()), static_cast<CFIndex>(path.size()), true);
    if (url == nullptr) {
        errlog(g_logger, "Failed to create a URL for the config directory '{}'", path);
        return std::nullopt;
    }
    CFErrorRef error = nullptr;
    CFDataRef bookmark = CFURLCreateBookmarkData(kCFAllocatorDefault, url, 0, nullptr, nullptr, &error);
    CFRelease(url);
    if (bookmark == nullptr) {
        const CFIndex code = error != nullptr ? CFErrorGetCode(error) : 0;
        if (error != nullptr) {
            CFRelease(error);
        }
        errlog(g_logger, "Failed to create bookmark data for the config directory '{}' (error {})", path, code);
        return std::nullopt;
    }
    const Uint8View bytes{CFDataGetBytePtr(bookmark), static_cast<size_t>(CFDataGetLength(bookmark))};
    std::string encoded = ag::encode_to_base64(bytes, false);
    CFRelease(bookmark);
    return encoded;
}

std::filesystem::path ag::default_shipped_bundle_location() {
    return executable_dir() / TRUSTTUNNEL_SYSEXT_BUNDLE_NAME;
}

std::filesystem::path ag::default_install_location() {
    return std::filesystem::path(SYSEXT_HOST_APP_INSTALL_DIR) / TRUSTTUNNEL_SYSEXT_BUNDLE_NAME;
}

TrustTunnelSysextController::TrustTunnelSysextController(std::filesystem::path shipped_bundle,
        std::filesystem::path install_location, std::unique_ptr<ProcessRunner> runner)
        : m_controller(SysextApp{std::move(shipped_bundle), std::move(install_location),
                               std::string(TRUSTTUNNEL_SYSEXT_BINARY_NAME)},
                  std::move(runner)) {
}

bool TrustTunnelSysextController::run(std::string_view command, const std::string &config_path) {
    if (command.empty()) {
        errlog(g_logger, "A --sysext subcommand is required; expected one of: install, start, stop, status, uninstall");
        return false;
    }

    if (command == HOST_APP_INSTALL_COMMAND) {
        if (!m_controller.stage_host_app()) {
            errlog(g_logger, "Failed to stage the host app bundle, cannot install the system extension");
            return false;
        }
        return m_controller.run_app({std::string(command)});
    }

    if (command == HOST_APP_UNINSTALL_COMMAND) {
        if (!m_controller.run_app({std::string(command)})) {
            return false;
        }
        return m_controller.remove_install_location_bundle();
    }

    std::vector<std::string> arguments{std::string(command)};
    if (command == HOST_APP_START_COMMAND && !config_path.empty()) {
        // Use the same absolute, lexically normalized path form as the rest of the CLI.
        const std::filesystem::path absolute_config = std::filesystem::absolute(config_path).lexically_normal();
        // The host app is sandboxed, so it cannot read the config directory by path alone.
        // Hand it a bookmark of the directory instead: resolving the bookmark grants implicit
        // access to the directory.
        const std::optional<std::string> bookmark = encode_directory_bookmark(absolute_config.parent_path());
        if (!bookmark) {
            return false;
        }
        arguments.emplace_back("--config");
        arguments.push_back(absolute_config.string());
        arguments.emplace_back("--config-bookmark");
        arguments.push_back(*bookmark);
    }
    return m_controller.run_app(std::move(arguments));
}

#endif // defined(__APPLE__) && !TARGET_OS_IPHONE
