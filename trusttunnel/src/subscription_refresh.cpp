#include "vpn/trusttunnel/subscription_refresh.h"

#include <cerrno>
#include <common/defs.h>
#include <common/logger.h>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>

#include "trusttunnel_subscription.h"

namespace ag {

static Logger g_logger("SUBSCRIPTION_REFRESH");

using FfiString = UniquePtr<char, &trusttunnel_subscription_string_free>;

/**
 * Read the whole file at `path`. On failure return an empty optional.
 */
static std::optional<std::string> read_text_file(const std::string &path) {
    errno = 0;
    std::ifstream stream(path, std::ios::binary);
    std::ostringstream content;
    if (stream) {
        content << stream.rdbuf();
    }
    if (!stream) {
        errlog(g_logger, "Failed to read file '{}': {}", path, std::strerror(errno));
        return std::nullopt;
    }
    return content.str();
}

/**
 * Print the diagnostic carried by `error` and free it.
 */
static void print_and_free_error(SubscriptionFfiError *error) {
    errlog(g_logger, "Refresh failed: {}", trusttunnel_subscription_error_message(error));
    trusttunnel_subscription_error_free(error);
}

int run_subscription_refresh(const std::string &config_path) {
    std::optional<std::string> config_text = read_text_file(config_path);
    if (!config_text) {
        errlog(g_logger, "Refresh failed: Cannot read config file '{}'", config_path);
        return 1;
    }

    SubscriptionFfiError *error = nullptr;
    FfiString endpoint{trusttunnel_subscription_extract_endpoint(config_text->c_str(), &error)};
    if (!endpoint) {
        print_and_free_error(error);
        return 1;
    }

    FfiString json{trusttunnel_subscription_fetch_for_endpoint(endpoint.get(), &error)};
    if (!json) {
        print_and_free_error(error);
        return 1;
    }

    FfiString updated_endpoint{trusttunnel_subscription_apply_endpoint(endpoint.get(), json.get(), &error)};
    if (!updated_endpoint) {
        print_and_free_error(error);
        return 1;
    }

    FfiString updated{trusttunnel_subscription_replace_endpoint(config_text->c_str(), updated_endpoint.get(), &error)};
    if (!updated) {
        print_and_free_error(error);
        return 1;
    }

    if (!trusttunnel_subscription_replace_file_atomic(config_path.c_str(), updated.get(), &error)) {
        print_and_free_error(error);
        return 1;
    }

    infolog(g_logger, "Configuration refreshed from the subscription URL");
    return 0;
}

} // namespace ag
