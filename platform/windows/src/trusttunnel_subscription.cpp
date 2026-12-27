#include "trusttunnel/trusttunnel_subscription.h"

#include "common/logger.h"
#include "trusttunnel_subscription.h"

static ag::Logger g_logger{"SUBSCRIPTION"};

/// Log the failure to `action` a subscription and hand `error` over to the caller through `out_error`, or free it
/// if the caller does not want it.
static void hand_over_error(
        const char *action, SubscriptionFfiError *error, trusttunnel_subscription_error **out_error) {
    errlog(g_logger, "Failed to {} a subscription: {}: {}", action, trusttunnel_subscription_error_code(error),
            trusttunnel_subscription_error_message(error));
    if (out_error != nullptr) {
        *out_error = error;
    } else {
        trusttunnel_subscription_error_free(error);
    }
}

char *trusttunnel_fetch_and_apply_subscription(const char *endpoint_toml, trusttunnel_subscription_error **out_error) {
    if (out_error != nullptr) {
        *out_error = nullptr;
    }

    SubscriptionFfiError *error = nullptr;
    char *json = trusttunnel_subscription_fetch_for_endpoint(endpoint_toml, &error);
    if (json == nullptr) {
        hand_over_error("fetch", error, out_error);
        return nullptr;
    }

    char *updated = trusttunnel_subscription_apply_endpoint(endpoint_toml, json, &error);
    trusttunnel_subscription_string_free(json);
    if (updated == nullptr) {
        hand_over_error("apply", error, out_error);
        return nullptr;
    }
    return updated;
}

void trusttunnel_free_subscription_string(char *str) {
    trusttunnel_subscription_string_free(str);
}

const char *trusttunnel_get_subscription_error_code(const trusttunnel_subscription_error *error) {
    return trusttunnel_subscription_error_code(error);
}

const char *trusttunnel_get_subscription_error_message(const trusttunnel_subscription_error *error) {
    return trusttunnel_subscription_error_message(error);
}

void trusttunnel_free_subscription_error(trusttunnel_subscription_error *error) {
    trusttunnel_subscription_error_free(error);
}
