#pragma once

#include "vpn/platform.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque error object returned through the `out_error` parameter. */
typedef struct SubscriptionFfiError trusttunnel_subscription_error;

/**
 * Fetch the subscription document from the URL stored in the `[endpoint.subscription]` table of the
 * given `[endpoint]` TOML fragment and merge it back into the fragment, the same way the
 * `trusttunnel_client --refresh` flow updates a full config.
 * @param endpoint_toml The `[endpoint]` TOML section holding the subscription URL.
 * @param out_error If non-NULL, receives on failure an error object the caller MUST free with
 *        `trusttunnel_free_subscription_error()`; set to NULL on success.
 * @return On success, a heap-allocated updated `[endpoint]` TOML section the caller MUST free with
 *         `trusttunnel_free_subscription_string()`. On failure, NULL. Blocks for the duration of
 *         the request.
 */
WIN_EXPORT char *trusttunnel_fetch_and_apply_subscription(
        const char *endpoint_toml, trusttunnel_subscription_error **out_error);

/**
 * Free a string returned by `trusttunnel_fetch_and_apply_subscription()`. Passing NULL is safe and
 * has no effect.
 */
WIN_EXPORT void trusttunnel_free_subscription_string(char *str);

/**
 * Borrow the stable machine-readable code of an error object. Valid until the error is freed.
 *
 * The set is a closed contract: "no_subscription", "invalid_url", "invalid_credentials",
 * "subscription_disabled", "server_error", "network_error", "invalid_document", "unsupported_version",
 * "invalid_config", and "internal_error".
 */
WIN_EXPORT const char *trusttunnel_get_subscription_error_code(const trusttunnel_subscription_error *error);

/**
 * Borrow the diagnostic of an error object. Valid until the error is freed. The message never
 * contains the subscription URL or credentials.
 */
WIN_EXPORT const char *trusttunnel_get_subscription_error_message(const trusttunnel_subscription_error *error);

/**
 * Free an error object returned by `trusttunnel_fetch_and_apply_subscription()`. Passing NULL is
 * safe and has no effect.
 */
WIN_EXPORT void trusttunnel_free_subscription_error(trusttunnel_subscription_error *error);

#ifdef __cplusplus
} // extern "C"
#endif
