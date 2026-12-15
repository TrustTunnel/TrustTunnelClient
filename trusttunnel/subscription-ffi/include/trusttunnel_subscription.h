#pragma once

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque error object returned in the error out-parameter. */
typedef struct SubscriptionFfiError SubscriptionFfiError;

/**
 * Fetch the subscription document for the endpoint described by the endpoint
 * TOML fragment (a document with an [endpoint] table) and return the raw
 * validated JSON body. The subscription URL, the certificate pin (gated by
 * the endpoint hostname) and the verification policy are read from the
 * endpoint. Blocks for the request duration.
 * @param endpoint_toml NUL-terminated TOML endpoint fragment.
 * @param error if non-null, receives a heap-allocated error on failure;
 *        free it with trusttunnel_subscription_error_free. The message never
 *        contains the subscription URL or credentials.
 * @return a heap-allocated string on success, to be freed with
 *         trusttunnel_subscription_string_free; NULL on failure.
 */
char *trusttunnel_subscription_fetch_for_endpoint(const char *endpoint_toml, SubscriptionFfiError **error);

/**
 * Merge the subscription document (as returned by
 * trusttunnel_subscription_fetch_for_endpoint) into the endpoint TOML
 * fragment and return the updated fragment. Comments, key order and unknown
 * keys are preserved.
 * @param endpoint_toml NUL-terminated TOML endpoint fragment.
 * @param subscription_json NUL-terminated subscription document.
 * @param error if non-null, receives a heap-allocated error on failure;
 *        free it with trusttunnel_subscription_error_free.
 * @return a heap-allocated string on success, to be freed with
 *         trusttunnel_subscription_string_free; NULL on failure.
 */
char *trusttunnel_subscription_apply_endpoint(
        const char *endpoint_toml, const char *subscription_json, SubscriptionFfiError **error);

/**
 * Extract the [endpoint] subtree of the config text as a standalone TOML
 * document. The subtree keeps its comments and unknown keys.
 * @param config_text NUL-terminated TOML config.
 * @param error if non-null, receives a heap-allocated error on failure;
 *        free it with trusttunnel_subscription_error_free.
 * @return a heap-allocated string on success, to be freed with
 *         trusttunnel_subscription_string_free; NULL on failure.
 */
char *trusttunnel_subscription_extract_endpoint(const char *config_text, SubscriptionFfiError **error);

/**
 * Replace the config's [endpoint] subtree with the one from the endpoint
 * fragment and return the updated config. Everything else in the config —
 * comments, key order, unknown keys — is preserved.
 * @param config_text NUL-terminated TOML config.
 * @param endpoint_toml NUL-terminated TOML endpoint fragment.
 * @param error if non-null, receives a heap-allocated error on failure;
 *        free it with trusttunnel_subscription_error_free.
 * @return a heap-allocated string on success, to be freed with
 *         trusttunnel_subscription_string_free; NULL on failure.
 */
char *trusttunnel_subscription_replace_endpoint(
        const char *config_text, const char *endpoint_toml, SubscriptionFfiError **error);

/**
 * Replace the file at `path` with `content` atomically, preserving the
 * original permission mode. The file must already exist — it is never
 * created.
 * @param path NUL-terminated file path.
 * @param content NUL-terminated new file content.
 * @param error if non-null, receives a heap-allocated error on failure;
 *        free it with trusttunnel_subscription_error_free.
 * @return true on success, false on failure.
 */
bool trusttunnel_subscription_replace_file_atomic(const char *path, const char *content, SubscriptionFfiError **error);

/**
 * Free a string returned by a function in this library. Safe to call with
 * NULL.
 */
void trusttunnel_subscription_string_free(char *string);

/**
 * Borrow the stable machine-readable code of an error object. Valid until the
 * error is freed.
 *
 * The set is a closed contract consumed by the platform adapters:
 * "no_subscription", "invalid_url", "invalid_credentials",
 * "subscription_disabled", "server_error", "network_error",
 * "invalid_document", "unsupported_version", "invalid_config", and
 * "internal_error".
 */
const char *trusttunnel_subscription_error_code(const SubscriptionFfiError *error);

/**
 * Borrow the diagnostic of an error object. Valid until the error is freed.
 * The message never contains the subscription URL or credentials.
 */
const char *trusttunnel_subscription_error_message(const SubscriptionFfiError *error);

/**
 * Free an error object. Safe to call with NULL.
 */
void trusttunnel_subscription_error_free(SubscriptionFfiError *error);

#ifdef __cplusplus
} // extern "C"
#endif
