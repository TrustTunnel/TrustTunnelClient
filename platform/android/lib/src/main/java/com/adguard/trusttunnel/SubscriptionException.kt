package com.adguard.trusttunnel

/**
 * Thrown when fetching or applying a subscription fails.
 *
 * @property code Stable machine-readable failure code. One of `no_subscription`,
 *         `invalid_url`, `invalid_credentials`, `subscription_disabled`,
 *         `server_error`, `network_error`, `invalid_document`,
 *         `unsupported_version`, `invalid_config`, or `internal_error`. The set
 *         is a closed contract.
 * @property message Human-readable diagnostic. It never contains the
 *         subscription URL or credentials.
 */
class SubscriptionException(
    val code: String,
    message: String,
) : Exception(message)
