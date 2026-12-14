#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Domain of the errors produced by `TrustTunnelSubscription`.
FOUNDATION_EXPORT NSErrorDomain const TrustTunnelSubscriptionErrorDomain;

/// `userInfo` key carrying the stable machine-readable error code.
///
/// The set is a closed contract consumed by the platform adapters:
/// `no_subscription`, `invalid_url`, `invalid_credentials`,
/// `subscription_disabled`, `server_error`, `network_error`,
/// `invalid_document`, `unsupported_version`, `invalid_config`, and
/// `internal_error`.
FOUNDATION_EXPORT NSErrorUserInfoKey const TrustTunnelSubscriptionErrorCodeKey;

/**
 * Provides subscription refresh for TrustTunnel endpoint configurations.
 */
@interface TrustTunnelSubscription : NSObject

/**
 * Fetch the subscription document from the URL stored in the `[endpoint.subscription]`
 * table of the given endpoint configuration and merge it back into it.
 *
 * @param endpointToml A TOML string beginning with `[endpoint]` that holds an
 *                     `[endpoint.subscription]` section with the subscription URL.
 * @param error        On failure, populated with a descriptive error. The
 *                     numeric `code` is not meaningful; the stable failure code
 *                     is in `userInfo[TrustTunnelSubscriptionErrorCodeKey]`.
 * @return The updated TOML string beginning with `[endpoint]`, with the fetched
 *         subscription parameters applied, or nil on failure. Blocks for the
 *         duration of the request.
 */
+ (nullable NSString *)fetchAndApplySubscription:(NSString *)endpointToml error:(NSError *_Nullable *_Nullable)error;

@end

NS_ASSUME_NONNULL_END
