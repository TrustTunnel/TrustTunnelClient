#import "Subscription.h"

#include "common/logger.h"
#include "trusttunnel_subscription.h"

static ag::Logger g_logger{"SUBSCRIPTION"};

NSErrorDomain const TrustTunnelSubscriptionErrorDomain = @"com.adguard.TrustTunnel.Subscription";
NSErrorUserInfoKey const TrustTunnelSubscriptionErrorCodeKey = @"com.adguard.TrustTunnel.SubscriptionErrorCode";

/// Log the failure to `action` a subscription, copy `ffiError` into `*error` if requested, and free `ffiError`.
static void report_error(const char *action, SubscriptionFfiError *ffiError, NSError **error) {
    errlog(g_logger, "Failed to {} a subscription: {}: {}", action, trusttunnel_subscription_error_code(ffiError),
           trusttunnel_subscription_error_message(ffiError));
    if (error) {
        // The numeric code is deliberately unused: the stable code lives in
        // userInfo so consumers can forward it without a numeric-to-string table.
        *error = [NSError
                errorWithDomain:TrustTunnelSubscriptionErrorDomain
                           code:0
                       userInfo:@{
                           NSLocalizedDescriptionKey :
                                   [NSString stringWithUTF8String:trusttunnel_subscription_error_message(ffiError)],
                           TrustTunnelSubscriptionErrorCodeKey :
                                   [NSString stringWithUTF8String:trusttunnel_subscription_error_code(ffiError)],
                       }];
    }
    trusttunnel_subscription_error_free(ffiError);
}

@implementation TrustTunnelSubscription

+ (nullable NSString *)fetchAndApplySubscription:(NSString *)endpointToml error:(NSError *_Nullable *_Nullable)error {
    SubscriptionFfiError *ffiError = nullptr;
    char *json = trusttunnel_subscription_fetch_for_endpoint(endpointToml.UTF8String, &ffiError);
    if (json == nullptr) {
        report_error("fetch", ffiError, error);
        return nil;
    }

    char *updated = trusttunnel_subscription_apply_endpoint(endpointToml.UTF8String, json, &ffiError);
    trusttunnel_subscription_string_free(json);
    if (updated == nullptr) {
        report_error("apply", ffiError, error);
        return nil;
    }

    NSString *result = [NSString stringWithUTF8String:updated];
    trusttunnel_subscription_string_free(updated);
    return result;
}

@end
