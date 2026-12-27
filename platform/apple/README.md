# Apple framework adapter for TrustTunnelClient

## Subscription API

`TrustTunnelSubscription.fetchAndApplySubscription:error:` returns the updated `[endpoint]` TOML or sets an `NSError` in `TrustTunnelSubscriptionErrorDomain`. The stable machine-readable code is in `userInfo[TrustTunnelSubscriptionErrorCodeKey]`; see [Subscription error codes](../README.md#subscription-error-codes). The localized description never contains the subscription URL or credentials.

## Building

```code
# ensure cwd is a root adapter folder
cd platform/apple

./build_framework.sh
# or for debug build:
# ./build_framework.sh -debug

ls Frameworks
```
