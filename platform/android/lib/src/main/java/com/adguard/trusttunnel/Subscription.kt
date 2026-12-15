package com.adguard.trusttunnel

object Subscription {

    init {
        System.loadLibrary("trusttunnel_android")
    }

    /**
     * Fetch the subscription document from the URL stored in the `[endpoint.subscription]`
     * table and merge it back into the endpoint configuration.
     *
     * @param endpointToml A TOML string beginning with `[endpoint]` that holds an
     *         `[endpoint.subscription]` section with the subscription URL.
     * @return The updated TOML string beginning with `[endpoint]`, with the fetched
     *         subscription parameters applied. Blocks until the request completes.
     * @throws SubscriptionException if the subscription cannot be fetched or applied.
     *         [SubscriptionException.code] carries a stable machine-readable failure
     *         code and is safe to branch on.
     */
    @JvmStatic
    @Throws(SubscriptionException::class)
    external fun fetchAndApply(endpointToml: String): String
}
