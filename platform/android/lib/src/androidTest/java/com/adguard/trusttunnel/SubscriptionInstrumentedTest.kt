package com.adguard.trusttunnel

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SubscriptionInstrumentedTest {
    @Test
    fun failure_is_thrown_with_its_code() {
        val exception = assertThrows(SubscriptionException::class.java) {
            Subscription.fetchAndApply(ENDPOINT_WITHOUT_SUBSCRIPTION)
        }

        assertEquals("no_subscription", exception.code)
        assertEquals("No subscription URL configured.", exception.message)
    }

    companion object {
        const val ENDPOINT_WITHOUT_SUBSCRIPTION = "[endpoint]\n" +
            "hostname = \"vpn.example.com\"\n" +
            "addresses = [\"1.1.1.1:443\"]\n" +
            "username = \"alice\"\n" +
            "password = \"secret\"\n"
    }
}
