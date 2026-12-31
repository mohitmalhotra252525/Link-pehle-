package com.linkpehle.universal

import java.time.Instant

/**
 * TEST FIXTURES ONLY. These providers return results that someone wrote into the test.
 * They are NOT real threat intelligence, and the app never wires them in.
 * Every finding that uses them carries the word FIXTURE in the provider name.
 */
class FixtureProvider(
    override val trust: ProviderTrust,
    private val result: ThreatResult,
    override val sendsUrlExternally: Boolean = false,
    override val name: String = "FIXTURE provider (simulated, not real intelligence)"
) : ThreatProvider {
    var calls = 0
        private set

    override fun check(url: String, host: String, now: Instant): ThreatResult {
        calls++
        return result
    }
}

/** FIXTURE: simulates a provider that crashes. Used to prove the pipeline does not fail open. */
class FixtureThrowingProvider : ThreatProvider {
    override val name = "FIXTURE provider that throws"
    override val trust = ProviderTrust.CONFIRMED_SOURCE
    override val sendsUrlExternally = false
    override fun check(url: String, host: String, now: Instant): ThreatResult =
        throw IllegalStateException("simulated internal error with secret-looking text")
}

object FixtureTime {
    val NOW: Instant = Instant.parse("2026-12-29T10:00:00Z")
}
