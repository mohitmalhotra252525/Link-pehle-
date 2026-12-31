package com.linkpehle.universal

import java.time.Instant

/**
 * Provider-independent threat intelligence interface (Layer C).
 *
 * No real provider is bundled. [NoThreatProvider] reports UNAVAILABLE so the app never implies
 * that a threat check happened. Real providers must be added only after their commercial-use terms,
 * cost and privacy impact have been reviewed and approved.
 */
enum class ProviderTrust {
    /** Provider publishes confirmed malicious URLs (exact destination). */
    CONFIRMED_SOURCE,
    /** Provider publishes reputation or domain-level scores. Weak evidence. */
    REPUTATION_ONLY
}

enum class ListingScope { EXACT_URL, DOMAIN }

sealed class ThreatResult {
    data class Listed(val scope: ListingScope, val label: String, val checkedAt: Instant) : ThreatResult()
    data class Clean(val checkedAt: Instant) : ThreatResult()
    data class Unavailable(val reason: String) : ThreatResult()
}

interface ThreatProvider {
    /** Human-readable provider name, shown in every finding that uses it. */
    val name: String
    val trust: ProviderTrust

    /** True when the URL or host is sent to a third party. Requires explicit user consent. */
    val sendsUrlExternally: Boolean

    fun check(url: String, host: String, now: Instant): ThreatResult
}

object NoThreatProvider : ThreatProvider {
    override val name = "No threat provider configured"
    override val trust = ProviderTrust.REPUTATION_ONLY
    override val sendsUrlExternally = false
    override fun check(url: String, host: String, now: Instant): ThreatResult =
        ThreatResult.Unavailable("No threat intelligence provider is configured in this build.")
}

/** Result of one provider check, as recorded for the report. */
data class ThreatCheck(
    val providerName: String,
    val trust: ProviderTrust,
    val result: ThreatResult
)
