package com.linkpehle.universal

import java.time.Instant

/**
 * Common evidence model for every analysis layer (Phase 2.1).
 *
 *  - [completed] = the check really ran. A check that did not run is UNKNOWN, never CLEAN.
 *  - [Outcome.NEGATIVE] = the check ran and found nothing. It is not a safety guarantee.
 *  - [Severity] is qualitative only. There are no percentages or safety scores anywhere.
 */
enum class FindingCategory { URL_STRUCTURE, IDENTITY, THREAT_INTEL, REDIRECT, PAGE_BEHAVIOUR }

enum class Outcome { POSITIVE, NEGATIVE, UNKNOWN }

enum class Severity { NONE, WEAK, MEDIUM, STRONG }

enum class Reliability {
    /** Reliable threat intelligence that names the exact destination. */
    CONFIRMED_THREAT_INTEL,
    /** Reputation or domain-level listing. Weak on its own. */
    WEAK_REPUTATION,
    /** Ownership supported by a verified registry entry with official sources. */
    REGISTRY_VERIFIED,
    /** A fact read from the submitted link or from content that was really retrieved. */
    OBSERVED_FACT,
    /** A local heuristic. Useful as a reason to check, never as proof. */
    HEURISTIC,
    /** The check did not run, so there is no evidence either way. */
    NOT_AVAILABLE
}

data class Finding(
    val category: FindingCategory,
    val title: String,
    val description: String,
    val source: String,
    val observedAt: Instant?,
    val reliability: Reliability,
    val completed: Boolean,
    val outcome: Outcome,
    val severity: Severity,
    val evidence: List<String> = emptyList()
) {
    init {
        require(completed || outcome == Outcome.UNKNOWN) { "a check that did not complete must be UNKNOWN: $title" }
        require(!completed || reliability != Reliability.NOT_AVAILABLE) { "completed check needs a reliability: $title" }
    }
}
