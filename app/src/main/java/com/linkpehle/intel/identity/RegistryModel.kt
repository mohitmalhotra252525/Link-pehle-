package com.linkpehle.intel.identity

import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * Data model of the Official Company and Domain Registry (Phase 2).
 *
 * The registry is DATA, kept separate from the matching logic. It is loaded from a versioned text
 * file (see [RegistryParser]). Nothing in this model is fetched from the network.
 *
 * Rules that shape this model:
 *  - A domain counts as official only when its company record is VERIFIED and was verified from an
 *    official source (a [SourceRecord] whose kind is not PUBLIC_CORROBORATION).
 *  - Expiry and staleness are computed from dates on each check. Stored status is never rewritten
 *    by the app.
 *  - PENDING and REVOKED records are kept for transparency but never make a domain official.
 */

/** Status as written in the registry file. */
enum class RegistryStatus { VERIFIED, PENDING, REVOKED }

/** Status as computed for a specific date. */
enum class EffectiveStatus {
    /** Verified and recently reviewed. */
    VERIFIED,
    /** Verified, but the last review is older than the registry's review age. Still used, flagged. */
    VERIFIED_STALE,
    /** Verification has passed its valid_until date. Not used as official. */
    EXPIRED,
    /** Not verified yet. Not used as official. */
    PENDING,
    /** Explicitly revoked by a registry update. Not used as official. */
    REVOKED;

    /** True when the record may be used to establish official ownership. */
    val usable: Boolean get() = this == VERIFIED || this == VERIFIED_STALE
}

enum class DomainRole { PRIMARY, LEGACY }

/**
 * Kind of evidence. Only official kinds can verify a company. PUBLIC_CORROBORATION (news, third-party
 * listings) can support a record but cannot verify it alone.
 */
enum class SourceKind(val official: Boolean) {
    COMPANY_WEBSITE(true),
    OFFICIAL_ANNOUNCEMENT(true),
    REGULATOR_NOTICE(true),
    PUBLIC_CORROBORATION(false)
}

data class SourceRecord(
    val url: String,
    val publisher: String,
    val title: String,
    val kind: SourceKind,
    val checkedOn: LocalDate
)

data class DomainRecord(
    /** Registrable domain (PSL-aware), lowercase ASCII, e.g. "sbi.bank.in". */
    val domain: String,
    val role: DomainRole,
    /** Approved single-label subdomains, e.g. "onlinesbi" for onlinesbi.sbi.bank.in. "www" is implicit. */
    val approvedSubdomains: Set<String>,
    val notes: String
)

data class CompanyRecord(
    val id: String,
    val name: String,
    /** Single brand words matched as whole labels or hyphen-separated parts. Never substrings. */
    val brandTokens: List<String>,
    val status: RegistryStatus,
    val officialWebsite: String?,
    val verifiedOn: LocalDate?,
    val lastReviewedOn: LocalDate?,
    val validUntil: LocalDate?,
    val notes: String,
    val revokedReason: String?,
    val domains: List<DomainRecord>,
    val sources: List<SourceRecord>
) {
    fun effectiveStatus(today: LocalDate, maxReviewAgeDays: Int): EffectiveStatus = when (status) {
        RegistryStatus.PENDING -> EffectiveStatus.PENDING
        RegistryStatus.REVOKED -> EffectiveStatus.REVOKED
        RegistryStatus.VERIFIED -> when {
            validUntil != null && today.isAfter(validUntil) -> EffectiveStatus.EXPIRED
            lastReviewedOn != null &&
                ChronoUnit.DAYS.between(lastReviewedOn, today) > maxReviewAgeDays -> EffectiveStatus.VERIFIED_STALE
            else -> EffectiveStatus.VERIFIED
        }
    }

    /** Domains that the company itself operates (PRIMARY or LEGACY). */
    val operatedDomains: List<DomainRecord> get() = domains
}

data class RegistryData(
    /** Version string written in the registry file, e.g. "2026.12.29-1". */
    val version: String,
    val generatedOn: LocalDate?,
    val maxReviewAgeDays: Int,
    val companies: List<CompanyRecord>,
    /** SHA-256 (lowercase hex) of the registry text this data was parsed from. Null for built-in empty data. */
    val sha256: String?
) {
    companion object {
        /** Used when the bundled registry cannot be loaded. Nothing is verified in this state. */
        val UNAVAILABLE = RegistryData(
            version = "unavailable",
            generatedOn = null,
            maxReviewAgeDays = 365,
            companies = emptyList(),
            sha256 = null
        )
    }
}
