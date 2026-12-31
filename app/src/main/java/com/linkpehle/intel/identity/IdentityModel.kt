package com.linkpehle.intel.identity

import java.time.LocalDate

/**
 * Result model of the Company Identity engine (Phase 2).
 *
 * Identity is about WHO OWNS A DOMAIN. It is not a safety verdict:
 *  - a verified company domain can still be compromised;
 *  - an unverified domain is not automatically dangerous;
 *  - a brand name in a link is only an observation.
 */

enum class IdentityStatus(val title: String, val titleHi: String) {
    /** The registrable domain is a verified official domain of a registry company. */
    VERIFIED_OFFICIAL_DOMAIN("Verified Official Domain", "सत्यापित आधिकारिक डोमेन"),

    /** The domain is official AND the subdomain is explicitly approved by the registry. */
    APPROVED_SUBDOMAIN("Approved Subdomain", "अनुमोदित सबडोमेन"),

    /** Meaningful evidence of a misleading brand/domain relationship. Possible, not proven. */
    POSSIBLE_BRAND_IMPERSONATION("Possible Brand Impersonation", "संभावित ब्रांड नकल"),

    /** Not enough evidence to establish official ownership or a relationship. */
    UNVERIFIED_RELATIONSHIP("Unverified Relationship", "संबंध सत्यापित नहीं"),

    /** No identifiable company identity claim (for example: no web host, or an IP address host). */
    NO_BRAND_CLAIM("No Brand Claim Detected", "कोई ब्रांड दावा नहीं मिला")
}

enum class OfficialMatch { YES, NO, UNKNOWN }

enum class IndicatorStrength { STRONG, MEDIUM, LOW }

enum class IndicatorCode(val similarity: Boolean) {
    /** A verified official domain (e.g. sbi.bank.in) appears before the real registrable domain. */
    MISLEADING_STRUCTURE(false),
    /** A brand word is spelled with look-alike Unicode characters (IDN / punycode). */
    IDN_BRAND_LOOKALIKE(true),
    /** A brand word sits in a label that mixes writing scripts. */
    MIXED_SCRIPT_BRAND(true),
    /** Digit or letter substitution, or a single added/removed/swapped letter, against a brand word. */
    BRAND_LOOKALIKE_SPELLING(true),
    /** The brand word is a whole word in the registered domain name, e.g. sbi-kyc.xyz. */
    BRAND_IN_REGISTRABLE_NAME(false),
    /** The brand word is glued to a word, e.g. sbilogin.xyz. */
    BRAND_GLUED_TO_WORD(false),
    /** A credential or payment-related word appears together with the brand. */
    CREDENTIAL_OR_PAYMENT_WORD(false),
    /** A word that claims official status appears together with the brand. */
    OFFICIAL_CLAIM_WORD(false),
    /** The brand word appears only as a subdomain label. Recorded as a claim, never counted as evidence. */
    BRAND_IN_SUBDOMAIN(false),
    /** The message text that accompanied the link claims official identity for the brand. */
    BRAND_IN_CONTEXT_CLAIM(false)
}

data class Indicator(
    val code: IndicatorCode,
    val strength: IndicatorStrength,
    val title: String,
    val evidence: List<String>
)

/** Assessment for one registry company that the link relates to. */
data class BrandAssessment(
    val companyId: String,
    val companyName: String,
    val status: IdentityStatus,
    val officialMatch: OfficialMatch,
    /** Null when the link's domain is not an official domain of this company. */
    val approvedSubdomainMatch: Boolean?,
    val matchedOfficialDomain: String?,
    val registryStatus: EffectiveStatus,
    val indicators: List<Indicator>,
    val sources: List<SourceRecord>,
    val verifiedOn: LocalDate?,
    val lastReviewedOn: LocalDate?,
    val evidence: List<String>,
    val missingChecks: List<String>,
    val explanation: String
) {
    val similarityIndicators: List<Indicator> get() = indicators.filter { it.code.similarity }
    val impersonationIndicators: List<Indicator> get() = indicators.filterNot { it.code.similarity }
}

data class IdentityReport(
    /** The claimed company, or null when no registry company is named. */
    val claimedCompany: String?,
    /** The actual registrable domain of the link (PSL-aware), or null if the link has no web host. */
    val actualRegistrableDomain: String?,
    val status: IdentityStatus,
    val officialMatch: OfficialMatch,
    val approvedSubdomainMatch: Boolean?,
    /** The assessment that drives [status]. Null when no company is involved. */
    val primary: BrandAssessment?,
    /** Other registry companies the link touches, for transparency. */
    val others: List<BrandAssessment>,
    val registryVersion: String,
    val registryGeneratedOn: LocalDate?,
    /** Set when the bundled registry could not be used, so nothing could be verified. */
    val registryNotice: String?,
    val explanation: String,
    val missingChecks: List<String>
)
