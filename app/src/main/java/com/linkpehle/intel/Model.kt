package com.linkpehle.intel

/**
 * Output model of the URL Intelligence Engine (Phase 1).
 *
 * Rules that shape this model:
 *  - Signals are observations with evidence. They are not verdicts about a site's intent.
 *  - There is no safety score or confidence percentage anywhere in this model.
 *  - Anything not checked is listed in [UrlAnalysis.checksUnavailable], never reported as clean.
 *  - Sensitive parameter values are never placed in any field here; only names and lengths.
 */

/** INFO = neutral note shown for transparency. REVIEW = worth checking before opening. */
enum class SignalLevel { INFO, REVIEW }

enum class SignalCategory {
    PROTOCOL, CREDENTIALS, PORT, HOST_FORMAT, IP_ADDRESS, INTERNATIONAL_DOMAIN,
    CHARACTERS, STRUCTURE, BRAND, ENCODING, QUERY, SHORTENER
}

enum class SignalCode {
    UNSUPPORTED_SCHEME,
    NOT_ENCRYPTED,
    CREDENTIALS_IN_URL,
    NON_STANDARD_PORT,
    HOST_PERCENT_ENCODED,
    UNUSUAL_DOT_CHARACTER,
    BACKSLASH_SEPARATOR,
    IP_PUBLIC,
    IP_PRIVATE_OR_LOCAL,
    IP_RESERVED,
    IP_OBFUSCATED_FORMAT,
    IPV6_ZONE_ID,
    PUNYCODE_DOMAIN,
    PUNYCODE_UNDECODABLE,
    NON_ASCII_DOMAIN,
    MIXED_SCRIPT_LABEL,
    CONFUSABLE_CHARACTERS,
    FULLWIDTH_OR_COMPATIBILITY_CHARACTERS,
    INVISIBLE_IN_HOST,
    INVISIBLE_IN_URL,
    LOGIN_RELATED_SUBDOMAIN,
    DEEP_SUBDOMAINS,
    MANY_HYPHENS,
    PUBLIC_SUFFIX_LOOKALIKE,
    BRAND_OUTSIDE_OFFICIAL,
    PERCENT_ENCODING_HEAVY,
    NESTED_ENCODING,
    ENCODED_URL_INSIDE_LINK,
    SENSITIVE_PARAMETER,
    REDIRECT_PARAMETER_URL,
    REDIRECT_PARAMETER_NAME,
    LONG_PARAMETER_VALUE,
    MANY_PARAMETERS,
    LONG_QUERY,
    SHORTENED_LINK
}

data class Signal(
    val code: SignalCode,
    val category: SignalCategory,
    val level: SignalLevel,
    /** Short English title. A Hindi title is available from [ReportFormatter]. */
    val title: String,
    /** Plain-language explanation. Must not claim intent or danger. */
    val explanation: String,
    /** Concrete facts behind the signal, e.g. "registrable domain: example.com". Never secret values. */
    val evidence: List<String> = emptyList()
)

enum class IpVersion { V4, V6 }

enum class IpScope {
    PUBLIC,
    PRIVATE,
    LOOPBACK,
    LINK_LOCAL,
    UNSPECIFIED,
    MULTICAST,
    SHARED_ADDRESS_SPACE,
    BENCHMARKING,
    DOCUMENTATION,
    RESERVED
}

data class IpClassification(
    val version: IpVersion,
    /** Normalised text form of the address. */
    val address: String,
    val scope: IpScope,
    /** Human-readable name of the range that matched, e.g. "10.0.0.0/8 (private)". */
    val rangeNote: String,
    /** True when an IPv4-mapped IPv6 address (::ffff:a.b.c.d) was classified by its IPv4 part. */
    val viaIpv4Mapping: Boolean = false
)

/** Destination of a shortened link. Always UNKNOWN in Phase 1 (no redirect expansion). */
data class ShortenerInfo(val domain: String, val destinationStatus: DestinationStatus = DestinationStatus.UNKNOWN)

enum class DestinationStatus { UNKNOWN }

enum class OverallAssessment {
    /** The text has no web link scheme at all. */
    NOT_A_LINK,
    /** A scheme other than http/https (e.g. intent:, javascript:). */
    UNSUPPORTED_SCHEME,
    /** http/https, but malformed. See [UrlAnalysis.invalidReason]. */
    INVALID,
    /** No local signal was found. This does NOT mean the link is safe. */
    NO_LOCAL_SIGNALS,
    /** Only neutral INFO notes. Not a safety verdict. */
    OBSERVATIONS_ONLY,
    /** At least one REVIEW signal. Signals are reasons to check, not proof of anything. */
    REVIEW_SIGNALS
}

data class UrlAnalysis(
    val overall: OverallAssessment,
    val invalidReason: String?,
    /** The link exactly as the user supplied it (trimmed). Kept in memory only; never logged. */
    val originalUrl: String,
    /** Original link with credentials and sensitive parameter values masked. Safe to show and store. */
    val displayUrl: String,
    /** Safe normalised form used for analysis: ASCII host, no credentials, no fragment, no hidden characters. */
    val normalizedUrl: String?,
    val protocol: String?,
    /** ASCII (punycode) hostname used for analysis. */
    val hostname: String?,
    /** Unicode hostname for display, if the host is internationalised. */
    val hostnameUnicode: String?,
    val registrableDomain: String?,
    val publicSuffix: String?,
    /** Labels left of the registrable domain, outermost first, e.g. ["login", "secure"]. */
    val subdomains: List<String>,
    val ipAddress: IpClassification?,
    val port: Int?,
    val credentialsPresent: Boolean,
    val shortener: ShortenerInfo?,
    /** Hosts named by redirect-style parameters. Their pages are NOT visited. */
    val redirectTargetHosts: List<String>,
    val signals: List<Signal>,
    val checksCompleted: List<String>,
    val checksUnavailable: List<String>,
    val pslVersion: String?
)
