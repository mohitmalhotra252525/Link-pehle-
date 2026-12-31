package com.linkpehle.core

import com.linkpehle.intel.OverallAssessment
import com.linkpehle.intel.SignalCode
import com.linkpehle.intel.SignalLevel
import com.linkpehle.intel.UrlAnalysis
import com.linkpehle.intel.UrlIntelligence

/**
 * Phase 0 facade over the Phase 1 URL Intelligence Engine (com.linkpehle.intel).
 *
 * Kept so existing callers and tests keep their API. All analysis now lives in the engine;
 * this file only maps engine output to the Phase 0 shapes (Verdict, Finding, LinkReport).
 *
 * Product rules:
 *  - Accuracy over aggressive warnings. A finding is a specific, explainable signal.
 *  - Nothing here can confirm a site is safe or dangerous. No network calls are made.
 *  - A domain that is unknown or new is NEVER labelled as a scam.
 */
enum class Severity { INFO, CAUTION }

enum class FindingCode {
    NOT_A_WEB_LINK,
    UNUSUAL_SCHEME,
    NOT_ENCRYPTED,
    EMBEDDED_CREDENTIALS,
    IP_ADDRESS_HOST,
    NON_ASCII_HOST,
    PUNYCODE_HOST,
    NON_STANDARD_PORT,
    SHORTENED_LINK,
    BRAND_NAME_OUTSIDE_OFFICIAL_DOMAIN,
    INVISIBLE_CHARACTERS,
    CONFUSABLE_CHARACTERS,
    MIXED_SCRIPTS,
    MALFORMED_SEPARATOR,
    STRUCTURE_NOTE,
    PUBLIC_SUFFIX_LOOKALIKE,
    ENCODED_CONTENT,
    SENSITIVE_PARAMETER,
    REDIRECT_PARAMETER,
    QUERY_NOTE
}

data class Finding(
    val code: FindingCode,
    val severity: Severity,
    val message: String
)

enum class Verdict {
    /** No specific caution signal was found. This does NOT mean the link is safe. */
    NO_LOCAL_WARNING_SIGNS,

    /** At least one specific caution signal was found. Check before opening. */
    REVIEW_BEFORE_OPENING,

    /** The text could not be read as a web link. */
    NOT_A_WEB_LINK
}

data class LinkReport(
    val input: String,
    val host: String?,
    val verdict: Verdict,
    val findings: List<Finding>,
    /** Full Phase 1 analysis. Null only for reports built by older code paths. */
    val analysis: UrlAnalysis? = null
)

object LinkAnalyzer {

    const val DISCLAIMER =
        "Local checks only. They read the link text, never contact the site, and cannot " +
            "confirm a link is safe or unsafe. Nothing is opened automatically."

    fun analyze(raw: String): LinkReport {
        val analysis = UrlIntelligence.analyze(raw)
        val verdict = when (analysis.overall) {
            OverallAssessment.REVIEW_SIGNALS, OverallAssessment.UNSUPPORTED_SCHEME -> Verdict.REVIEW_BEFORE_OPENING
            OverallAssessment.NOT_A_LINK, OverallAssessment.INVALID -> Verdict.NOT_A_WEB_LINK
            OverallAssessment.NO_LOCAL_SIGNALS, OverallAssessment.OBSERVATIONS_ONLY -> Verdict.NO_LOCAL_WARNING_SIGNS
        }
        val findings = analysis.signals.map { signal ->
            Finding(
                code = findingCodeFor(signal.code),
                severity = if (signal.level == SignalLevel.REVIEW) Severity.CAUTION else Severity.INFO,
                message = "${signal.title}. ${signal.explanation}"
            )
        }
        return LinkReport(
            input = raw.trim(),
            host = analysis.hostname,
            verdict = verdict,
            findings = findings,
            analysis = analysis
        )
    }

    /** Registrable domain (e.g. "example.co.in" for "a.b.example.co.in") using the bundled Public Suffix List. */
    fun registrableDomain(host: String): String =
        UrlIntelligence.registrableDomain(host) ?: host

    private fun findingCodeFor(code: SignalCode): FindingCode = when (code) {
        SignalCode.UNSUPPORTED_SCHEME -> FindingCode.UNUSUAL_SCHEME
        SignalCode.NOT_ENCRYPTED -> FindingCode.NOT_ENCRYPTED
        SignalCode.CREDENTIALS_IN_URL -> FindingCode.EMBEDDED_CREDENTIALS
        SignalCode.NON_STANDARD_PORT -> FindingCode.NON_STANDARD_PORT
        SignalCode.IP_PUBLIC, SignalCode.IP_PRIVATE_OR_LOCAL, SignalCode.IP_RESERVED,
        SignalCode.IP_OBFUSCATED_FORMAT, SignalCode.IPV6_ZONE_ID -> FindingCode.IP_ADDRESS_HOST
        SignalCode.PUNYCODE_DOMAIN, SignalCode.PUNYCODE_UNDECODABLE -> FindingCode.PUNYCODE_HOST
        SignalCode.NON_ASCII_DOMAIN -> FindingCode.NON_ASCII_HOST
        SignalCode.MIXED_SCRIPT_LABEL -> FindingCode.MIXED_SCRIPTS
        SignalCode.CONFUSABLE_CHARACTERS, SignalCode.FULLWIDTH_OR_COMPATIBILITY_CHARACTERS -> FindingCode.CONFUSABLE_CHARACTERS
        SignalCode.INVISIBLE_IN_HOST, SignalCode.INVISIBLE_IN_URL -> FindingCode.INVISIBLE_CHARACTERS
        SignalCode.HOST_PERCENT_ENCODED, SignalCode.UNUSUAL_DOT_CHARACTER, SignalCode.BACKSLASH_SEPARATOR ->
            FindingCode.MALFORMED_SEPARATOR
        SignalCode.LOGIN_RELATED_SUBDOMAIN, SignalCode.DEEP_SUBDOMAINS, SignalCode.MANY_HYPHENS -> FindingCode.STRUCTURE_NOTE
        SignalCode.PUBLIC_SUFFIX_LOOKALIKE -> FindingCode.PUBLIC_SUFFIX_LOOKALIKE
        SignalCode.BRAND_OUTSIDE_OFFICIAL -> FindingCode.BRAND_NAME_OUTSIDE_OFFICIAL_DOMAIN
        SignalCode.PERCENT_ENCODING_HEAVY, SignalCode.NESTED_ENCODING, SignalCode.ENCODED_URL_INSIDE_LINK -> FindingCode.ENCODED_CONTENT
        SignalCode.SENSITIVE_PARAMETER -> FindingCode.SENSITIVE_PARAMETER
        SignalCode.REDIRECT_PARAMETER_URL, SignalCode.REDIRECT_PARAMETER_NAME -> FindingCode.REDIRECT_PARAMETER
        SignalCode.LONG_PARAMETER_VALUE, SignalCode.MANY_PARAMETERS, SignalCode.LONG_QUERY -> FindingCode.QUERY_NOTE
        SignalCode.SHORTENED_LINK -> FindingCode.SHORTENED_LINK
    }
}
