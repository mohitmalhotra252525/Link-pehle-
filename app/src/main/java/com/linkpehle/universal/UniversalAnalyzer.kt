package com.linkpehle.universal

import com.linkpehle.intel.OverallAssessment
import com.linkpehle.intel.SignalCode
import com.linkpehle.intel.SignalLevel
import com.linkpehle.intel.UrlAnalysis
import com.linkpehle.intel.UrlIntelligence
import com.linkpehle.intel.identity.CompanyIdentity
import com.linkpehle.intel.identity.IdentityReport
import com.linkpehle.intel.identity.IdentityStatus
import com.linkpehle.intel.identity.ProductionRegistry
import com.linkpehle.intel.identity.RegistryData
import java.time.Instant
import java.time.LocalDate

/** Inputs that were really obtained. Anything not supplied is reported as unavailable. */
data class AnalysisOptions(
    val providers: List<ThreatProvider> = listOf(NoThreatProvider),
    /** Set only after the user agreed that URLs may be sent to third-party lookup services. */
    val consentToExternalLookup: Boolean = false,
    /** Recorded redirect chain from an isolated fetcher. Null = no inspection was done. */
    val redirectHops: List<RedirectInspector.RedirectHop>? = null,
    /** Page HTML that was really retrieved safely. Null = no content was retrieved. */
    val pageHtml: String? = null,
    /** Host that [pageHtml] came from. */
    val pageHost: String? = null,
    val today: LocalDate = LocalDate.now(),
    val now: Instant = Instant.now(),
    val registry: RegistryData = ProductionRegistry.data
)

data class UniversalReport(
    val engineVersion: String,
    /** Submitted link with credentials and sensitive parameter values masked. */
    val submittedUrl: String,
    val actualDomain: String?,
    /** Final destination. Only set when a redirect chain was really recorded. */
    val finalDestination: String?,
    val identity: IdentityReport,
    val findings: List<Finding>,
    val threatChecks: List<ThreatCheck>,
    val redirect: RedirectInspector.RedirectReport?,
    val behaviour: PageBehaviour.BehaviourReport?,
    val unavailableChecks: List<String>,
    val groups: Set<IndicatorGroup>,
    val verdict: UniversalVerdict,
    val reasons: List<String>,
    val recommendedAction: String
)

/**
 * Universal analysis pipeline (Phase 2.1). Works for ANY http/https link:
 * an unknown or unregistered domain gets the URL, threat, redirect and page checks that were possible.
 * Nothing here fetches from the network. Every network-dependent input must be supplied by the caller.
 */
object UniversalAnalyzer {

    const val ENGINE_VERSION = "phase2.1-universal-0"

    private const val URL_SOURCE = "Link Pehle URL analysis (Phase 1)"
    private const val IDENTITY_SOURCE = "Company registry (Phase 2)"

    /** Phase 1 REVIEW codes that describe a deceptive construction, not just a note. */
    private val DECEPTION_CODES = setOf(
        SignalCode.CREDENTIALS_IN_URL, SignalCode.MIXED_SCRIPT_LABEL, SignalCode.CONFUSABLE_CHARACTERS,
        SignalCode.PUNYCODE_DOMAIN, SignalCode.PUNYCODE_UNDECODABLE, SignalCode.INVISIBLE_IN_HOST,
        SignalCode.INVISIBLE_IN_URL, SignalCode.PUBLIC_SUFFIX_LOOKALIKE, SignalCode.ENCODED_URL_INSIDE_LINK,
        SignalCode.NESTED_ENCODING, SignalCode.REDIRECT_PARAMETER_URL, SignalCode.IP_PRIVATE_OR_LOCAL,
        SignalCode.IP_OBFUSCATED_FORMAT
    )

    fun analyze(raw: String, options: AnalysisOptions = AnalysisOptions()): UniversalReport =
        analyzeAnalysis(UrlIntelligence.analyze(raw), options)

    fun analyzeAnalysis(analysis: UrlAnalysis, options: AnalysisOptions = AnalysisOptions()): UniversalReport {
        val now = options.now
        val findings = mutableListOf<Finding>()
        val unavailable = mutableListOf<String>()

        // Layer A: URL intelligence (Phase 1)
        val isWebLink = analysis.overall !in setOf(
            OverallAssessment.NOT_A_LINK, OverallAssessment.UNSUPPORTED_SCHEME, OverallAssessment.INVALID
        )
        val deceptionSignals = analysis.signals.filter { it.level == SignalLevel.REVIEW && it.code in DECEPTION_CODES }
        analysis.signals.filter { it.level == SignalLevel.REVIEW }.forEach { s ->
            val deception = s.code in DECEPTION_CODES
            findings += Finding(
                FindingCategory.URL_STRUCTURE, s.title, s.explanation, URL_SOURCE, now,
                Reliability.HEURISTIC, completed = true, outcome = Outcome.POSITIVE,
                severity = if (deception) Severity.MEDIUM else Severity.WEAK,
                evidence = s.evidence
            )
        }
        if (findings.none { it.category == FindingCategory.URL_STRUCTURE }) {
            findings += Finding(
                FindingCategory.URL_STRUCTURE, "No local URL signals", "The URL checks found nothing to review. This is not a safety guarantee.",
                URL_SOURCE, now, Reliability.HEURISTIC, true, Outcome.NEGATIVE, Severity.NONE
            )
        }

        // Layer B: identity (Phase 2)
        val identity = CompanyIdentity.evaluate(analysis, options.registry, options.today)
        val identityOfficial = identity.status == IdentityStatus.VERIFIED_OFFICIAL_DOMAIN ||
            identity.status == IdentityStatus.APPROVED_SUBDOMAIN
        val identityImpersonation = identity.status == IdentityStatus.POSSIBLE_BRAND_IMPERSONATION
        val identityCompleted = identity.registryNotice == null
        findings += when {
            !identityCompleted -> Finding(
                FindingCategory.IDENTITY, "Company identity not checked", identity.registryNotice!!,
                IDENTITY_SOURCE, now, Reliability.NOT_AVAILABLE, false, Outcome.UNKNOWN, Severity.NONE
            )
            else -> Finding(
                FindingCategory.IDENTITY, identity.status.title, identity.explanation, IDENTITY_SOURCE, now,
                if (identityOfficial) Reliability.REGISTRY_VERIFIED else Reliability.HEURISTIC,
                completed = true,
                outcome = when {
                    identityOfficial || identityImpersonation -> Outcome.POSITIVE
                    identity.status == IdentityStatus.NO_BRAND_CLAIM -> Outcome.NEGATIVE
                    else -> Outcome.UNKNOWN
                },
                severity = if (identityImpersonation) Severity.STRONG else Severity.NONE,
                evidence = identity.primary?.evidence ?: listOfNotNull(identity.actualRegistrableDomain?.let { "registrable domain: $it" })
            )
        }

        // Layer C: threat intelligence (providers)
        val url = analysis.normalizedUrl ?: analysis.originalUrl
        val host = analysis.hostname ?: ""
        val checks = options.providers.map { p ->
            val result: ThreatResult = when {
                p.sendsUrlExternally && !options.consentToExternalLookup ->
                    ThreatResult.Unavailable("not sent: the user has not agreed to external lookups")
                analysis.normalizedUrl == null && analysis.hostname == null ->
                    ThreatResult.Unavailable("no valid URL to check")
                else -> try {
                    p.check(url, host, now)
                } catch (e: Exception) {
                    ThreatResult.Unavailable("provider error (details not recorded)")
                }
            }
            ThreatCheck(p.name, p.trust, result)
        }
        checks.forEach { c -> findings += threatFinding(c, now) }
        val confirmedListing = checks.any { c ->
            val r = c.result
            r is ThreatResult.Listed && r.scope == ListingScope.EXACT_URL && c.trust == ProviderTrust.CONFIRMED_SOURCE
        }
        val weakListing = checks.any { c ->
            val r = c.result
            r is ThreatResult.Listed && !(r.scope == ListingScope.EXACT_URL && c.trust == ProviderTrust.CONFIRMED_SOURCE)
        }
        val cleanCount = checks.count { it.result is ThreatResult.Clean }
        if (checks.all { it.result is ThreatResult.Unavailable }) {
            unavailable += "Threat intelligence (no completed provider check)"
        }

        // Layer D: redirects (only from a recorded chain)
        val redirect = options.redirectHops?.let { RedirectInspector.analyzeChain(it) }
        val redirectCompleted = redirect?.completed == true
        findings += if (redirect != null && redirectCompleted) {
            Finding(
                FindingCategory.REDIRECT, "Redirect chain checked",
                "The recorded chain has ${redirect.hopCount} step(s). " +
                    (if (redirect.hasConcern) "Concerns were found; see the evidence." else "No concern was found in the recorded chain."),
                "Recorded redirect chain", now, Reliability.OBSERVED_FACT, true,
                if (redirect.hasConcern) Outcome.POSITIVE else Outcome.NEGATIVE,
                if (redirect.hasConcern) Severity.MEDIUM else Severity.NONE,
                buildList {
                    add("domains in chain: ${redirect.domains.joinToString(" -> ")}")
                    if (redirect.crossDomain) add("domain changes during redirects")
                    if (redirect.loop) add("redirect loop")
                    if (redirect.excessive) add("more than ${RedirectInspector.MAX_REDIRECTS} redirects")
                    if (redirect.schemeDowngrade) add("https changed to http")
                    redirect.blockedTarget?.let { add("blocked target: $it") }
                }
            )
        } else {
            unavailable += "Redirect chain (live inspection is not enabled in this build)"
            Finding(
                FindingCategory.REDIRECT, "Redirect chain not inspected",
                "No redirect chain was recorded, so redirects were not checked.", "Redirect inspector",
                null, Reliability.NOT_AVAILABLE, false, Outcome.UNKNOWN, Severity.NONE
            )
        }

        // Layer E: page behaviour (only from retrieved content)
        val behaviour = options.pageHtml?.let {
            PageBehaviour.analyze(it, options.pageHost, ProductionRegistry.usableDomainsByBrand(options.today, options.registry))
        }
        if (behaviour == null || !behaviour.completed) {
            unavailable += "Page content (not retrieved; no page was opened)"
            findings += Finding(
                FindingCategory.PAGE_BEHAVIOUR, "Page content not analysed",
                "No page content was retrieved, so forms and page text were not checked.", "Page analyser",
                null, Reliability.NOT_AVAILABLE, false, Outcome.UNKNOWN, Severity.NONE
            )
        } else {
            if (behaviour.observations.isEmpty()) findings += Finding(
                FindingCategory.PAGE_BEHAVIOUR, "No page concerns found in the retrieved content",
                "Static checks on the retrieved content found nothing. Scripts were not run.", "Page analyser",
                now, Reliability.OBSERVED_FACT, true, Outcome.NEGATIVE, Severity.NONE
            )
            behaviour.observations.forEach { o ->
                findings += Finding(
                    FindingCategory.PAGE_BEHAVIOUR, o.title,
                    "Observed in the retrieved static content. Not a verdict on its own.", "Page analyser",
                    now, Reliability.OBSERVED_FACT, true, Outcome.POSITIVE, o.severity, o.evidence
                )
            }
        }

        unavailable += "Live ownership lookup (WHOIS, DNS, TLS certificate): not performed by this app"

        // Indicator groups (each group is independent evidence)
        val groups = buildSet {
            if (identityImpersonation) add(IndicatorGroup.IDENTITY_IMPERSONATION)
            if (deceptionSignals.isNotEmpty()) add(IndicatorGroup.URL_DECEPTION)
            if (weakListing) add(IndicatorGroup.THREAT_WEAK)
            if (redirect?.hasConcern == true) add(IndicatorGroup.REDIRECT_CONCERN)
            if (behaviour?.hasMeaningfulIndicator == true) add(IndicatorGroup.PAGE_BEHAVIOUR)
        }

        val decision = VerdictEngine.decide(
            VerdictInputs(
                isWebLink = isWebLink,
                identityOfficial = identityOfficial && identityCompleted,
                identityImpersonation = identityImpersonation && identityCompleted,
                indicatorGroups = groups,
                confirmedThreatListing = confirmedListing,
                cleanThreatChecks = cleanCount
            )
        )

        return UniversalReport(
            engineVersion = ENGINE_VERSION,
            submittedUrl = analysis.displayUrl,
            actualDomain = analysis.registrableDomain,
            finalDestination = redirect?.takeIf { it.completed }?.finalUrl,
            identity = identity,
            findings = findings,
            threatChecks = checks,
            redirect = redirect,
            behaviour = behaviour,
            unavailableChecks = unavailable.distinct(),
            groups = groups,
            verdict = decision.verdict,
            reasons = decision.reasons,
            recommendedAction = VerdictEngine.recommendedAction(decision.verdict)
        )
    }

    private fun threatFinding(c: ThreatCheck, now: Instant): Finding = when (val r = c.result) {
        is ThreatResult.Listed -> {
            val confirmed = r.scope == ListingScope.EXACT_URL && c.trust == ProviderTrust.CONFIRMED_SOURCE
            Finding(
                FindingCategory.THREAT_INTEL, "Listed by ${c.providerName}",
                if (confirmed) "The provider lists this exact destination." else "The provider has a weak or domain-level listing. This alone is not proof.",
                c.providerName, r.checkedAt,
                if (confirmed) Reliability.CONFIRMED_THREAT_INTEL else Reliability.WEAK_REPUTATION,
                completed = true, outcome = Outcome.POSITIVE,
                severity = if (confirmed) Severity.STRONG else Severity.WEAK,
                evidence = listOf("listing: ${r.label}", "scope: ${r.scope.name}")
            )
        }
        is ThreatResult.Clean -> Finding(
            FindingCategory.THREAT_INTEL, "No listing from ${c.providerName}",
            "The check completed and found no listing. This does not guarantee future safety.",
            c.providerName, r.checkedAt,
            if (c.trust == ProviderTrust.CONFIRMED_SOURCE) Reliability.CONFIRMED_THREAT_INTEL else Reliability.WEAK_REPUTATION,
            completed = true, outcome = Outcome.NEGATIVE, severity = Severity.NONE
        )
        is ThreatResult.Unavailable -> Finding(
            FindingCategory.THREAT_INTEL, "Threat check unavailable (${c.providerName})",
            r.reason, c.providerName, null, Reliability.NOT_AVAILABLE,
            completed = false, outcome = Outcome.UNKNOWN, severity = Severity.NONE
        )
    }
}
