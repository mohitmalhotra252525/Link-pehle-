package com.linkpehle.intel.identity

import com.linkpehle.intel.TextChecks
import com.linkpehle.intel.UrlAnalysis
import java.time.LocalDate
import java.util.Locale

/**
 * Company Identity engine (Phase 2). Deterministic, local, no network.
 *
 * Input: the Phase 1 [UrlAnalysis] (already PSL-parsed), the registry data, and today's date.
 * Optional [contextText] is text that came with the link (for example a message). It is read only
 * in memory for this check, never stored or logged, and only the fact of a claim is kept.
 *
 * Decision order:
 *  1. No web host, or an IP address host -> NO_BRAND_CLAIM (nothing to compare).
 *  2. Registrable domain is a domain of a registry company:
 *       - registry entry not usable (pending / expired / revoked) -> UNVERIFIED_RELATIONSHIP
 *       - subdomain explicitly approved -> APPROVED_SUBDOMAIN
 *       - otherwise -> VERIFIED_OFFICIAL_DOMAIN
 *  3. Registrable domain is NOT an official domain: collect brand evidence per company.
 *       - Possible impersonation needs a STRONG indicator (misleading structure, IDN/mixed-script
 *         brand look-alike), or at least TWO different MEDIUM indicators, and the company's
 *         registry entry must be usable (otherwise there is nothing to compare against).
 *       - Otherwise UNVERIFIED_RELATIONSHIP. A brand word alone is never enough.
 *  4. No registry company is named at all, but there is a host -> UNVERIFIED_RELATIONSHIP with
 *     "Unknown" claimed company. An unknown domain is not treated as a scam.
 *
 * Substring matching is never used for identity: brand words must be whole labels or
 * hyphen-separated parts, and every match is listed as evidence.
 */
object CompanyIdentity {

    private const val MAX_CONTEXT_CHARS = 2000

    /** Words that ask for credentials, money or verification. Only counted together with a brand. */
    val CREDENTIAL_WORDS: Set<String> = setOf(
        "login", "signin", "kyc", "verify", "verification", "otp", "password", "netbanking", "unlock",
        "reactivate", "suspended", "blocked", "refund", "reward", "rewards", "update", "secure",
        "account", "reset", "upi"
    )

    /** Words that claim official status. Only counted together with a brand. */
    val CLAIM_WORDS: Set<String> = setOf("official", "authorised", "authorized", "genuine")

    private val CLAIM_PHRASES = listOf("official", "authorised", "authorized", "genuine", "verified by")

    private val DIGIT_LOOKALIKES = mapOf('0' to "o", '1' to "il", '3' to "e", '5' to "s", '6' to "g", '8' to "b")

    private enum class HitKind { EXACT, EXACT_PART, LOOKALIKE, GLUED }

    private data class Hit(val token: String, val label: String, val kind: HitKind, val inRegistrable: Boolean)

    fun evaluate(
        analysis: UrlAnalysis,
        registry: RegistryData,
        today: LocalDate,
        contextText: String? = null
    ): IdentityReport {
        val notice = if (registry.companies.isEmpty()) {
            "The official registry is not loaded, so no company relationship can be verified."
        } else null
        val baseMissing = baseMissingChecks(registry)
        val reg = analysis.registrableDomain
        val host = analysis.hostname

        if (host == null || reg == null || analysis.ipAddress != null) {
            return IdentityReport(
                claimedCompany = null,
                actualRegistrableDomain = reg,
                status = IdentityStatus.NO_BRAND_CLAIM,
                officialMatch = OfficialMatch.UNKNOWN,
                approvedSubdomainMatch = null,
                primary = null,
                others = emptyList(),
                registryVersion = registry.version,
                registryGeneratedOn = registry.generatedOn,
                registryNotice = notice,
                explanation = if (analysis.ipAddress != null) {
                    "The host is an IP address, so there is no company domain name to compare with the registry. " +
                        "This is an identity observation only, not a safety verdict."
                } else {
                    "This text has no web domain name to compare with the registry, so no company identity " +
                        "claim was found."
                },
                missingChecks = baseMissing
            )
        }

        val asciiLabels = host.split('.')
        val uniLabels = (analysis.hostnameUnicode ?: host).split('.')
            .let { if (it.size == asciiLabels.size) it else asciiLabels }
        val regLabelCount = reg.split('.').size
        val regStart = asciiLabels.size - regLabelCount
        val suffixCount = (analysis.publicSuffix ?: "").split('.').size.coerceAtLeast(1)
        val coreEnd = asciiLabels.size - suffixCount
        if (regStart < 0 || coreEnd < regStart) {
            return noClaim(analysis, reg, registry, notice, baseMissing)
        }
        val subLabels = asciiLabels.subList(0, regStart)

        // 2. The registrable domain belongs to a registry company.
        val owner = registry.companies.firstOrNull { c -> c.domains.any { it.domain == reg } }
        if (owner != null) {
            val domain = owner.domains.first { it.domain == reg }
            val status = owner.effectiveStatus(today, registry.maxReviewAgeDays)
            val assessment = officialAssessment(owner, status, domain, subLabels, reg, baseMissing)
            return report(assessment, emptyList(), analysis, reg, registry, notice, baseMissing)
        }

        // 3. Not an official domain: gather brand evidence for every registry company.
        val assessments = mutableListOf<BrandAssessment>()
        val contextFlag = contextText?.take(MAX_CONTEXT_CHARS)
        for (company in registry.companies) {
            val status = company.effectiveStatus(today, registry.maxReviewAgeDays)
            val hits = brandHits(company, uniLabels, regStart, coreEnd)
            val misleading = misleadingOfficialDomains(company, asciiLabels, regStart)
            val contextClaim = contextFlag != null && contextClaimsOfficial(company, contextFlag)
            if (hits.isEmpty() && misleading.isEmpty() && !contextClaim) continue
            assessments += unofficialAssessment(
                company, status, hits, misleading, contextClaim, uniLabels, reg, baseMissing
            )
        }

        if (assessments.isEmpty()) {
            return noClaim(analysis, reg, registry, notice, baseMissing)
        }
        val ordered = assessments.sortedWith(
            compareBy<BrandAssessment>({ rank(it.status) }, { -it.indicators.size })
        )
        return report(ordered.first(), ordered.drop(1), analysis, reg, registry, notice, baseMissing)
    }

    // ---------------------------------------------------------------- official branch

    private fun officialAssessment(
        company: CompanyRecord,
        status: EffectiveStatus,
        domain: DomainRecord,
        subLabels: List<String>,
        reg: String,
        baseMissing: List<String>
    ): BrandAssessment {
        val sub = subLabels.filterNot { it == "www" }
        val subText = sub.joinToString(".")
        val approved: Boolean? = if (sub.isEmpty()) null else (sub.size == 1 && sub[0] in domain.approvedSubdomains)
        val evidence = mutableListOf("registrable domain: $reg (${domain.role.name.lowercase(Locale.ROOT)} domain of ${company.name})")
        if (sub.isNotEmpty()) {
            evidence += "subdomain: $subText (approved by registry: ${if (approved == true) "yes" else "no"})"
        }
        evidence += "registry entry status: ${statusText(status)}"
        val missing = baseMissing.toMutableList()
        if (status == EffectiveStatus.VERIFIED_STALE) {
            missing += "The verification of ${company.name} is older than the review period; it needs re-checking."
        }

        val identityStatus: IdentityStatus
        val officialMatch: OfficialMatch
        val explanation: String
        if (!status.usable) {
            identityStatus = IdentityStatus.UNVERIFIED_RELATIONSHIP
            officialMatch = OfficialMatch.UNKNOWN
            explanation = "$reg is listed for ${company.name}, but that registry entry is ${statusText(status)}. " +
                "A listed domain is not treated as official until its verification is current."
        } else if (approved == true) {
            identityStatus = IdentityStatus.APPROVED_SUBDOMAIN
            officialMatch = OfficialMatch.YES
            explanation = "The subdomain '$subText' is explicitly approved for $reg in the verified registry for " +
                "${company.name}."
        } else {
            identityStatus = IdentityStatus.VERIFIED_OFFICIAL_DOMAIN
            officialMatch = OfficialMatch.YES
            explanation = "The registrable domain $reg matches an official domain of ${company.name} in the verified registry."
        }
        val fullExplanation = buildString {
            append(explanation)
            if (identityStatus == IdentityStatus.VERIFIED_OFFICIAL_DOMAIN && sub.isNotEmpty()) {
                append(" The subdomain '$subText' is not on the approved list, so it is not confirmed as a ")
                append("registry-approved service. This does not make the page unsafe.")
            }
            if (domain.role == DomainRole.LEGACY) {
                append(" It is a legacy domain of the company.")
            }
        }

        return BrandAssessment(
            companyId = company.id,
            companyName = company.name,
            status = identityStatus,
            officialMatch = officialMatch,
            approvedSubdomainMatch = approved,
            matchedOfficialDomain = domain.domain,
            registryStatus = status,
            indicators = emptyList(),
            sources = company.sources,
            verifiedOn = company.verifiedOn,
            lastReviewedOn = company.lastReviewedOn,
            evidence = evidence,
            missingChecks = missing,
            explanation = fullExplanation
        )
    }

    // ---------------------------------------------------------------- not-official branch

    private fun unofficialAssessment(
        company: CompanyRecord,
        status: EffectiveStatus,
        hits: List<Hit>,
        misleading: List<String>,
        contextClaim: Boolean,
        uniLabels: List<String>,
        reg: String,
        baseMissing: List<String>
    ): BrandAssessment {
        val indicators = mutableListOf<Indicator>()
        val brandPresent = hits.isNotEmpty() || misleading.isNotEmpty() || contextClaim

        // Brand-word hits
        val exact = hits.filter { it.kind == HitKind.EXACT || it.kind == HitKind.EXACT_PART }
        val registrableExact = exact.filter { it.inRegistrable }
        val subdomainExact = exact.filterNot { it.inRegistrable }
        if (registrableExact.isNotEmpty()) {
            indicators += Indicator(
                IndicatorCode.BRAND_IN_REGISTRABLE_NAME, IndicatorStrength.MEDIUM,
                "Brand word in the registered domain name",
                registrableExact.map { "word '${it.token}' in registered name '${it.label}'" }
            )
        }
        if (subdomainExact.isNotEmpty()) {
            indicators += Indicator(
                IndicatorCode.BRAND_IN_SUBDOMAIN, IndicatorStrength.LOW,
                "Brand word only in a subdomain label",
                subdomainExact.map { "word '${it.token}' in subdomain label '${it.label}'" }
            )
        }
        val lookalikes = hits.filter { it.kind == HitKind.LOOKALIKE }
        if (lookalikes.isNotEmpty()) {
            indicators += Indicator(
                IndicatorCode.BRAND_LOOKALIKE_SPELLING, IndicatorStrength.MEDIUM,
                "Brand word spelled close to the official name",
                lookalikes.map { "'${it.label}' is close to '${it.token}'" }
            )
        }
        val glued = hits.filter { it.kind == HitKind.GLUED }
        if (glued.isNotEmpty()) {
            indicators += Indicator(
                IndicatorCode.BRAND_GLUED_TO_WORD, IndicatorStrength.MEDIUM,
                "Brand word joined to another word in the registered name",
                glued.map { "'${it.label}' joins '${it.token}' with another word" }
            )
        }

        // Look-alike characters and mixed scripts (strong when they copy a brand word)
        val idnHits = exact.filter { hasNonAscii(it.label) }
        if (idnHits.isNotEmpty()) {
            indicators += Indicator(
                IndicatorCode.IDN_BRAND_LOOKALIKE, IndicatorStrength.STRONG,
                "Brand word written with look-alike non-Latin characters",
                idnHits.map { "label '${it.label}' looks like '${it.token}'" }
            )
        }
        val mixed = (exact + lookalikes).filter { mixedScripts(it.label) }
        if (mixed.isNotEmpty()) {
            indicators += Indicator(
                IndicatorCode.MIXED_SCRIPT_BRAND, IndicatorStrength.STRONG,
                "Brand word in a label that mixes writing scripts",
                mixed.map { "label '${it.label}' mixes scripts and resembles '${it.token}'" }
            )
        }

        // Misleading structure: the official domain is placed before the real registered domain
        if (misleading.isNotEmpty()) {
            indicators += Indicator(
                IndicatorCode.MISLEADING_STRUCTURE, IndicatorStrength.STRONG,
                "Official domain name used as a prefix of an unrelated domain",
                misleading.map { "official domain $it appears before the registered domain $reg" }
            )
        }

        // Words that go with the brand
        if (brandPresent) {
            val words = uniLabels.map { TextChecks.skeleton(it) }.flatMap { label -> wordsOf(label, company.brandTokens) }
            val credential = words.filter { it in CREDENTIAL_WORDS }.distinct()
            if (credential.isNotEmpty()) {
                indicators += Indicator(
                    IndicatorCode.CREDENTIAL_OR_PAYMENT_WORD, IndicatorStrength.MEDIUM,
                    "Credential or payment word used with the brand",
                    credential.map { "word '$it' appears with the brand name" }
                )
            }
            val claim = words.filter { it in CLAIM_WORDS }.distinct()
            if (claim.isNotEmpty()) {
                indicators += Indicator(
                    IndicatorCode.OFFICIAL_CLAIM_WORD, IndicatorStrength.MEDIUM,
                    "Word that claims official status used with the brand",
                    claim.map { "word '$it' appears with the brand name" }
                )
            }
        }
        if (contextClaim) {
            indicators += Indicator(
                IndicatorCode.BRAND_IN_CONTEXT_CLAIM, IndicatorStrength.MEDIUM,
                "Accompanying text claims official identity for the brand",
                listOf("text names ${company.name} with an official-identity phrase (text is not stored)")
            )
        }

        val usable = status.usable
        val strong = indicators.any { it.strength == IndicatorStrength.STRONG }
        val mediumCodes = indicators.filter { it.strength == IndicatorStrength.MEDIUM }.map { it.code }.toSet().size
        val impersonation = usable && (strong || mediumCodes >= 2)

        val missing = baseMissing.toMutableList()
        if (!usable) {
            missing += "${company.name}'s registry entry is ${statusText(status)}, so its official domains cannot be compared."
        }
        val evidence = mutableListOf("registrable domain: $reg (not an official domain of ${company.name})")
        indicators.forEach { ind -> evidence += ind.evidence.map { "${ind.title}: $it" } }

        val explanation = when {
            impersonation -> "The name ${company.name} appears in a link whose registered domain is $reg, which is not " +
                "an official domain in the verified registry. Several pieces of evidence point to a misleading " +
                "brand/domain relationship: ${indicators.joinToString("; ") { it.title.lowercase(Locale.ROOT) }}. " +
                "This is a possible imitation, not proof of fraud. Check the address against the official app " +
                "or a bookmark you already trust."
            !usable -> "The name ${company.name} appears in the link, but its registry entry is ${statusText(status)}. " +
                "No imitation judgement is made without a current verified record to compare against."
            else -> "The name ${company.name} appears in the link, but $reg is not an official domain in the registry " +
                "and there is not enough evidence to call it an imitation. The relationship to ${company.name} " +
                "is unverified. A brand word, or a spelling close to it, is not proof either way."
        }

        return BrandAssessment(
            companyId = company.id,
            companyName = company.name,
            status = if (impersonation) IdentityStatus.POSSIBLE_BRAND_IMPERSONATION else IdentityStatus.UNVERIFIED_RELATIONSHIP,
            officialMatch = if (usable) OfficialMatch.NO else OfficialMatch.UNKNOWN,
            approvedSubdomainMatch = null,
            matchedOfficialDomain = null,
            registryStatus = status,
            indicators = indicators,
            sources = company.sources,
            verifiedOn = company.verifiedOn,
            lastReviewedOn = company.lastReviewedOn,
            evidence = evidence,
            missingChecks = missing,
            explanation = explanation
        )
    }

    // ---------------------------------------------------------------- matching helpers

    private fun brandHits(company: CompanyRecord, uniLabels: List<String>, regStart: Int, coreEnd: Int): List<Hit> {
        val out = mutableListOf<Hit>()
        for (token in company.brandTokens) {
            uniLabels.forEachIndexed { index, raw ->
                val skeleton = TextChecks.skeleton(raw)
                val parts = skeleton.split('-').filter { it.isNotEmpty() }
                val inRegistrable = index >= regStart
                val inCore = index in regStart until coreEnd
                val kind: HitKind? = when {
                    skeleton == token -> HitKind.EXACT
                    token in parts -> HitKind.EXACT_PART
                    isLookalike(skeleton, token) || parts.any { isLookalike(it, token) } -> HitKind.LOOKALIKE
                    token.length >= 5 && parts.any { it.length >= 4 && osaDistance(it, token) == 1 } -> HitKind.LOOKALIKE
                    inCore && glued(skeleton, token) -> HitKind.GLUED
                    else -> null
                }
                if (kind != null) out += Hit(token, raw, kind, inRegistrable)
            }
        }
        return out
    }

    private fun misleadingOfficialDomains(company: CompanyRecord, asciiLabels: List<String>, regStart: Int): List<String> =
        company.domains.map { it.domain }.filter { domain ->
            val dl = domain.split('.')
            val last = regStart - dl.size
            last >= 0 && (0..last).any { i -> asciiLabels.subList(i, i + dl.size) == dl }
        }

    private fun contextClaimsOfficial(company: CompanyRecord, text: String): Boolean {
        val lower = text.lowercase(Locale.ROOT)
        val named = company.brandTokens.any { token ->
            Regex("(?<![a-z0-9])${Regex.escape(token)}(?![a-z0-9])").containsMatchIn(lower)
        }
        return named && CLAIM_PHRASES.any { lower.contains(it) }
    }

    /** Words next to the brand inside one label: hyphen parts, plus text glued to the brand. */
    private fun wordsOf(skeleton: String, tokens: List<String>): List<String> {
        val words = mutableListOf<String>()
        skeleton.split('-').filter { it.isNotEmpty() }.forEach { words += it }
        for (token in tokens) {
            if (skeleton.startsWith(token)) words += skeleton.removePrefix(token).trimStart('-')
            if (skeleton.endsWith(token)) words += skeleton.removeSuffix(token).trimEnd('-')
        }
        return words.filter { it.isNotEmpty() }
    }

    private fun glued(skeleton: String, token: String): Boolean {
        if (skeleton.length <= token.length) return false
        val known = CREDENTIAL_WORDS + CLAIM_WORDS
        if (skeleton.startsWith(token) && skeleton.removePrefix(token).trimStart('-') in known) return true
        if (skeleton.endsWith(token) && skeleton.removeSuffix(token).trimEnd('-') in known) return true
        return false
    }

    /** Same length (or a rn->m / vv->w swap), with digit-for-letter substitutions. Never equal. */
    internal fun isLookalike(s: String, token: String): Boolean {
        if (s == token || s.isEmpty()) return false
        if (listOf(s.replace("rn", "m"), s.replace("vv", "w")).any { it == token }) return true
        if (s.length != token.length) return false
        var substituted = false
        for (k in s.indices) {
            val a = s[k]
            val b = token[k]
            if (a == b) continue
            val alternatives = DIGIT_LOOKALIKES[a] ?: return false
            if (b !in alternatives) return false
            substituted = true
        }
        return substituted
    }

    /** Optimal string alignment distance (adjacent transposition counts as one edit). */
    internal fun osaDistance(a: String, b: String): Int {
        val d = Array(a.length + 1) { IntArray(b.length + 1) }
        for (i in 0..a.length) d[i][0] = i
        for (j in 0..b.length) d[0][j] = j
        for (i in 1..a.length) {
            for (j in 1..b.length) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                d[i][j] = minOf(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) {
                    d[i][j] = minOf(d[i][j], d[i - 2][j - 2] + 1)
                }
            }
        }
        return d[a.length][b.length]
    }

    private fun hasNonAscii(label: String): Boolean = label.any { it.code > 127 }

    private fun mixedScripts(label: String): Boolean {
        val scripts = TextChecks.scriptsOf(label).filter {
            it != Character.UnicodeScript.COMMON && it != Character.UnicodeScript.INHERITED
        }
        return scripts.size > 1
    }

    // ---------------------------------------------------------------- report assembly

    private fun rank(status: IdentityStatus): Int = when (status) {
        IdentityStatus.POSSIBLE_BRAND_IMPERSONATION -> 0
        IdentityStatus.APPROVED_SUBDOMAIN -> 1
        IdentityStatus.VERIFIED_OFFICIAL_DOMAIN -> 2
        IdentityStatus.UNVERIFIED_RELATIONSHIP -> 3
        IdentityStatus.NO_BRAND_CLAIM -> 4
    }

    private fun report(
        primary: BrandAssessment,
        others: List<BrandAssessment>,
        analysis: UrlAnalysis,
        reg: String,
        registry: RegistryData,
        notice: String?,
        baseMissing: List<String>
    ): IdentityReport = IdentityReport(
        claimedCompany = primary.companyName,
        actualRegistrableDomain = reg,
        status = primary.status,
        officialMatch = primary.officialMatch,
        approvedSubdomainMatch = primary.approvedSubdomainMatch,
        primary = primary,
        others = others,
        registryVersion = registry.version,
        registryGeneratedOn = registry.generatedOn,
        registryNotice = notice,
        explanation = primary.explanation,
        missingChecks = (primary.missingChecks + baseMissing).distinct()
    )

    private fun noClaim(
        analysis: UrlAnalysis,
        reg: String,
        registry: RegistryData,
        notice: String?,
        baseMissing: List<String>
    ): IdentityReport = IdentityReport(
        claimedCompany = null,
        actualRegistrableDomain = reg,
        status = IdentityStatus.UNVERIFIED_RELATIONSHIP,
        officialMatch = OfficialMatch.UNKNOWN,
        approvedSubdomainMatch = null,
        primary = null,
        others = emptyList(),
        registryVersion = registry.version,
        registryGeneratedOn = registry.generatedOn,
        registryNotice = notice,
        explanation = "No company from the local registry is named in $reg. No reliable company-domain relationship " +
            "was established. This is not evidence that the site is unsafe, and not evidence that it is genuine.",
        missingChecks = baseMissing
    )

    private fun baseMissingChecks(registry: RegistryData): List<String> = listOf(
        "No live ownership check: the app does not contact websites or DNS.",
        "No WHOIS/RDAP registration or TLS certificate ownership lookup (needs network access; not done).",
        "Page content, logos and forms were not checked; no page was opened.",
        "Only the ${registry.companies.size} companies in the local registry are compared; other brands are not checked.",
        "Registry snapshot ${registry.version}" +
            (registry.generatedOn?.let { " (generated $it)" } ?: "") +
            ": a company may have changed its domains since then."
    )

    private fun statusText(status: EffectiveStatus): String = when (status) {
        EffectiveStatus.VERIFIED -> "verified"
        EffectiveStatus.VERIFIED_STALE -> "verified but overdue for review"
        EffectiveStatus.EXPIRED -> "expired"
        EffectiveStatus.PENDING -> "pending (not verified yet)"
        EffectiveStatus.REVOKED -> "revoked"
    }
}
