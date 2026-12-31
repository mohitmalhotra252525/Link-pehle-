package com.linkpehle.universal

/**
 * The five universal verdicts (Phase 2.1). Ordered from most to least concern in [decide].
 * There are no percentages. Each verdict comes with the reasons that produced it.
 */
enum class UniversalVerdict(val title: String, val titleHi: String) {
    CONFIRMED_THREAT("Confirmed Threat", "पुष्ट खतरा"),
    SUSPICIOUS("Suspicious", "संदिग्ध"),
    NEEDS_VERIFICATION("Needs Verification", "सत्यापन ज़रूरी"),
    NO_KNOWN_THREAT("No Known Threat", "कोई ज्ञात खतरा नहीं"),
    VERIFIED_EXPECTED("Verified / Expected", "सत्यापित / अपेक्षित")
}

/** Independent groups of meaningful indicators. Two or more groups are needed for SUSPICIOUS. */
enum class IndicatorGroup(val label: String) {
    IDENTITY_IMPERSONATION("Possible brand impersonation (company identity check)"),
    URL_DECEPTION("Deceptive URL construction (lookalike characters, credentials, encoding or IP host)"),
    THREAT_WEAK("Weak reputation listing (not confirmed threat intelligence)"),
    REDIRECT_CONCERN("Redirect concern (completed chain check)"),
    PAGE_BEHAVIOUR("Page content concern (static content check)")
}

data class VerdictInputs(
    /** False for text that is not a usable web link. */
    val isWebLink: Boolean,
    /** Verified official domain or approved subdomain, from the company registry. */
    val identityOfficial: Boolean,
    /** Registry-based impersonation finding (Phase 2). */
    val identityImpersonation: Boolean,
    val indicatorGroups: Set<IndicatorGroup>,
    /** Exact destination named by a confirmed threat source. */
    val confirmedThreatListing: Boolean,
    /** Number of threat checks that COMPLETED and found nothing. Unavailable checks do not count. */
    val cleanThreatChecks: Int
)

data class VerdictDecision(val verdict: UniversalVerdict, val reasons: List<String>)

object VerdictEngine {

    fun decide(i: VerdictInputs): VerdictDecision {
        if (!i.isWebLink) {
            return VerdictDecision(
                UniversalVerdict.NEEDS_VERIFICATION,
                listOf("The text is not a usable web link, so identity and threat checks could not run. This is not a finding about any website.")
            )
        }
        if (i.confirmedThreatListing) {
            val reasons = mutableListOf("A reliable threat source names this exact destination.")
            if (i.identityOfficial) reasons += "An official-looking domain does not override a confirmed listing."
            return VerdictDecision(UniversalVerdict.CONFIRMED_THREAT, reasons)
        }
        val groups = i.indicatorGroups
        if (i.identityImpersonation || groups.size >= 2) {
            val reasons = mutableListOf<String>()
            if (i.identityImpersonation) reasons += IndicatorGroup.IDENTITY_IMPERSONATION.label
            reasons += groups.filter { it != IndicatorGroup.IDENTITY_IMPERSONATION }.map { it.label }
            reasons += "Several independent indicators were found. This is a reason to avoid sharing information until it is checked, not proof of fraud."
            return VerdictDecision(UniversalVerdict.SUSPICIOUS, reasons)
        }
        if (i.identityOfficial && groups.isEmpty()) {
            return VerdictDecision(
                UniversalVerdict.VERIFIED_EXPECTED,
                listOf(
                    "The registrable domain is an official domain in the verified company registry.",
                    if (i.cleanThreatChecks > 0) "Completed threat checks found no listing."
                    else "No threat check was completed, so only the identity match supports this verdict."
                )
            )
        }
        if (groups.isEmpty() && i.cleanThreatChecks > 0) {
            return VerdictDecision(
                UniversalVerdict.NO_KNOWN_THREAT,
                listOf(
                    "Completed threat checks found no known malicious listing.",
                    "This does not confirm the website is safe, and it does not establish who owns it."
                )
            )
        }
        val reasons = mutableListOf<String>()
        if (groups.size == 1) {
            reasons += "One indicator was found: ${groups.first().label}. A single indicator is not enough for a higher-risk verdict."
        }
        if (i.identityOfficial) reasons += "The registry identity match is present, but other evidence is incomplete."
        else reasons += "The domain is not in the verified company registry. That alone does not mean it is fraudulent."
        if (i.cleanThreatChecks == 0) reasons += "No threat check was completed, so this link has not been checked against threat intelligence."
        return VerdictDecision(UniversalVerdict.NEEDS_VERIFICATION, reasons)
    }

    fun recommendedAction(v: UniversalVerdict): String = when (v) {
        UniversalVerdict.CONFIRMED_THREAT ->
            "Is link ko mat kholen. Agar khol chuke hain to is site par login, OTP ya payment na karein."
        UniversalVerdict.SUSPICIOUS ->
            "Is link par login, OTP ya payment na karein. Company ki official app ya woh website kholen jo aap pehle se jaante hain."
        UniversalVerdict.NEEDS_VERIFICATION ->
            "Is website ki pehchaan abhi confirm nahi hui hai. Sensitive jaankari ya payment se pehle official source se confirm karein."
        UniversalVerdict.NO_KNOWN_THREAT ->
            "Koi known threat nahi mila, lekin ye guarantee nahi hai. Login ya payment se pehle domain dhyan se dekhein."
        UniversalVerdict.VERIFIED_EXPECTED ->
            "Domain registry mein official dikh raha hai. Phir bhi OTP ya password kisi ko na batayein."
    }
}
