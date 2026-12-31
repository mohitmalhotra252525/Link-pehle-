package com.linkpehle.universal

/**
 * Layer F: optional AI explanation, with guard rails.
 *
 * - AI is OFF by default. [NoAiExplainer] is the only implementation in this build.
 * - Only a redacted summary is ever given to an explainer. Never notification text, OTPs or passwords.
 * - Every AI output is validated against the report. Claims the evidence does not support are rejected,
 *   and the app shows only the deterministic report.
 */
interface AiExplainer {
    val name: String
    val isEnabled: Boolean
    fun explain(redactedSummary: String): String
}

object NoAiExplainer : AiExplainer {
    override val name = "AI disabled"
    override val isEnabled = false
    override fun explain(redactedSummary: String): String =
        throw IllegalStateException("AI explanation is disabled in this build")
}

object AiRedactor {
    private val EMAIL = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
    private val QUERY = Regex("(https?://[^\\s?#]+)\\?[^\\s#]*")
    private val SECRET_PAIR = Regex("(?i)\\b(password|passwd|pwd|pin|otp|cvv|secret|token)\\b\\s*[:=]?\\s*\\S+")
    private val OTP_WORDS = Regex("(?i)\\b(otp|one[- ]time|code)\\b[^0-9]{0,20}\\d{4,8}")
    private val CARD = Regex("\\b(?:\\d[ -]?){13,19}\\b")
    private val PHONE = Regex("(?<!\\d)(\\+91[- ]?)?[6-9]\\d{9}(?!\\d)")

    fun redact(text: String): String {
        var s = text
        s = EMAIL.replace(s, "[email]")
        s = QUERY.replace(s, "$1?[query removed]")
        s = SECRET_PAIR.replace(s) { m -> m.groupValues[1] + " [removed]" }
        s = OTP_WORDS.replace(s) { m -> m.value.replace(Regex("\\d{4,8}"), "[otp]") }
        s = CARD.replace(s, "[number]")
        s = PHONE.replace(s, "[phone]")
        return s
    }
}

object AiOutputValidator {
    const val MAX_LENGTH = 2000

    /** Returns the list of violations. An empty list means the text may be shown. */
    fun validate(output: String, report: UniversalReport): List<String> {
        val v = mutableListOf<String>()
        val t = output.lowercase()
        if (output.length > MAX_LENGTH) v += "output is too long"
        if (output.contains('%')) v += "percentages are not allowed (no arbitrary safety scores)"
        if (Regex("\\b(100 ?%|guaranteed safe|is completely safe|is 100% safe|definitely safe)\\b").containsMatchIn(t)) {
            v += "claims of safety are not allowed"
        }
        if (report.verdict != UniversalVerdict.CONFIRMED_THREAT &&
            Regex("confirmed (threat|phishing|scam|malware)|is a (scam|fraud|phishing site)").containsMatchIn(t)
        ) v += "claims a confirmed threat or scam without a confirmed listing"
        val identityVerified = report.identity.status.name == "VERIFIED_OFFICIAL_DOMAIN" ||
            report.identity.status.name == "APPROVED_SUBDOMAIN"
        if (!identityVerified && Regex("verified official|officially verified|is the official (website|site)").containsMatchIn(t)) {
            v += "claims official identity that the registry does not verify"
        }
        val redirectDone = report.redirect?.completed == true
        if (!redirectDone && Regex("redirects? (were|was)? ?(checked|followed|verified)|final destination (is|was)").containsMatchIn(t)) {
            v += "claims redirects were checked when they were not"
        }
        val pageDone = report.behaviour?.completed == true
        if (!pageDone && Regex("(the )?(page|website|site) (contains|has|shows|asks)").containsMatchIn(t)) {
            v += "describes page content that was not retrieved"
        }
        return v
    }
}
