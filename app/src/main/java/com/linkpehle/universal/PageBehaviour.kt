package com.linkpehle.universal

import com.linkpehle.intel.UrlIntelligence
import java.util.Locale

/**
 * Layer E: static analysis of page content that the caller has ALREADY retrieved safely.
 *
 * - No JavaScript is executed. Script and style bodies are removed before text checks.
 * - No form is submitted and no element is interacted with.
 * - Login and payment forms alone are informational only. They are common on legitimate sites.
 * - Only combinations of MEDIUM or STRONG observations can contribute to a suspicious verdict.
 */
object PageBehaviour {

    const val MAX_HTML_CHARS = 512 * 1024

    data class Observation(
        val code: String,
        val title: String,
        val severity: Severity,
        val evidence: List<String>
    )

    data class BehaviourReport(
        val completed: Boolean,
        val truncated: Boolean,
        val observations: List<Observation>,
        val reason: String?
    ) {
        /** Observations strong enough to count as an indicator group on their own. */
        val hasMeaningfulIndicator: Boolean get() = observations.any { it.severity >= Severity.MEDIUM }
    }

    private val SCRIPT = Regex("<script\\b[^>]*>.*?</script>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val STYLE = Regex("<style\\b[^>]*>.*?</style>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val TAG = Regex("<[^>]+>")
    private val PASSWORD_INPUT = Regex("<input\\b[^>]*type\\s*=\\s*[\"']?password", RegexOption.IGNORE_CASE)
    private val OTP_FIELD = Regex(
        "<input\\b[^>]*(name|id|placeholder|autocomplete)\\s*=\\s*[\"'][^\"']*(otp|one[- ]time)",
        RegexOption.IGNORE_CASE
    )
    private val FORM_ACTION = Regex("<form\\b[^>]*action\\s*=\\s*[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
    private val EXEC_LINK = Regex(
        "(href|download)\\s*=\\s*[\"'][^\"']*\\.(apk|exe|msi|scr|bat|ps1|jar|vbs)\\b",
        RegexOption.IGNORE_CASE
    )
    private val TITLE = Regex("<title\\b[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val H1 = Regex("<h1\\b[^>]*>(.*?)</h1>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
    private val URGENCY = Regex(
        "within \\d+ ?hours|account will be (blocked|suspended|closed)|immediately (verify|update)|last warning",
        RegexOption.IGNORE_CASE
    )
    private val PAYMENT_FIELD = Regex("card number|cvv|cvc|upi id|account number|ifsc", RegexOption.IGNORE_CASE)
    private val PAYMENT_INSTRUCTION = Regex("(send|transfer) money to|buy (a )?gift cards?|pay (the )?fee to", RegexOption.IGNORE_CASE)

    /**
     * [pageHost] is the host that was actually retrieved (null if none). [brandOfficialDomains] maps a
     * brand token to its verified official domains. Brands with no entry are not compared.
     */
    fun analyze(
        html: String?,
        pageHost: String?,
        brandOfficialDomains: Map<String, Set<String>>
    ): BehaviourReport {
        if (html == null) {
            return BehaviourReport(false, false, emptyList(), "no page content was retrieved")
        }
        val truncated = html.length > MAX_HTML_CHARS
        val text = html.take(MAX_HTML_CHARS)
        val withoutCode = text.replace(SCRIPT, " ").replace(STYLE, " ")
        val visible = withoutCode.replace(TAG, " ").replace(Regex("\\s+"), " ")
        val pageReg = pageHost?.let { UrlIntelligence.registrableDomain(it) }

        val out = mutableListOf<Observation>()

        val hasPassword = PASSWORD_INPUT.containsMatchIn(withoutCode)
        val hasOtp = OTP_FIELD.containsMatchIn(withoutCode)
        val hasPayment = PAYMENT_FIELD.containsMatchIn(visible)

        if (hasPassword) out += Observation(
            "LOGIN_FORM", "Password field present", Severity.NONE,
            listOf("a password input exists; login forms are common on legitimate sites")
        )
        if (hasPayment) out += Observation(
            "PAYMENT_FORM", "Payment or bank detail fields present", Severity.NONE,
            listOf("payment-related field labels were found; payment pages are common on legitimate sites")
        )
        if (hasOtp) out += Observation(
            "OTP_REQUEST", "Asks for a one-time code", Severity.MEDIUM,
            listOf("an input field is labelled as an OTP or one-time code")
        )

        // Form destinations on another registrable domain, when the form collects credentials or payment.
        val collects = hasPassword || hasOtp || hasPayment
        if (collects && pageReg != null) {
            val foreign = FORM_ACTION.findAll(withoutCode).map { it.groupValues[1].trim() }
                .filter { it.lowercase(Locale.ROOT).startsWith("http") }
                .mapNotNull { action ->
                    val a = UrlIntelligence.analyze(action)
                    a.registrableDomain?.takeIf { it != pageReg }?.let { "$it (form action)" }
                }
                .distinct().toList()
            if (foreign.isNotEmpty()) out += Observation(
                "FORM_CROSS_DOMAIN", "Credential or payment form sends data to another domain", Severity.MEDIUM,
                listOf("page domain: $pageReg", "form destination: ${foreign.joinToString(", ")}",
                    "Third-party payment or login providers can be legitimate; this needs checking, not a verdict.")
            )
        }

        if (EXEC_LINK.containsMatchIn(withoutCode)) out += Observation(
            "EXECUTABLE_DOWNLOAD", "Link offers an executable or app file", Severity.MEDIUM,
            listOf("a link points to an installable or executable file type. Nothing was downloaded.")
        )

        URGENCY.find(visible)?.let {
            out += Observation(
                "URGENCY_WORDING", "Pressure wording found", Severity.WEAK,
                listOf("phrase: \"${it.value}\"")
            )
        }
        PAYMENT_INSTRUCTION.find(visible)?.let {
            out += Observation(
                "PAYMENT_INSTRUCTION", "Unusual payment instruction", Severity.MEDIUM,
                listOf("phrase: \"${it.value}\"")
            )
        }

        // Brand claims in title or main heading that do not match the retrieved domain.
        if (pageReg != null) {
            val headings = listOfNotNull(
                TITLE.find(withoutCode)?.groupValues?.get(1),
                H1.find(withoutCode)?.groupValues?.get(1)
            ).joinToString(" ").replace(TAG, " ")
            for ((token, officials) in brandOfficialDomains) {
                if (officials.contains(pageReg)) continue
                val whole = Regex("(?<![a-z0-9])${Regex.escape(token)}(?![a-z0-9])", RegexOption.IGNORE_CASE)
                if (whole.containsMatchIn(headings)) {
                    out += Observation(
                        "BRAND_CLAIM_MISMATCH", "Page title or heading names a known brand", Severity.MEDIUM,
                        listOf("brand word: $token", "retrieved domain: $pageReg is not an official domain for it")
                    )
                }
            }
        }

        val reason = if (truncated) "page content was truncated to ${MAX_HTML_CHARS} characters" else null
        return BehaviourReport(true, truncated, out, reason)
    }
}
