package com.linkpehle.universal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PageBehaviourTest {

    private val brands = mapOf("sbi" to setOf("sbi.bank.in"))

    private fun run(html: String?, host: String?) = PageBehaviour.analyze(html, host, brands)
    private fun codes(r: PageBehaviour.BehaviourReport) = r.observations.map { it.code }.toSet()

    @Test
    fun noContentMeansNotCompleted() {
        val r = run(null, "example.com")
        assertFalse(r.completed)
        assertTrue(r.observations.isEmpty())
    }

    @Test
    fun loginFormAloneIsInformationalOnly() {
        val r = run("<form action=\"/login\"><input type=\"password\" name=\"p\"></form>", "unknown-shop.example")
        assertTrue("LOGIN_FORM" in codes(r))
        assertFalse(r.hasMeaningfulIndicator)
    }

    @Test
    fun paymentFieldsAloneAreInformationalOnly() {
        val r = run("<label>Card number</label><input name=\"cardno\">", "unknown-shop.example")
        assertTrue("PAYMENT_FORM" in codes(r))
        assertFalse(r.hasMeaningfulIndicator)
    }

    @Test
    fun otpRequestIsMediumIndicator() {
        val r = run("<input name=\"otp\" placeholder=\"Enter OTP\">", "unknown-shop.example")
        assertTrue("OTP_REQUEST" in codes(r))
        assertTrue(r.hasMeaningfulIndicator)
    }

    @Test
    fun credentialFormSendingToAnotherDomainIsMediumIndicator() {
        val html = "<form action=\"https://collector.other-site.example/save\"><input type=\"password\"></form>"
        val r = run(html, "unknown-shop.example")
        assertTrue("FORM_CROSS_DOMAIN" in codes(r))
        assertTrue(r.hasMeaningfulIndicator)
    }

    @Test
    fun sameDomainFormIsNotCrossDomain() {
        val r = run("<form action=\"https://www.unknown-shop.example/login\"><input type=\"password\"></form>", "unknown-shop.example")
        assertFalse("FORM_CROSS_DOMAIN" in codes(r))
    }

    @Test
    fun scriptContentIsNotTreatedAsPageText() {
        val html = "<script>var s = 'Enter OTP here within 24 hours';</script><p>Welcome</p>"
        val r = run(html, "unknown-shop.example")
        assertFalse("URGENCY_WORDING" in codes(r))
        assertFalse("OTP_REQUEST" in codes(r))
    }

    @Test
    fun executableDownloadIsMediumIndicator() {
        val r = run("<a href=\"https://files.example/update.apk\">Install now</a>", "unknown-shop.example")
        assertTrue("EXECUTABLE_DOWNLOAD" in codes(r))
        assertTrue(r.hasMeaningfulIndicator)
    }

    @Test
    fun urgencyWordingIsWeakOnly() {
        val r = run("<p>Your account will be blocked within 24 hours.</p>", "unknown-shop.example")
        val u = r.observations.single { it.code == "URGENCY_WORDING" }
        assertEquals(Severity.WEAK, u.severity)
        assertFalse(r.hasMeaningfulIndicator)
    }

    @Test
    fun brandTitleOnUnofficialDomainIsMediumIndicator() {
        val r = run("<title>SBI NetBanking Login</title>", "sbi-help-desk.example")
        assertTrue("BRAND_CLAIM_MISMATCH" in codes(r))
        assertTrue(r.hasMeaningfulIndicator)
    }

    @Test
    fun brandTitleOnOfficialDomainIsNotAMismatch() {
        val r = run("<title>SBI NetBanking Login</title>", "sbi.bank.in")
        assertFalse("BRAND_CLAIM_MISMATCH" in codes(r))
    }

    @Test
    fun oversizedPageIsTruncatedAndSaysSo() {
        val html = "a".repeat(PageBehaviour.MAX_HTML_CHARS + 100)
        val r = run(html, "unknown-shop.example")
        assertTrue(r.truncated)
        assertTrue(r.completed)
    }
}
