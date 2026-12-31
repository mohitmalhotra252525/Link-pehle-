package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkAnalyzerTest {

    private fun codes(report: LinkReport) = report.findings.map { it.code }

    @Test
    fun unknownHttpsDomainIsNotLabelledAsScam() {
        // A new, unfamiliar domain over https with no other signals must not be flagged.
        val r = LinkAnalyzer.analyze("https://my-new-local-shop.example.in/products")
        assertEquals(Verdict.NO_LOCAL_WARNING_SIGNS, r.verdict)
        assertTrue(r.findings.isEmpty())
        assertEquals("my-new-local-shop.example.in", r.host)
    }

    @Test
    fun officialBrandDomainIsNotFlagged() {
        assertEquals(Verdict.NO_LOCAL_WARNING_SIGNS, LinkAnalyzer.analyze("https://www.onlinesbi.sbi/login").verdict)
        assertEquals(Verdict.NO_LOCAL_WARNING_SIGNS, LinkAnalyzer.analyze("https://accounts.google.com/").verdict)
        assertEquals(Verdict.NO_LOCAL_WARNING_SIGNS, LinkAnalyzer.analyze("https://www.amazon.in/").verdict)
    }

    @Test
    fun brandNameOnLookalikeDomainIsCautioned() {
        val r = LinkAnalyzer.analyze("https://sbi-kyc-update.xyz/verify")
        assertEquals(Verdict.REVIEW_BEFORE_OPENING, r.verdict)
        assertTrue(FindingCode.BRAND_NAME_OUTSIDE_OFFICIAL_DOMAIN in codes(r))
    }

    @Test
    fun brandTokenMustMatchWholeLabel() {
        // "sbin" contains "sbi" as text, but is not the token "sbi".
        val r = LinkAnalyzer.analyze("https://sbinfoods.example.com/")
        assertFalse(FindingCode.BRAND_NAME_OUTSIDE_OFFICIAL_DOMAIN in codes(r))
    }

    @Test
    fun httpIsFlaggedAsNotEncrypted() {
        val r = LinkAnalyzer.analyze("http://plain.example.com")
        assertEquals(Verdict.REVIEW_BEFORE_OPENING, r.verdict)
        assertTrue(FindingCode.NOT_ENCRYPTED in codes(r))
    }

    @Test
    fun embeddedCredentialsShowRealHost() {
        val r = LinkAnalyzer.analyze("https://www.paypal.com@evil.example.net/login")
        assertEquals("evil.example.net", r.host)
        assertEquals(Verdict.REVIEW_BEFORE_OPENING, r.verdict)
        assertTrue(FindingCode.EMBEDDED_CREDENTIALS in codes(r))
    }

    @Test
    fun ipAddressHostIsFlagged() {
        val r = LinkAnalyzer.analyze("http://192.168.10.5:8080/pay")
        assertTrue(FindingCode.IP_ADDRESS_HOST in codes(r))
        assertTrue(FindingCode.NON_STANDARD_PORT in codes(r))
        assertEquals("192.168.10.5", r.host)
    }

    @Test
    fun punycodeHostIsFlagged() {
        val r = LinkAnalyzer.analyze("https://xn--pypal-4ve.com/")
        assertTrue(FindingCode.PUNYCODE_HOST in codes(r))
        assertEquals(Verdict.REVIEW_BEFORE_OPENING, r.verdict)
    }

    @Test
    fun nonAsciiHostIsFlagged() {
        val r = LinkAnalyzer.analyze("https://pаypal.com/")  // Cyrillic 'а'
        assertTrue(FindingCode.NON_ASCII_HOST in codes(r))
    }

    @Test
    fun shortenerIsInfoOnlyAndDoesNotCauseReview() {
        val r = LinkAnalyzer.analyze("https://bit.ly/abc123")
        assertTrue(FindingCode.SHORTENED_LINK in codes(r))
        assertEquals(Severity.INFO, r.findings.single { it.code == FindingCode.SHORTENED_LINK }.severity)
        assertEquals(Verdict.NO_LOCAL_WARNING_SIGNS, r.verdict)
    }

    @Test
    fun unusualSchemeNeedsReview() {
        val r = LinkAnalyzer.analyze("intent://scan/#Intent;scheme=zxing;end")
        assertEquals(Verdict.REVIEW_BEFORE_OPENING, r.verdict)
        assertTrue(FindingCode.UNUSUAL_SCHEME in codes(r))
        assertNull(r.host)
    }

    @Test
    fun plainTextIsNotAWebLink() {
        assertEquals(Verdict.NOT_A_WEB_LINK, LinkAnalyzer.analyze("hello there").verdict)
    }

    @Test
    fun registrableDomainHandlesMultiPartSuffixes() {
        assertEquals("sbi.co.in", LinkAnalyzer.registrableDomain("retail.sbi.co.in"))
        assertEquals("example.com", LinkAnalyzer.registrableDomain("a.b.example.com"))
    }
}
