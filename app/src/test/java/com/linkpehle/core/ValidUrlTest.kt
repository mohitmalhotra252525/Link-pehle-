package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Requirement 1: valid HTTP and HTTPS URLs. */
class ValidUrlTest {

    @Test
    fun acceptsCommonHttpAndHttpsForms() {
        listOf(
            "http://example.com",
            "https://example.com",
            "HTTPS://Example.com",
            "https://example.com/path?x=1#frag",
            "https://sub.example.co.in:8443/a",
            "https://xn--e1afmkfd.xn--p1ai/"
        ).forEach { url ->
            assertTrue("should be valid: $url", UrlValidator.validate(url) is UrlCheck.Valid)
        }
    }

    @Test
    fun validatedHostIsLowercased() {
        val check = UrlValidator.validate("HTTPS://Example.COM/a") as UrlCheck.Valid
        assertEquals("example.com", check.host)
    }

    @Test
    fun plainHttpsLinkHasNoLocalWarningSigns() {
        assertEquals(Verdict.NO_LOCAL_WARNING_SIGNS, LinkAnalyzer.analyze("https://example.com/path").verdict)
    }

    @Test
    fun plainHttpIsValidButFlaggedAsUnencrypted() {
        val report = LinkAnalyzer.analyze("http://example.com/path")
        assertTrue(UrlValidator.validate("http://example.com/path") is UrlCheck.Valid)
        assertTrue(report.findings.any { it.code == FindingCode.NOT_ENCRYPTED && it.severity == Severity.CAUTION })
        assertEquals(Verdict.REVIEW_BEFORE_OPENING, report.verdict)
    }

    @Test
    fun unusualPortIsInfoOnlyNotACaution() {
        val report = LinkAnalyzer.analyze("https://sub.example.co.in:8443/a")
        assertTrue(report.findings.any { it.code == FindingCode.NON_STANDARD_PORT && it.severity == Severity.INFO })
        assertEquals(Verdict.NO_LOCAL_WARNING_SIGNS, report.verdict)
    }
}
