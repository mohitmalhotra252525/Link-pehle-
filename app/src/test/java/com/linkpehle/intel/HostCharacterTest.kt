package com.linkpehle.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Requirement C: IDN, punycode, look-alike characters, invisible characters, mixed scripts. */
class HostCharacterTest {

    private fun analyze(url: String) = UrlIntelligence.analyze(url)
    private fun codes(url: String) = analyze(url).signals.map { it.code }

    @Test
    fun punycodeHostIsReadableAndNoted() {
        val a = analyze("https://xn--bcher-kva.example/")
        assertTrue(SignalCode.PUNYCODE_DOMAIN in codes("https://xn--bcher-kva.example/"))
        assertEquals("bücher.example", a.hostnameUnicode)
        assertEquals("xn--bcher-kva.example", a.hostname)
    }

    @Test
    fun punycodeLookalikeNeedsReview() {
        // xn--pypal-4ve.com decodes to Cyrillic "раураl" with a Cyrillic 'а'.
        val a = analyze("https://xn--pypal-4ve.com/")
        assertEquals(OverallAssessment.REVIEW_SIGNALS, a.overall)
        assertTrue(SignalCode.CONFUSABLE_CHARACTERS in a.signals.map { it.code })
    }

    @Test
    fun undecodablePunycodeNeedsReview() {
        assertTrue(SignalCode.PUNYCODE_UNDECODABLE in codes("https://xn--zzzzzzzz.example/"))
    }

    @Test
    fun pureNonLatinIdnIsOnlyNoted() {
        // A Devanagari-only name is an ordinary IDN, not a look-alike.
        val a = analyze("https://उदाहरण.भारत/")
        assertTrue(SignalCode.NON_ASCII_DOMAIN in a.signals.map { it.code })
        assertFalse(a.signals.any { it.level == SignalLevel.REVIEW })
        assertEquals(OverallAssessment.OBSERVATIONS_ONLY, a.overall)
    }

    @Test
    fun cyrillicLetterInsideLatinWordIsMixedScriptAndLookalike() {
        val codes = codes("https://p\u0430ypal.com/")
        assertTrue(SignalCode.MIXED_SCRIPT_LABEL in codes)
        assertTrue(SignalCode.CONFUSABLE_CHARACTERS in codes)
    }

    @Test
    fun zeroWidthSpaceInHostIsDetectedAndStrippedForAnalysis() {
        val a = analyze("https://pay\u200Bpal.com/")
        assertTrue(SignalCode.INVISIBLE_IN_HOST in a.signals.map { it.code })
        assertEquals("paypal.com", a.hostname)
        assertEquals(OverallAssessment.REVIEW_SIGNALS, a.overall)
    }

    @Test
    fun invisibleCharacterInPathIsNotedButNotHostFailure() {
        val a = analyze("https://example.com/path\u200Dx")
        assertTrue(SignalCode.INVISIBLE_IN_URL in a.signals.map { it.code })
        assertEquals("https://example.com/pathx", a.normalizedUrl)
        assertFalse(a.signals.any { it.level == SignalLevel.REVIEW })
    }

    @Test
    fun bidiOverrideInHostIsDetected() {
        assertTrue(SignalCode.INVISIBLE_IN_HOST in codes("https://gov\u202E.example.com/"))
    }

    @Test
    fun fullwidthLettersAreConvertedAndFlagged() {
        val a = analyze("https://\uFF50\uFF41\uFF59\uFF50\uFF41\uFF4C.com/")
        assertEquals("paypal.com", a.hostname)
        assertTrue(SignalCode.FULLWIDTH_OR_COMPATIBILITY_CHARACTERS in a.signals.map { it.code })
    }

    @Test
    fun unusualDotCharactersAreFlaggedAsSeparatorTricks() {
        val a = analyze("https://example\u3002com/")
        assertTrue(SignalCode.UNUSUAL_DOT_CHARACTER in a.signals.map { it.code })
        assertEquals("example.com", a.hostname)
    }

    @Test
    fun percentEncodedHostIsNotDecodedOrTrusted() {
        val a = analyze("https://pay%70al.com/")
        assertTrue(SignalCode.HOST_PERCENT_ENCODED in a.signals.map { it.code })
        assertNull(a.hostname)
        assertNull(a.registrableDomain)
        assertTrue(a.checksUnavailable.any { it.contains("could not be analysed") })
    }

    @Test
    fun invalidHostnamesAreInvalidNotClean() {
        for (url in listOf(
            "https://a..b.com/", "https://.example.com/", "https://-bad.example.com/",
            "https://exa*mple.com/", "https://${"a".repeat(64)}.com/"
        )) {
            assertEquals("should be INVALID: $url", OverallAssessment.INVALID, analyze(url).overall)
        }
    }

    @Test
    fun registrableDomainDrivesTheSubdomainList() {
        val a = analyze("https://login.secure.sbi.co.in/")
        assertEquals("sbi.co.in", a.registrableDomain)
        assertEquals(listOf("login", "secure"), a.subdomains)
        assertNotNull(a.publicSuffix)
        assertTrue(SignalCode.LOGIN_RELATED_SUBDOMAIN in a.signals.map { it.code })
        assertEquals(OverallAssessment.OBSERVATIONS_ONLY, a.overall)
    }
}
