package com.linkpehle.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Requirements D and G: encoding, nested encoding, misleading separators, query analysis,
 * sensitive-value redaction. The decoded content is only inspected, never followed.
 */
class EncodingQueryTest {

    private fun analyze(url: String) = UrlIntelligence.analyze(url)
    private fun codes(url: String) = analyze(url).signals.map { it.code }

    @Test
    fun heavyPercentEncodingIsOnlyANote() {
        val text = "%E0%A4%96".repeat(12) // Hindi text, 36 escapes
        val a = analyze("https://example.in/search?q=$text")
        assertTrue(SignalCode.PERCENT_ENCODING_HEAVY in a.signals.map { it.code })
        assertFalse(a.signals.any { it.level == SignalLevel.REVIEW })
    }

    @Test
    fun doubleEncodingIsDetected() {
        assertTrue(SignalCode.NESTED_ENCODING in codes("https://example.com/a%252Fb"))
    }

    @Test
    fun encodedWebAddressInsidePathIsReviewed() {
        val a = analyze("https://example.com/out/https%3A%2F%2Fevil.example.net%2Flogin")
        assertTrue(a.signals.any { it.code == SignalCode.ENCODED_URL_INSIDE_LINK && it.level == SignalLevel.REVIEW })
        assertTrue(a.signals.any { it.evidence.any { line -> line.contains("evil.example.net") } })
    }

    @Test
    fun redirectParameterToAnotherSiteIsReview() {
        val a = analyze("https://example.com/go?next=https%3A%2F%2Fother-site.net%2Flanding")
        val signal = a.signals.single { it.code == SignalCode.REDIRECT_PARAMETER_URL }
        assertEquals(SignalLevel.REVIEW, signal.level)
        assertEquals(listOf("other-site.net"), a.redirectTargetHosts)
    }

    @Test
    fun redirectParameterToSameSiteIsOnlyANote() {
        val a = analyze("https://accounts.example.com/signin?continue=https%3A%2F%2Fmail.example.com%2Finbox")
        val signal = a.signals.single { it.code == SignalCode.REDIRECT_PARAMETER_URL }
        assertEquals(SignalLevel.INFO, signal.level)
        assertEquals(OverallAssessment.OBSERVATIONS_ONLY, a.overall)
    }

    @Test
    fun redirectTargetIsNotVisitedOrExpanded() {
        val a = analyze("https://example.com/?url=https://other.net/x")
        assertTrue(a.checksCompleted.any { it.contains("never followed") })
        assertTrue(a.checksUnavailable.any { it.contains("never contacted") })
    }

    @Test
    fun sensitiveParameterIsReviewedAndValueIsNeverShown() {
        val secret = "Hunter2-Very-Secret"
        val a = analyze("https://example.com/reset?token=$secret&page=2")
        val signal = a.signals.single { it.code == SignalCode.SENSITIVE_PARAMETER }
        assertEquals(SignalLevel.REVIEW, signal.level)
        assertFalse(a.displayUrl.contains(secret))
        assertTrue(a.displayUrl.contains("token=[hidden]"))
        assertTrue(a.displayUrl.contains("page=2"))
        assertFalse(a.signals.any { s -> s.evidence.any { it.contains(secret) } || s.explanation.contains(secret) })
        assertFalse(a.normalizedUrl.orEmpty().contains(secret))
        assertTrue(signal.evidence.single().contains("value hidden"))
    }

    @Test
    fun otpAndPasswordNamesAreSensitive() {
        assertTrue(SignalCode.SENSITIVE_PARAMETER in codes("https://example.com/x?otp=123456"))
        assertTrue(SignalCode.SENSITIVE_PARAMETER in codes("https://example.com/x?user_password=abc"))
        assertTrue(SignalCode.SENSITIVE_PARAMETER in codes("https://example.com/x?access_token=abc"))
    }

    @Test
    fun sensitiveFragmentIsMaskedToo() {
        val a = analyze("https://app.example.com/#access_token=ghp_secret123")
        assertFalse(a.displayUrl.contains("ghp_secret123"))
        assertTrue(a.displayUrl.contains("access_token=[hidden]"))
    }

    @Test
    fun credentialsAreMaskedInDisplayUrl() {
        val a = analyze("https://alice:pass123@bank.example.in/login")
        assertFalse(a.displayUrl.contains("pass123"))
        assertFalse(a.displayUrl.contains("alice"))
        assertTrue(a.displayUrl.contains("[credentials hidden]@bank.example.in"))
        assertTrue(a.credentialsPresent)
    }

    @Test
    fun normalizedUrlHasNoCredentialsAndNoFragment() {
        val a = analyze("https://alice:pass123@Bank.Example.in:443/Login#frag")
        assertEquals("https://bank.example.in/Login", a.normalizedUrl)
    }

    @Test
    fun longParameterValueIsNotedWithoutShowingIt() {
        val value = "x".repeat(400)
        val a = analyze("https://example.com/?data=$value")
        val signal = a.signals.single { it.code == SignalCode.LONG_PARAMETER_VALUE }
        assertTrue(signal.evidence.single().contains("400 characters"))
        assertFalse(signal.evidence.any { it.contains(value) })
    }

    @Test
    fun excessiveParametersAreNoted() {
        val query = (1..30).joinToString("&") { "p$it=v" }
        assertTrue(SignalCode.MANY_PARAMETERS in codes("https://example.com/?$query"))
    }

    @Test
    fun longQueryIsNoted() {
        val query = (1..120).joinToString("&") { "k$it=value$it" }
        assertTrue(SignalCode.LONG_QUERY in codes("https://example.com/?$query"))
    }
}
