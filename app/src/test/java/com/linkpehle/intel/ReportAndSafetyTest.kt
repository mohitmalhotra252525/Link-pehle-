package com.linkpehle.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Evidence-based output rules: no invented verdicts, no safety numbers, honest wording, bilingual report. */
class ReportAndSafetyTest {

    private val banned = listOf("malicious", "scam", "fraud", "phishing", "confidence", "score")

    @Test
    fun everyDefaultSignalTitleAndExplanationAvoidsVerdictWords() {
        // Check the wording of the signals produced by a set of inputs that trigger many rules.
        val inputs = listOf(
            "https://irctc.co.in.example.com/x?token=abc", "http://192.168.1.1/", "https://bit.ly/x",
            "https://p\u0430ypal.com/", "https://pay\u200Bpal.com/", "https://8.8.8.8/?next=https://a.net",
            "intent://x/#Intent;end", "https://alice:pw@x.example/"
        )
        for (url in inputs) {
            for (signal in UrlIntelligence.analyze(url).signals) {
                val text = (signal.title + " " + signal.explanation).lowercase()
                for (word in banned) {
                    assertFalse("signal for $url uses '$word': ${signal.title}", text.contains(word))
                }
            }
        }
    }

    @Test
    fun noSafetyPercentageOrScoreInTheModel() {
        val a = UrlIntelligence.analyze("https://example.com/")
        val fields = UrlAnalysis::class.java.declaredFields.map { it.name.lowercase() }
        assertFalse(fields.any { it.contains("score") || it.contains("confidence") || it.contains("percent") })
        assertNotNull(a.overall)
    }

    @Test
    fun overallNeverClaimsSafety() {
        val a = UrlIntelligence.analyze("https://example.com/")
        val report = ReportFormatter.build(a)
        assertTrue(report.headline.contains("does NOT mean the link is safe"))
        assertTrue(report.headlineHi.isNotBlank())
    }

    @Test
    fun everySignalCodeHasAHindiTitle() {
        for (code in SignalCode.values()) {
            assertTrue("missing Hindi title for $code", ReportFormatter.titleHi(code).isNotBlank())
        }
    }

    @Test
    fun reviewSignalsAreListedFirst() {
        val report = ReportFormatter.build(UrlIntelligence.analyze("https://irctc.co.in.example.com/?token=x&page=2"))
        val levels = report.signals.map { it.level }
        assertEquals(levels.sortedBy { if (it == SignalLevel.REVIEW) 0 else 1 }, levels)
    }

    @Test
    fun structureShowsRegisteredDomainAndSubdomains() {
        val report = ReportFormatter.build(UrlIntelligence.analyze("https://login.secure.example.co.in/"))
        assertTrue(report.structure.any { it.label == "Actual registered domain" && it.value == "example.co.in" })
        assertTrue(report.structure.any { it.label == "Detected subdomain" && it.value.contains("login") })
    }

    @Test
    fun originalUrlIsKeptForInMemoryDisplayButDisplayUrlMasksSecrets() {
        val a = UrlIntelligence.analyze("  https://example.com/a?password=zzz  ")
        assertEquals("https://example.com/a?password=zzz", a.originalUrl)
        assertFalse(a.displayUrl.contains("zzz"))
    }

    @Test
    fun invalidAndEmptyInputsAreExplained() {
        assertEquals(OverallAssessment.INVALID, UrlIntelligence.analyze("   ").overall)
        assertEquals(OverallAssessment.NOT_A_LINK, UrlIntelligence.analyze("just words").overall)
        assertEquals(OverallAssessment.UNSUPPORTED_SCHEME, UrlIntelligence.analyze("ftp://x.com").overall)
        val long = UrlIntelligence.analyze("https://example.com/" + "a".repeat(3000))
        assertEquals(OverallAssessment.INVALID, long.overall)
        assertTrue(long.invalidReason!!.contains("2048"))
    }
}
