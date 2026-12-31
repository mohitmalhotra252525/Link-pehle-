package com.linkpehle.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression suite (requirement 17): ordinary, legitimate links with unusual-but-harmless
 * characteristics must NOT be escalated to REVIEW. Failing here means a false positive.
 */
class LegitimateUrlTest {

    private fun assertNotReview(url: String) {
        val a = UrlIntelligence.analyze(url)
        assertNotEquals("unnecessarily flagged for review: $url -> ${a.signals.map { it.code }}",
            OverallAssessment.REVIEW_SIGNALS, a.overall)
    }

    @Test
    fun ordinaryHttpsSitesAreNotFlagged() {
        listOf(
            "https://www.irctc.co.in/eticketing/home",
            "https://github.com/user/repo",
            "https://en.wikipedia.org/wiki/Foo_(bar)",
            "https://www.amazon.in/s?k=phone&ref=nb_sb_noss",
            "https://docs.google.com/document/d/1AbC-xyz/edit",
            "https://www.sbi.co.in/web/personal-banking",
            "https://sub.example.co.in:8443/a",
            "https://my-new-local-shop.example.in/products",
            "https://www.onlinesbi.sbi/login",
            "https://accounts.google.com/"
        ).forEach { assertNotReview(it) }
    }

    @Test
    fun githubPagesUserSiteIsNotMistakenForBrandOrLookalike() {
        val a = UrlIntelligence.analyze("https://alice.github.io/project/")
        assertEquals("alice.github.io", a.registrableDomain)
        assertEquals(OverallAssessment.NO_LOCAL_SIGNALS, a.overall)
    }

    @Test
    fun googleUserContentIsNotABrandMatch() {
        assertNotReview("https://googleusercontent.com/some/path")
    }

    @Test
    fun newDomainWithNoSignalsIsNotCalledSuspicious() {
        val a = UrlIntelligence.analyze("https://brand-new-shop-2026.example.in/")
        assertEquals(OverallAssessment.NO_LOCAL_SIGNALS, a.overall)
        assertTrue(a.signals.isEmpty())
    }

    @Test
    fun legitimateSignInRedirectIsOnlyANote() {
        val a = UrlIntelligence.analyze(
            "https://accounts.google.com/signin/v2/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2F&service=mail"
        )
        assertFalse(a.overall == OverallAssessment.REVIEW_SIGNALS)
    }

    @Test
    fun hindiSearchTermsAreNotFlagged() {
        assertNotReview("https://www.google.com/search?q=%E0%A4%AE%E0%A5%8C%E0%A4%B8%E0%A4%AE+%E0%A4%86%E0%A4%9C")
    }

    @Test
    fun underscoreAndDigitsInHostNamesAreAllowed() {
        assertNotReview("https://cdn2.example-assets.in/img/a.png")
    }

    @Test
    fun httpsWithoutSignalsStillHasUnavailableChecksListed() {
        // "No signals" must never be presented as "clean": the unavailable checks are always listed.
        val a = UrlIntelligence.analyze("https://example.com/")
        assertTrue(a.checksUnavailable.any { it.contains("reputation", ignoreCase = true) })
        assertTrue(a.checksUnavailable.any { it.contains("ownership", ignoreCase = true) })
    }
}
