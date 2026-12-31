package com.linkpehle.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Requirement B + brand rules: a brand name in a URL is never trusted by itself. */
class MisleadingDomainTest {

    private fun analyze(url: String) = UrlIntelligence.analyze(url)
    private fun brandSignals(url: String) = analyze(url).signals.filter { it.code == SignalCode.BRAND_OUTSIDE_OFFICIAL }

    @Test
    fun brandInSubdomainOfUnrelatedDomainIsDetected() {
        val a = analyze("https://irctc.co.in.example.com/booking")
        assertEquals("example.com", a.registrableDomain)
        assertTrue(a.signals.any { it.code == SignalCode.BRAND_OUTSIDE_OFFICIAL })
        assertTrue(a.signals.any { it.code == SignalCode.PUBLIC_SUFFIX_LOOKALIKE })
        assertEquals(OverallAssessment.REVIEW_SIGNALS, a.overall)
    }

    @Test
    fun officialDomainIsNotFlaggedForItsBrand() {
        assertTrue(brandSignals("https://www.irctc.co.in/eticketing/home").isEmpty())
        assertTrue(brandSignals("https://www.onlinesbi.sbi/login").isEmpty())
        assertTrue(brandSignals("https://accounts.google.com/").isEmpty())
        assertTrue(brandSignals("https://www.amazon.in/").isEmpty())
    }

    @Test
    fun brandWordAsRegisteredDomainIsFlagged() {
        val signals = brandSignals("https://sbi-kyc-update.xyz/verify")
        assertEquals(1, signals.size)
        assertEquals(SignalLevel.REVIEW, signals.single().level)
    }

    @Test
    fun brandMatchedOnWholeTokenOnly() {
        assertTrue(brandSignals("https://sbinfoods.example.com").isEmpty())
        assertTrue(brandSignals("https://googleusercontent.com").isEmpty())
        assertTrue(brandSignals("https://pineapple.example.in").isEmpty())
    }

    @Test
    fun brandInPathOrQueryIsNotTheSiteName() {
        assertTrue(brandSignals("https://example-shop.in/paypal/checkout").isEmpty())
        assertTrue(brandSignals("https://example-shop.in/?ref=paypal").isEmpty())
    }

    @Test
    fun oneBrandGivesOneSignalEvenIfWordRepeats() {
        assertEquals(1, brandSignals("https://amazon.in.deals-offers.example").size)
        assertEquals(1, brandSignals("https://google.com.account-check.example").size)
        assertEquals(1, brandSignals("https://irctc.co.in.booking-help.net").size)
    }

    @Test
    fun digitsUsedForLettersAreNoted() {
        val signal = brandSignals("https://paypa1-secure.example.net").single()
        assertTrue(signal.evidence.any { it.contains("digits are used") })
    }

    @Test
    fun lookalikeLettersAreMatchedAgainstBrandNames() {
        // Cyrillic 'а' (U+0430) in place of Latin 'a'.
        val a = analyze("https://p\u0430ypal-login.example.net/")
        assertTrue(a.signals.any { it.code == SignalCode.BRAND_OUTSIDE_OFFICIAL })
        assertTrue(a.signals.any { it.code == SignalCode.CONFUSABLE_CHARACTERS })
    }

    @Test
    fun brandCheckNeverClaimsOwnership() {
        val signal = brandSignals("https://sbi-kyc-update.xyz/verify").single()
        assertTrue(signal.explanation.contains("does not show who owns"))
        assertFalse(signal.explanation.contains("is fake", ignoreCase = true))
        assertFalse(signal.explanation.contains("phishing", ignoreCase = true))
    }
}
