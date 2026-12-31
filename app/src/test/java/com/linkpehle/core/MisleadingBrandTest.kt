package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Requirement 3: URLs with misleading company names.
 * Only the HOST is checked. Brand words in paths or query strings are not flagged.
 * The brand list is a small starter list, so these tests cover only the listed brands.
 */
class MisleadingBrandTest {

    private fun brandFindings(url: String) =
        LinkAnalyzer.analyze(url).findings.filter { it.code == FindingCode.BRAND_NAME_OUTSIDE_OFFICIAL_DOMAIN }

    @Test
    fun lookalikeSubdomainContainingBrandIsFlagged() {
        val url = "https://paypal.com.secure-login.example.net/verify"
        assertEquals(1, brandFindings(url).size)
        assertEquals(Verdict.REVIEW_BEFORE_OPENING, LinkAnalyzer.analyze(url).verdict)
    }

    @Test
    fun hyphenatedBrandDomainIsFlagged() {
        assertEquals(1, brandFindings("https://sbi-kyc-update.xyz/verify").size)
    }

    @Test
    fun amazonLookalikeIsFlagged() {
        assertEquals(1, brandFindings("https://amazon.in.deals-offers.example").size)
    }

    @Test
    fun irctcLookalikeIsFlagged() {
        assertEquals(1, brandFindings("https://irctc.co.in.booking-help.net").size)
    }

    @Test
    fun googleLookalikeIsFlagged() {
        assertEquals(1, brandFindings("https://google.com.account-check.example").size)
    }

    @Test
    fun officialBrandDomainsAreNotFlagged() {
        listOf(
            "https://www.paypal.com/signin",
            "https://www.onlinesbi.sbi/",
            "https://www.irctc.co.in/",
            "https://accounts.google.com/",
            "https://www.hdfcbank.com/"
        ).forEach { url ->
            assertTrue("official domain flagged: $url", brandFindings(url).isEmpty())
        }
    }

    @Test
    fun unrelatedDomainWithBrandFragmentIsNotFlagged() {
        // "sbinfoods" is not the token "sbi", and "googleusercontent" is not the token "google".
        assertTrue(brandFindings("https://sbinfoods.example.com").isEmpty())
        assertTrue(brandFindings("https://googleusercontent.com").isEmpty())
    }

    @Test
    fun brandWordInPathOnlyIsNotFlagged() {
        assertTrue(brandFindings("https://example-shop.in/paypal/checkout").isEmpty())
    }
}
