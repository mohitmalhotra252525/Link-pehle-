package com.linkpehle.identity

import com.linkpehle.intel.identity.CompanyIdentity
import com.linkpehle.intel.identity.IdentityStatus
import com.linkpehle.intel.identity.IndicatorCode
import com.linkpehle.intel.identity.ProductionRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.IDN

/**
 * Tests 7 (lookalike character substitutions), 8 (punycode and IDN impersonation),
 * and 9 (mixed-script domains). Fixture brand "zephyr" is used so no real company is named.
 */
class IdnAndLookalikeTest {

    private fun fx(url: String) = IdentityFixtures.identity(url)
    private fun prod(url: String) = IdentityFixtures.identity(url, ProductionRegistry.data)
    private fun codes(r: com.linkpehle.intel.identity.IdentityReport) =
        r.primary?.indicators?.map { it.code }?.toSet().orEmpty()

    // 7. lookalike spellings

    @Test
    fun digitSubstitutionAloneIsSimilarityNotProof() {
        val r = prod("https://amaz0n-deals.example/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertTrue(IndicatorCode.BRAND_LOOKALIKE_SPELLING in codes(r))
        assertTrue(r.primary!!.similarityIndicators.any { it.code == IndicatorCode.BRAND_LOOKALIKE_SPELLING })
    }

    @Test
    fun digitSubstitutionWithLoginWordIsPossibleImpersonationOnFixture() {
        // FIXTURE brand "zephyr" (not production). z3phyr = digit substitution (MEDIUM) + "login" (MEDIUM).
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, fx("https://z3phyr-login.example/").status)
    }

    @Test
    fun digitSubstitutionWithLoginWordIsOnlyUnverifiedForPendingProductionBrand() {
        // amazon-in is PENDING, so a production brand is never called impersonation yet.
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, prod("https://amaz0n-login.example/").status)
    }

    @Test
    fun oneLetterAddedIsLookalike() {
        // hdfcbnk is hdfcbank with one letter missing. The brand token is 8 characters long.
        val r = prod("https://hdfcbnk.example/")
        assertEquals("HDFC Bank Limited", r.claimedCompany)
        assertTrue(IndicatorCode.BRAND_LOOKALIKE_SPELLING in codes(r))
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
    }

    @Test
    fun oneLetterSwappedIsLookalike() {
        assertTrue(IndicatorCode.BRAND_LOOKALIKE_SPELLING in codes(prod("https://amzaon-deals.example/")))
    }

    @Test
    fun shortBrandWordsDoNotGetFuzzyMatches() {
        // "sbl" differs from "sbi" by one letter, but short words are compared exactly to avoid noise.
        val r = prod("https://sbl.example/")
        assertEquals(null, r.claimedCompany)
    }

    @Test
    fun rnForMSubstitutionIsRecognised() {
        assertTrue(CompanyIdentity.isLookalike("zephyrbanrn", "zephyrbanm"))
        assertFalse(CompanyIdentity.isLookalike("zephyr", "zephyr"))
    }

    @Test
    fun editDistanceHelperCountsTranspositionAsOne() {
        assertEquals(1, CompanyIdentity.osaDistance("amzaon", "amazon"))
        assertEquals(1, CompanyIdentity.osaDistance("amazn", "amazon"))
        assertEquals(0, CompanyIdentity.osaDistance("amazon", "amazon"))
        assertEquals(3, CompanyIdentity.osaDistance("kitten", "sitting"))
    }

    // 8. punycode and IDN impersonation

    @Test
    fun cyrillicLookalikeLabelIsStrongIndicator() {
        // Cyrillic е (U+0435) in place of Latin e in "zephyr".
        val unicodeHost = "z\u0435phyr-login.example"
        val r = fx("https://$unicodeHost/")
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
        assertTrue(IndicatorCode.IDN_BRAND_LOOKALIKE in codes(r))
    }

    @Test
    fun punycodeEncodedLookalikeIsDetected() {
        val punycodeHost = IDN.toASCII("z\u0435phyr-login.example")
        assertTrue("expected punycode host, got $punycodeHost", punycodeHost.startsWith("xn--"))
        val r = fx("https://$punycodeHost/")
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
        assertTrue(IndicatorCode.IDN_BRAND_LOOKALIKE in codes(r))
        assertTrue(r.actualRegistrableDomain!!.startsWith("xn--"))
    }

    @Test
    fun punycodeLookalikeOfProductionBrandIsDetected() {
        // Cyrillic о (U+043E) in place of Latin o in "irctc"? irctc has no o; use Cyrillic с (U+0441) for "c".
        val punycodeHost = IDN.toASCII("irct\u0441.co.in")
        val r = prod("https://$punycodeHost/")
        assertTrue("claimed=${r.claimedCompany} status=${r.status}", r.claimedCompany == "Indian Railway Catering and Tourism Corporation (IRCTC)")
        assertTrue(IndicatorCode.IDN_BRAND_LOOKALIKE in codes(r))
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
    }

    // 9. mixed-script domains

    @Test
    fun mixedScriptLabelIsStrongIndicator() {
        val r = fx("https://z\u0435phyr.example/")
        assertTrue(IndicatorCode.MIXED_SCRIPT_BRAND in codes(r) || IndicatorCode.IDN_BRAND_LOOKALIKE in codes(r))
        assertFalse(r.status == IdentityStatus.VERIFIED_OFFICIAL_DOMAIN)
    }

    @Test
    fun mixedScriptHostWithoutBrandIsNotAClaim() {
        // A non-Latin word that does not resemble any registry brand. No claim, no accusation.
        val r = fx("https://\u0939\u093f\u0928\u094d\u0926\u0940.example/")
        assertEquals(null, r.claimedCompany)
        assertFalse(r.status == IdentityStatus.POSSIBLE_BRAND_IMPERSONATION)
    }
}
