package com.linkpehle.identity

import com.linkpehle.intel.identity.IdentityStatus
import com.linkpehle.intel.identity.OfficialMatch
import com.linkpehle.intel.identity.ProductionRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests 10 (unknown domains) and 11 (legitimate third-party domains). An unknown domain is never
 * a scam verdict. A third-party service that uses a different domain is not rejected.
 */
class UnknownAndThirdPartyTest {

    private fun prod(url: String) = IdentityFixtures.identity(url, ProductionRegistry.data)

    // 10. unknown domains

    @Test
    fun unknownDomainIsUnverifiedNotScam() {
        val r = prod("https://new-example.com/products")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertNull(r.claimedCompany)
        assertEquals(OfficialMatch.UNKNOWN, r.officialMatch)
        assertEquals("new-example.com", r.actualRegistrableDomain)
        assertTrue(r.explanation.contains("not evidence that the site is unsafe"))
    }

    @Test
    fun shortenedLinkHasUnknownDestinationIdentity() {
        val r = prod("https://bit.ly/abc123")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertNull(r.claimedCompany)
    }

    @Test
    fun ipAddressHostIsNoBrandClaim() {
        val r = prod("http://192.168.1.10/login")
        assertEquals(IdentityStatus.NO_BRAND_CLAIM, r.status)
        assertNull(r.actualRegistrableDomain)
    }

    @Test
    fun publicIpHostIsNoBrandClaimAndNotAnAccusation() {
        val r = prod("https://8.8.8.8/")
        assertEquals(IdentityStatus.NO_BRAND_CLAIM, r.status)
    }

    @Test
    fun nonWebTextIsNoBrandClaim() {
        val r = prod("intent://sbi.bank.in/#Intent;scheme=sbi;end")
        assertEquals(IdentityStatus.NO_BRAND_CLAIM, r.status)
        assertNull(r.actualRegistrableDomain)
    }

    // 11. legitimate third-party domains

    @Test
    fun thirdPartyServiceUsingBrandAsSubdomainIsNotRejected() {
        val r = prod("https://sbi.loan-comparison.example/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertFalse(r.status == IdentityStatus.POSSIBLE_BRAND_IMPERSONATION)
    }

    @Test
    fun partnerSiteWithBrandWordIsOnlyUnverified() {
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, prod("https://flipkart-partner.example/").status)
    }

    @Test
    fun amazonDotComIsNotAccusedBecauseOnlyAmazonInIsInRegistry() {
        // amazon.com is the global parent domain. It is not in the Amazon India entry, so the result is
        // UNVERIFIED (not impersonation). This is a deliberate limit, not a finding against amazon.com.
        val r = prod("https://www.amazon.com/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertFalse(r.status == IdentityStatus.POSSIBLE_BRAND_IMPERSONATION)
        assertEquals("Amazon India (amazon.in)", r.claimedCompany)
    }

    @Test
    fun brandWordInHyphenatedNameWithoutActionWordIsNotImpersonation() {
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, prod("https://hdfc-savings-guide.example/").status)
    }
}
