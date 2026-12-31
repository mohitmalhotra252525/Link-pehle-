package com.linkpehle.identity

import com.linkpehle.intel.identity.IdentityStatus
import com.linkpehle.intel.identity.ProductionRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Test 17: false-positive regression. Genuine domains and harmless unusual links must not be
 * reported as impersonation. These tests must not be weakened to make other tests pass.
 */
class FalsePositiveRegressionTest {

    private fun prod(url: String) = IdentityFixtures.identity(url, ProductionRegistry.data)

    private fun assertNotImpersonation(url: String) {
        val r = prod(url)
        assertFalse("$url must not be impersonation (got ${r.status})", r.status == IdentityStatus.POSSIBLE_BRAND_IMPERSONATION)
    }

    @Test
    fun genuineOfficialLinksAreNotFlagged() {
        listOf(
            "https://sbi.bank.in/",
            "https://onlinesbi.sbi.bank.in/",
            "https://www.hdfc.bank.in/",
            "https://www.irctc.co.in/nget/train-search",
            "https://www.flipkart.com/mobile-phones-store"
        ).forEach { url ->
            val r = prod(url)
            assertFalse("$url -> ${r.status}", r.status == IdentityStatus.POSSIBLE_BRAND_IMPERSONATION)
            assertFalse("$url -> ${r.status}", r.status == IdentityStatus.UNVERIFIED_RELATIONSHIP)
        }
    }

    @Test
    fun amazonIndiaIsNotImpersonationWhileRegistryEntryIsPending() {
        // amazon-in is PENDING in the production registry (see docs/OFFICIAL_REGISTRY.md), so its brand
        // cannot be used to call anything impersonation. Expected: UNVERIFIED, never an accusation.
        val r = prod("https://www.amazon.in/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertFalse(r.status == IdentityStatus.POSSIBLE_BRAND_IMPERSONATION)
    }

    @Test
    fun harmlessUnrelatedLinksHaveNoBrandClaim() {
        listOf(
            "https://example-shop.in/paypal/checkout",
            "https://googleusercontent.com/",
            "https://github.io/user/project",
            "https://wikipedia.org/wiki/State_Bank_of_India"
        ).forEach { url ->
            val r = prod(url)
            assertNull("$url should name no registry company", r.claimedCompany)
            assertNotImpersonation(url)
        }
    }

    @Test
    fun brandInPathOrQueryIsNotIdentity() {
        val r = prod("https://example.com/?q=sbi+official+login&ref=irctc")
        assertNull(r.claimedCompany)
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
    }

    @Test
    fun brandNamedSiteOnGithubPagesIsOnlyUnverified() {
        // "sbi-tools" on github.io is a user site. One brand word, no action word: not impersonation.
        assertNotImpersonation("https://sbi-tools.github.io/")
    }

    @Test
    fun officialDomainWithOwnLoginSubdomainIsNotImpersonation() {
        assertNotImpersonation("https://login.sbi.bank.in/")
        assertNotImpersonation("https://now.hdfc.bank.in/")
    }

    @Test
    fun legitimateAffiliateWordsDoNotTriggerImpersonation() {
        assertNotImpersonation("https://flipkart-affiliate-deals.example/")
        assertNotImpersonation("https://amazon-deals-blog.example/")
    }

    @Test
    fun partnerWithNoCredentialWordsIsUnverifiedNotImpersonation() {
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, prod("https://irctc-trains-guide.example/").status)
    }
}
