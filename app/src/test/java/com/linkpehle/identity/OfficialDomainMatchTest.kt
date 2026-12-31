package com.linkpehle.identity

import com.linkpehle.intel.identity.IdentityStatus
import com.linkpehle.intel.identity.OfficialMatch
import com.linkpehle.intel.identity.ProductionRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests 1 (verified official registrable-domain matching) and 2 (approved official subdomains).
 * Fixture cases use FIXTURE companies. Production cases use the real registry entries.
 */
class OfficialDomainMatchTest {

    private fun fx(url: String) = IdentityFixtures.identity(url)
    private fun prod(url: String) = IdentityFixtures.identity(url, ProductionRegistry.data)

    // ---- fixture (test-only) records

    @Test
    fun fixtureVerifiedDomainMatches() {
        val r = fx("https://zephyrbank.example/login-page")
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, r.status)
        assertEquals(OfficialMatch.YES, r.officialMatch)
        assertEquals("fixture-zephyr", r.primary?.companyId)
    }

    @Test
    fun fixtureApprovedSubdomainMatches() {
        val r = fx("https://netbank.zephyrbank.example/")
        assertEquals(IdentityStatus.APPROVED_SUBDOMAIN, r.status)
        assertEquals(true, r.approvedSubdomainMatch)
    }

    @Test
    fun fixtureUnapprovedSubdomainOfOfficialDomainIsNotApproved() {
        val r = fx("https://login.zephyrbank.example/")
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, r.status)
        assertEquals(false, r.approvedSubdomainMatch)
        assertTrue(r.explanation.contains("not on the approved list"))
    }

    @Test
    fun fixtureLegacyDomainIsOfficialAndSaysSo() {
        val r = fx("https://zephyr-old.example/")
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, r.status)
        assertTrue(r.explanation.contains("legacy"))
    }

    @Test
    fun fixturePendingDomainIsNotOfficial() {
        val r = fx("https://pendingco.example/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertEquals(OfficialMatch.UNKNOWN, r.officialMatch)
    }

    @Test
    fun fixtureExpiredDomainIsNotOfficial() {
        val r = fx("https://lapsedco.example/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertTrue(r.explanation.contains("expired"))
    }

    @Test
    fun fixtureStaleDomainIsStillUsedButFlagged() {
        val r = fx("https://staleco.example/")
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, r.status)
        assertTrue(r.primary!!.missingChecks.any { it.contains("older than the review period") })
    }

    // ---- production registry: the five example companies (real, verified entries)

    @Test
    fun sbiCorporateDomainIsVerified() {
        val r = prod("https://sbi.bank.in/")
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, r.status)
        assertEquals("State Bank of India", r.claimedCompany)
        assertEquals("sbi.bank.in", r.actualRegistrableDomain)
    }

    @Test
    fun sbiLegacyDomainsAreVerifiedAsLegacy() {
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, prod("https://sbi.co.in/").status)
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, prod("https://onlinesbi.sbi/").status)
    }

    @Test
    fun sbiApprovedSubdomainIsApproved() {
        val r = prod("https://onlinesbi.sbi.bank.in/")
        assertEquals(IdentityStatus.APPROVED_SUBDOMAIN, r.status)
        assertEquals(true, r.approvedSubdomainMatch)
    }

    @Test
    fun sbiLoginLabelIsNotApprovedEvenThoughDomainIsOfficial() {
        // "login" is not in the registry's approved list. Its domain is still the official one.
        val r = prod("https://login.sbi.bank.in/")
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, r.status)
        assertEquals(false, r.approvedSubdomainMatch)
    }

    @Test
    fun sbiCoInLoginSubdomainIsOfficialButNotApproved() {
        // A subdomain of sbi.co.in is only official if the registrable domain is official. sbi.co.in is
        // a verified LEGACY domain here, so this one is official. The test documents that rule.
        val r = prod("https://login.sbi.co.in/")
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, r.status)
        assertEquals(false, r.approvedSubdomainMatch)
    }

    @Test
    fun hdfcPrimaryAndApprovedSubdomain() {
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, prod("https://www.hdfc.bank.in/").status)
        val now = prod("https://now.hdfc.bank.in/")
        assertEquals(IdentityStatus.APPROVED_SUBDOMAIN, now.status)
        assertEquals("HDFC Bank Limited", now.claimedCompany)
    }

    @Test
    fun hdfcLegacyDomainAndNearMe() {
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, prod("https://www.hdfcbank.com/").status)
        // near-me was NOT observed on an official page, so it is not an approved subdomain.
        val near = prod("https://near-me.hdfcbank.com/")
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, near.status)
        assertEquals(false, near.approvedSubdomainMatch)
    }

    @Test
    fun irctcOfficialAndApprovedSubdomain() {
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, prod("https://www.irctc.co.in/").status)
        // air was NOT observed on an official page, so it is not approved.
        val air = prod("https://air.irctc.co.in/")
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, air.status)
        assertEquals(false, air.approvedSubdomainMatch)
    }

    @Test
    fun amazonIndiaAndFlipkartOfficialDomains() {
        // amazon-in is PENDING: its domain is listed but not usable until the operator statement is re-read.
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, prod("https://www.amazon.in/").status)
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, prod("https://www.flipkart.com/").status)
        assertEquals(IdentityStatus.APPROVED_SUBDOMAIN, prod("https://seller.flipkart.com/").status)
    }

    @Test
    fun explanationNeverClaimsSafety() {
        val texts = listOf(
            prod("https://sbi.bank.in/").explanation,
            prod("https://onlinesbi.sbi.bank.in/").explanation,
            fx("https://zephyrbank.example/").explanation
        )
        texts.forEach { assertFalse(it.contains("is safe", true)) }
        assertNotNull(texts[0])
    }
}
