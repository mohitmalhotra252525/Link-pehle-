package com.linkpehle.identity

import com.linkpehle.intel.SignalCode
import com.linkpehle.intel.UrlIntelligence
import com.linkpehle.intel.identity.CompanyIdentity
import com.linkpehle.intel.identity.IdentityStatus
import com.linkpehle.intel.identity.ProductionRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Test 16: integration of the Phase 2 identity result with the Phase 1 URL analysis.
 */
class IntegrationTest {

    private fun both(url: String) = UrlIntelligence.analyze(url) to
        CompanyIdentity.evaluate(UrlIntelligence.analyze(url), ProductionRegistry.data, IdentityFixtures.TODAY)

    @Test
    fun productionRegistryLoadsWithoutErrors() {
        assertTrue("registry errors: ${ProductionRegistry.loadErrors}", ProductionRegistry.loadErrors.isEmpty())
        // 12 companies as of 2026-12-29 (see docs/OFFICIAL_REGISTRY.md). Amazon is PENDING and still counted here.
        assertEquals(12, ProductionRegistry.data.companies.size)
    }

    @Test
    fun combinedReportForVerifiedRelationship() {
        val (analysis, identity) = both("https://sbi.bank.in/")
        assertEquals("sbi.bank.in", analysis.registrableDomain)
        assertEquals("sbi.bank.in", identity.actualRegistrableDomain)
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, identity.status)
        // Phase 1 must not report its brand check against the official domain (registry union works).
        assertFalse(analysis.signals.any { it.code == SignalCode.BRAND_OUTSIDE_OFFICIAL })
    }

    @Test
    fun combinedReportForMisleadingDomainMatchesSpecExample() {
        val (analysis, identity) = both("https://sbi.co.in.example.com/")
        assertEquals("example.com", analysis.registrableDomain)
        assertEquals("example.com", identity.actualRegistrableDomain)
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, identity.status)
        assertEquals("State Bank of India", identity.claimedCompany)
        assertNotNull(identity.primary)
    }

    @Test
    fun combinedReportForUnknownDomainMatchesSpecExample() {
        val (_, identity) = both("https://new-example.com/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, identity.status)
        assertEquals(null, identity.claimedCompany)
    }

    @Test
    fun phase1SignalsStillPresentAlongsideIdentity() {
        // Phase 0 expectation kept: the brand word outside the official domain is still a Phase 1 REVIEW.
        val (analysis, identity) = both("https://sbi-kyc-update.xyz/")
        assertTrue(analysis.signals.any { it.code == SignalCode.BRAND_OUTSIDE_OFFICIAL })
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, identity.status)
    }

    @Test
    fun missingChecksAlwaysListed() {
        val (_, identity) = both("https://sbi.bank.in/")
        assertTrue(identity.missingChecks.any { it.contains("No live ownership check") })
        assertTrue(identity.missingChecks.any { it.contains("Registry snapshot") })
    }

    @Test
    fun identityIsDeterministic() {
        val a = both("https://sbi-kyc-update.xyz/").second
        val b = both("https://sbi-kyc-update.xyz/").second
        assertEquals(a, b)
    }
}
