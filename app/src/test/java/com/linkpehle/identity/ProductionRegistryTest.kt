package com.linkpehle.identity

import com.linkpehle.intel.identity.DomainRole
import com.linkpehle.intel.identity.EffectiveStatus
import com.linkpehle.intel.identity.ProductionRegistry
import com.linkpehle.intel.identity.RegistryStatus
import com.linkpehle.intel.identity.SourceKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URI

/**
 * Checks on the REAL production registry (src/main/resources/registry/official_registry.txt).
 * These are not fixtures. Each assertion reflects a source recorded in the file.
 */
class ProductionRegistryTest {

    private val data get() = ProductionRegistry.data

    @Test
    fun registryVersionAndCompanyIds() {
        assertEquals("2026.12.29-1", data.version)
        assertEquals(
            // Expanded on 2026-12-29 with official evidence for Paytm, Axis, ICICI, PhonePe, Google, Microsoft, Apple.
            setOf(
                "sbi", "hdfc-bank", "irctc", "amazon-in", "flipkart",
                "paytm", "axis-bank", "icici-bank", "phonepe", "google", "microsoft", "apple"
            ),
            data.companies.map { it.id }.toSet()
        )
    }

    @Test
    fun amazonIndiaIsPendingUntilOperatorStatementIsReread() {
        val amazon = data.companies.single { it.id == "amazon-in" }
        assertEquals(RegistryStatus.PENDING, amazon.status)
        assertEquals(null, amazon.verifiedOn)
        assertTrue(amazon.sources.none { it.kind.official })
        assertEquals(false, amazon.effectiveStatus(IdentityFixtures.TODAY, data.maxReviewAgeDays).usable)
    }

    @Test
    fun everyVerifiedProductionCompanyHasOfficialSource() {
        data.companies.filter { it.status == RegistryStatus.VERIFIED }.forEach { c ->
            assertEquals("${c.id} status", RegistryStatus.VERIFIED, c.status)
            assertTrue("${c.id} needs an official source", c.sources.any { it.kind.official })
            assertTrue("${c.id} needs a PRIMARY domain", c.domains.any { it.role == DomainRole.PRIMARY })
            assertTrue("${c.id} needs a verified date", c.verifiedOn != null && c.lastReviewedOn != null)
        }
    }

    @Test
    fun everyVerifiedProductionCompanyIsUsableOnTheTestDate() {
        data.companies.filter { it.status == RegistryStatus.VERIFIED }.forEach { c ->
            val status = c.effectiveStatus(IdentityFixtures.TODAY, data.maxReviewAgeDays)
            assertEquals("${c.id}", EffectiveStatus.VERIFIED, status)
        }
    }

    @Test
    fun officialWebsiteHostBelongsToTheCompanyDomains() {
        data.companies.filter { it.officialWebsite != null }.forEach { c ->
            val host = URI(c.officialWebsite!!).host
            val registrable = ProductionRegistry.publicSuffixList().lookup(host).registrableDomain
            assertTrue("${c.id}: $host not in domains", c.domains.any { it.domain == registrable })
        }
    }

    @Test
    fun correctPrimaryDomainsAreRecorded() {
        fun primaries(id: String) = data.companies.single { it.id == id }.domains
            .filter { it.role == DomainRole.PRIMARY }.map { it.domain }
        assertEquals(listOf("sbi.bank.in"), primaries("sbi"))
        assertEquals(listOf("hdfc.bank.in"), primaries("hdfc-bank"))
        assertEquals(listOf("irctc.co.in"), primaries("irctc"))
        assertEquals(listOf("amazon.in"), primaries("amazon-in"))
        assertEquals(listOf("flipkart.com"), primaries("flipkart"))
    }

    @Test
    fun domainsNotVerifiedAreNotInTheRegistry() {
        val all = data.companies.flatMap { it.domains.map { d -> d.domain } }.toSet()
        assertTrue("irctc.com must not be listed as official (not verified)", "irctc.com" !in all)
        assertTrue("amazon.com must not be listed for Amazon India", "amazon.com" !in all)
    }

    @Test
    fun publicCorroborationIsMarkedAsNotOfficial() {
        val corroboration = data.companies.flatMap { it.sources }.filter { it.kind == SourceKind.PUBLIC_CORROBORATION }
        assertTrue(corroboration.isNotEmpty())
        assertTrue(corroboration.none { it.kind.official })
    }

    @Test
    fun usableDomainsByBrandFeedsPhase1() {
        val map = ProductionRegistry.usableDomainsByBrand(IdentityFixtures.TODAY)
        assertTrue("sbi.bank.in" in map.getValue("sbi"))
        assertTrue("hdfc.bank.in" in map.getValue("hdfc"))
        assertTrue("hdfcbank.com" in map.getValue("hdfcbank"))
        assertTrue("pending amazon-in must not feed the Phase 1 brand list", "amazon" !in map)
    }
}
