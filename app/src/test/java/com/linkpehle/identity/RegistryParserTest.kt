package com.linkpehle.identity

import com.linkpehle.intel.identity.EffectiveStatus
import com.linkpehle.intel.identity.RegistryParser
import com.linkpehle.intel.identity.RegistryStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Registry text validation: malformed data, unsourced verification, stale or expired records. */
class RegistryParserTest {

    private val psl = IdentityFixtures.psl
    private val header = """
        FORMAT: lp-registry/1
        REGISTRY_VERSION: test-1
        GENERATED_ON: 2026-12-29
    """.trimIndent() + "\n"

    private fun parse(text: String) = RegistryParser.parse(text, psl)

    private fun rejectedErrors(text: String): List<String> {
        val r = parse(text)
        assertTrue("expected rejection", r is RegistryParser.Result.Rejected)
        return (r as RegistryParser.Result.Rejected).errors
    }

    private val goodVerifiedCompany = """
        COMPANY
        id: fixture-good
        name: Good Test Co (FIXTURE)
        brand_tokens: goodtest
        status: VERIFIED
        official_website: https://goodtest.example/
        verified_on: 2026-12-01
        last_reviewed: 2026-12-01
        valid_until: 2027-12-01
        DOMAIN
        domain: goodtest.example
        role: PRIMARY
        SOURCE
        url: https://goodtest.example/
        publisher: FIXTURE
        title: FIXTURE source
        kind: COMPANY_WEBSITE
        checked_on: 2026-12-01
    """.trimIndent() + "\n"

    @Test
    fun wellFormedFixtureParses() {
        val r = parse(header + goodVerifiedCompany)
        assertTrue(r is RegistryParser.Result.Ok)
    }

    @Test
    fun verifiedRecordWithoutAnySourceIsRejected() {
        val text = header + goodVerifiedCompany.lines().filterNot { it.startsWith("SOURCE") || it.startsWith("url:") ||
            it.startsWith("publisher:") || it.startsWith("title:") || it.startsWith("kind:") ||
            it.startsWith("checked_on:") }.joinToString("\n") + "\n"
        val errors = rejectedErrors(text)
        assertTrue(errors.any { it.contains("no official SOURCE") })
    }

    @Test
    fun verifiedRecordWithOnlyPublicCorroborationIsRejected() {
        val text = header + goodVerifiedCompany.replace("kind: COMPANY_WEBSITE", "kind: PUBLIC_CORROBORATION")
        val errors = rejectedErrors(text)
        assertTrue(errors.any { it.contains("PUBLIC_CORROBORATION alone cannot verify") })
    }

    @Test
    fun pendingRecordWithoutSourceIsAllowedButNeverOfficial() {
        val text = header + """
            COMPANY
            id: fixture-pending2
            name: Pending Two (FIXTURE)
            brand_tokens: pendingtwo
            status: PENDING
            DOMAIN
            domain: pendingtwo.example
            role: PRIMARY
        """.trimIndent() + "\n"
        val r = parse(text) as RegistryParser.Result.Ok
        assertEquals(RegistryStatus.PENDING, r.data.companies.single().status)
        assertEquals(EffectiveStatus.PENDING, r.data.companies.single().effectiveStatus(IdentityFixtures.TODAY, 365))
        assertFalse(r.data.companies.single().effectiveStatus(IdentityFixtures.TODAY, 365).usable)
    }

    @Test
    fun missingFormatHeaderIsRejected() {
        val errors = rejectedErrors(header.replace("FORMAT: lp-registry/1\n", "") + goodVerifiedCompany)
        assertTrue(errors.any { it.contains("FORMAT") })
    }

    @Test
    fun unknownKeyIsRejected() {
        val errors = rejectedErrors(header + goodVerifiedCompany.replace("notes", "") + "favourite: yes\n")
        assertTrue(errors.any { it.contains("unknown key") || it.contains("expected") })
    }

    @Test
    fun domainThatIsNotRegistrableIsRejected() {
        val errors = rejectedErrors(header + goodVerifiedCompany.replace("domain: goodtest.example", "domain: co.in"))
        assertTrue(errors.any { it.contains("not a registrable domain") })
    }

    @Test
    fun uppercaseBrandTokenIsRejected() {
        val errors = rejectedErrors(header + goodVerifiedCompany.replace("brand_tokens: goodtest", "brand_tokens: GoodTest"))
        assertTrue(errors.any { it.contains("brand token") })
    }

    @Test
    fun genericBrandTokenIsRejected() {
        val errors = rejectedErrors(header + goodVerifiedCompany.replace("brand_tokens: goodtest", "brand_tokens: bank"))
        assertTrue(errors.any { it.contains("too generic") })
    }

    @Test
    fun duplicateCompanyIdIsRejected() {
        val errors = rejectedErrors(header + goodVerifiedCompany + "\n" + goodVerifiedCompany)
        assertTrue(errors.any { it.contains("duplicate company id") })
    }

    @Test
    fun domainAssignedToTwoCompaniesIsRejected() {
        val second = goodVerifiedCompany.replace("fixture-good", "fixture-other").replace("goodtest", "othertest")
            .replace("domain: othertest.example", "domain: goodtest.example")
        val errors = rejectedErrors(header + goodVerifiedCompany + "\n" + second)
        assertTrue(errors.any { it.contains("already assigned") })
    }

    @Test
    fun nonHttpsOfficialWebsiteIsRejected() {
        val errors = rejectedErrors(header + goodVerifiedCompany.replace("https://goodtest.example/\nverified_on", "http://goodtest.example/\nverified_on"))
        assertTrue(errors.any { it.contains("https") })
    }

    @Test
    fun datesOutOfOrderAreRejected() {
        val errors = rejectedErrors(header + goodVerifiedCompany.replace("last_reviewed: 2026-12-01", "last_reviewed: 2025-01-01"))
        assertTrue(errors.any { it.contains("verified_on <= last_reviewed") })
    }

    @Test
    fun registryWithoutCompaniesIsRejected() {
        val errors = rejectedErrors(header)
        assertTrue(errors.any { it.contains("no COMPANY") })
    }

    @Test
    fun controlCharactersAreRejected() {
        val errors = rejectedErrors(header + goodVerifiedCompany + "\u0007")
        assertTrue(errors.any { it.contains("control characters") })
    }

    @Test
    fun oversizedFileIsRejected() {
        val errors = rejectedErrors(header + "#" + "a".repeat(300 * 1024))
        assertTrue(errors.any { it.contains("larger than") })
    }

    @Test
    fun emptyTextIsRejected() {
        rejectedErrors("")
    }

    @Test
    fun expiredRecordIsNotUsable() {
        val lapsed = IdentityFixtures.fixture.companies.single { it.id == "fixture-lapsed" }
        assertEquals(EffectiveStatus.EXPIRED, lapsed.effectiveStatus(IdentityFixtures.TODAY, 365))
        assertFalse(lapsed.effectiveStatus(IdentityFixtures.TODAY, 365).usable)
    }

    @Test
    fun staleRecordIsUsableButFlagged() {
        val stale = IdentityFixtures.fixture.companies.single { it.id == "fixture-stale" }
        assertEquals(EffectiveStatus.VERIFIED_STALE, stale.effectiveStatus(IdentityFixtures.TODAY, 365))
        assertTrue(stale.effectiveStatus(IdentityFixtures.TODAY, 365).usable)
    }
}
