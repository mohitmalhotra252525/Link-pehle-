package com.linkpehle.identity

import com.linkpehle.intel.identity.RegistryParser
import com.linkpehle.intel.identity.RegistryUpdater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Registry update rules: checksum required, no rollback, no silent replacement of verified records. */
class RegistryUpdateTest {

    private val psl = IdentityFixtures.psl
    private val current = IdentityFixtures.fixture
    private val base = IdentityFixtures.FIXTURE_REGISTRY_TEXT

    private fun newer(text: String) = text.replace("GENERATED_ON: 2026-12-29", "GENERATED_ON: 2027-01-15")

    private fun sha(text: String) = RegistryParser.sha256(text)

    @Test
    fun updateWithoutChecksumIsRefused() {
        val r = RegistryUpdater.apply(current, newer(base), null, psl)
        assertTrue(r is RegistryUpdater.Result.Rejected)
        assertTrue((r as RegistryUpdater.Result.Rejected).errors.single().contains("no expected SHA-256"))
    }

    @Test
    fun checksumMismatchIsRefused() {
        val candidate = newer(base)
        val r = RegistryUpdater.apply(current, candidate, "0".repeat(64), psl)
        assertTrue(r is RegistryUpdater.Result.Rejected)
        assertTrue((r as RegistryUpdater.Result.Rejected).errors.single().contains("checksum mismatch"))
    }

    @Test
    fun malformedUpdateWithCorrectChecksumIsRefused() {
        val candidate = base.replace("FORMAT: lp-registry/1", "FORMAT: lp-registry/9")
        val r = RegistryUpdater.apply(current, candidate, sha(candidate), psl)
        assertTrue(r is RegistryUpdater.Result.Rejected)
    }

    @Test
    fun olderRegistryIsRefusedAsRollback() {
        val older = base.replace("GENERATED_ON: 2026-12-29", "GENERATED_ON: 2026-12-01")
        val r = RegistryUpdater.apply(current, older, sha(older), psl)
        assertTrue(r is RegistryUpdater.Result.Rejected)
        assertTrue((r as RegistryUpdater.Result.Rejected).errors.any { it.contains("rollback refused") })
    }

    @Test
    fun removingVerifiedCompanyIsRefused() {
        // Drop the whole fixture-zephyr block by keeping only the pending and lapsed companies.
        val candidate = newer(base).split("\nCOMPANY\n").let { parts ->
            listOf(parts[0]) + parts.drop(1).filterNot { it.startsWith("id: fixture-zephyr") }.map { "COMPANY\n$it" }
        }.joinToString("\n")
        val r = RegistryUpdater.apply(current, candidate, sha(candidate), psl)
        assertTrue(r is RegistryUpdater.Result.Rejected)
        assertTrue((r as RegistryUpdater.Result.Rejected).errors.any { it.contains("missing from the update") })
    }

    @Test
    fun removingOfficialDomainFromVerifiedCompanyIsRefused() {
        val candidate = newer(base).replace("DOMAIN\ndomain: zephyr-old.example\nrole: LEGACY\nsubdomains:\nnotes: FIXTURE legacy domain.\n", "")
        val r = RegistryUpdater.apply(current, candidate, sha(candidate), psl)
        assertTrue(r is RegistryUpdater.Result.Rejected)
        assertTrue((r as RegistryUpdater.Result.Rejected).errors.any { it.contains("loses official domain") })
    }

    @Test
    fun downgradingVerifiedToPendingIsRefused() {
        val candidate = newer(base).replaceFirst("status: VERIFIED", "status: PENDING")
            .replaceFirst("verified_on: 2026-12-01\nlast_reviewed: 2026-12-01\nvalid_until: 2027-12-01\n", "")
        val r = RegistryUpdater.apply(current, candidate, sha(candidate), psl)
        assertTrue(r is RegistryUpdater.Result.Rejected)
        assertTrue((r as RegistryUpdater.Result.Rejected).errors.any { it.contains("would become PENDING") })
    }

    @Test
    fun explicitRevocationWithReasonIsAppliedAndListed() {
        val candidate = newer(base).replaceFirst(
            "status: VERIFIED\n",
            "status: REVOKED\nrevoked_reason: FIXTURE revocation test\n"
        ).replaceFirst("verified_on: 2026-12-01\nlast_reviewed: 2026-12-01\nvalid_until: 2027-12-01\n", "")
        val r = RegistryUpdater.apply(current, candidate, sha(candidate), psl)
        assertTrue("expected applied, got $r", r is RegistryUpdater.Result.Applied)
        val applied = r as RegistryUpdater.Result.Applied
        assertTrue(applied.changes.any { it.contains("REVOKED") && it.contains("FIXTURE revocation test") })
    }

    @Test
    fun validNewerUpdateAddingCompanyIsApplied() {
        val addition = """

            COMPANY
            id: fixture-added
            name: Added Test Co (FIXTURE)
            brand_tokens: addedco
            status: PENDING
            DOMAIN
            domain: addedco.example
            role: PRIMARY
        """.trimIndent()
        val candidate = newer(base) + addition + "\n"
        val r = RegistryUpdater.apply(current, candidate, sha(candidate), psl)
        assertTrue("expected applied, got $r", r is RegistryUpdater.Result.Applied)
        val applied = r as RegistryUpdater.Result.Applied
        assertTrue(applied.changes.any { it.contains("fixture-added") && it.contains("added") })
        assertEquals("2027-01-15", applied.data.generatedOn.toString())
    }
}
