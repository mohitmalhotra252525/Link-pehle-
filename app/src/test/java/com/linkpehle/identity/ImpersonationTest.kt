package com.linkpehle.identity

import com.linkpehle.intel.identity.IdentityStatus
import com.linkpehle.intel.identity.IndicatorCode
import com.linkpehle.intel.identity.IndicatorStrength
import com.linkpehle.intel.identity.ProductionRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests 3 (misleading nested structures), 4 (brand inside unrelated domain), 5 (prefix/suffix),
 * 6 (hyphenated imitations). Production companies are used for the real examples in the spec.
 */
class ImpersonationTest {

    private fun prod(url: String) = IdentityFixtures.identity(url, ProductionRegistry.data)
    private fun fx(url: String) = IdentityFixtures.identity(url)

    private fun codes(r: com.linkpehle.intel.identity.IdentityReport) =
        r.primary?.indicators?.map { it.code }?.toSet().orEmpty()

    // 3. misleading nested domain structures

    @Test
    fun officialNameBeforeUnrelatedRegistrableIsPossibleImpersonation() {
        val r = prod("https://sbi.co.in.example.com/")
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
        assertEquals("example.com", r.actualRegistrableDomain)
        assertTrue(IndicatorCode.MISLEADING_STRUCTURE in codes(r))
        // Not an official domain, so the approved-subdomain question does not apply: null, not false.
        assertNull(r.approvedSubdomainMatch)
    }

    @Test
    fun officialBankInStructureIsPossibleImpersonation() {
        val r = prod("https://sbi.bank.in.evil.example/")
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
        assertTrue(r.primary!!.explanation.contains("not proof of fraud"))
    }

    @Test
    fun irctcStructureWithHelpWordIsPossibleImpersonation() {
        val r = prod("https://irctc.co.in.booking-help.net/")
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
        assertEquals("booking-help.net", r.actualRegistrableDomain)
    }

    @Test
    fun amazonStructureIsNotImpersonationWhileEntryIsPending() {
        // amazon-in is PENDING, so no impersonation verdict is made against it. Same structure on the
        // FIXTURE brand is tested below.
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, prod("https://amazon.in.deals-offers.example/").status)
    }

    @Test
    fun fixtureAmazonLikeStructureIsPossibleImpersonation() {
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, fx("https://zephyrbank.example.deals-offers.example/").status)
    }

    @Test
    fun fixtureNestedStructureIsPossibleImpersonation() {
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, fx("https://zephyrbank.example.attacker.example/").status)
    }

    @Test
    fun officialSubdomainStructureWithoutRegistrableMatchIsNotOfficial() {
        // The official domain only appears inside the path. Paths never change identity.
        val r = prod("https://example.com/sbi.co.in/login")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertEquals(null, r.claimedCompany)
    }

    // 4. brand names inside unrelated registrable domains

    @Test
    fun brandAsSubdomainOnlyIsNotEnoughForImpersonation() {
        val r = prod("https://sbi.someshop.example/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertEquals("State Bank of India", r.claimedCompany)
        assertTrue(IndicatorCode.BRAND_IN_SUBDOMAIN in codes(r))
        assertEquals(IndicatorStrength.LOW, r.primary!!.indicators.single { it.code == IndicatorCode.BRAND_IN_SUBDOMAIN }.strength)
    }

    @Test
    fun brandAsWholeRegisteredNameWithoutActionWordIsOnlyUnverified() {
        // One MEDIUM indicator on its own is not enough (see rule: two distinct MEDIUM indicators).
        val r = prod("https://sbi.xyz/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
    }

    @Test
    fun brandAsPartOfLongerWordIsNotAClaim() {
        // "sbinfoods" contains "sbi" as text, but is not the whole word "sbi" (Phase 0 regression case).
        val r = prod("https://sbinfoods.example/")
        assertEquals(null, r.claimedCompany)
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
    }

    // 5. prefix and suffix imitations

    @Test
    fun sbiKycUpdateDomainIsPossibleImpersonation() {
        val r = prod("https://sbi-kyc-update.xyz/")
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
        assertTrue(IndicatorCode.BRAND_IN_REGISTRABLE_NAME in codes(r))
        assertTrue(IndicatorCode.CREDENTIAL_OR_PAYMENT_WORD in codes(r))
    }

    @Test
    fun sbiLoginExampleDomainIsNotOfficialAndIsPossibleImpersonation() {
        // Spec example: "sbi-login-example.com must not be treated as official merely because it contains SBI."
        val r = prod("https://sbi-login-example.com/")
        assertFalse(r.status == IdentityStatus.VERIFIED_OFFICIAL_DOMAIN || r.status == IdentityStatus.APPROVED_SUBDOMAIN)
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
    }

    @Test
    fun secureBrandPrefixIsPossibleImpersonation() {
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, prod("https://secure-sbi.example/").status)
    }

    @Test
    fun brandGluedToLoginWordIsPossibleImpersonation() {
        val r = prod("https://sbilogin.example/")
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
        assertTrue(IndicatorCode.BRAND_GLUED_TO_WORD in codes(r))
    }

    @Test
    fun brandWithOnlyCommerceWordIsUnverified() {
        // "deals" and "offers" are not credential words, so only one MEDIUM indicator is present.
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, prod("https://sbi-deals-offers.example.net/").status)
    }

    @Test
    fun officialClaimWordWithBrandIsPossibleImpersonation() {
        val r = prod("https://official-sbi.example/")
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, r.status)
        assertTrue(IndicatorCode.OFFICIAL_CLAIM_WORD in codes(r))
    }

    // 6. hyphenated imitations

    @Test
    fun hyphenatedBankNameAloneIsUnverifiedNotImpersonation() {
        val r = prod("https://hdfc-bank.com/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertEquals("HDFC Bank Limited", r.claimedCompany)
    }

    @Test
    fun hyphenatedBankNameWithLoginIsPossibleImpersonation() {
        assertEquals(IdentityStatus.POSSIBLE_BRAND_IMPERSONATION, prod("https://hdfc-bank-login.example/").status)
    }

    @Test
    fun hyphenatedStrongEvidenceWithoutCredentialWordIsNotEnough() {
        // Single brand word plus a "help" word (not a credential word): stays unverified.
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, prod("https://irctc-booking.example/").status)
    }

    @Test
    fun impersonationRequiresUsableRegistryEntry() {
        // The fixture pending company has no verified domains, so no imitation judgement is possible.
        val r = fx("https://pendingco-login.example/")
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.status)
        assertTrue(r.primary!!.explanation.contains("No imitation judgement"))
    }
}
