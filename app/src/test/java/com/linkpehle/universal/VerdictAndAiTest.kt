package com.linkpehle.universal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Verdict rules, AI redaction and AI output validation. Pure logic, no fixtures needed. */
class VerdictAndAiTest {

    private fun inputs(
        official: Boolean = false,
        impersonation: Boolean = false,
        groups: Set<IndicatorGroup> = emptySet(),
        confirmed: Boolean = false,
        clean: Int = 0,
        web: Boolean = true
    ) = VerdictInputs(web, official, impersonation, groups, confirmed, clean)

    // ---- VerdictEngine

    @Test
    fun confirmedListingWinsEvenOverOfficialDomain() {
        assertEquals(UniversalVerdict.CONFIRMED_THREAT, VerdictEngine.decide(inputs(official = true, confirmed = true)).verdict)
    }

    @Test
    fun impersonationAloneIsSuspicious() {
        assertEquals(UniversalVerdict.SUSPICIOUS, VerdictEngine.decide(inputs(impersonation = true)).verdict)
    }

    @Test
    fun twoIndependentGroupsAreSuspicious() {
        val d = VerdictEngine.decide(inputs(groups = setOf(IndicatorGroup.URL_DECEPTION, IndicatorGroup.PAGE_BEHAVIOUR)))
        assertEquals(UniversalVerdict.SUSPICIOUS, d.verdict)
    }

    @Test
    fun oneGroupIsNeedsVerification() {
        assertEquals(
            UniversalVerdict.NEEDS_VERIFICATION,
            VerdictEngine.decide(inputs(groups = setOf(IndicatorGroup.THREAT_WEAK), clean = 1)).verdict
        )
    }

    @Test
    fun officialWithNoIndicatorsIsVerifiedExpected() {
        assertEquals(UniversalVerdict.VERIFIED_EXPECTED, VerdictEngine.decide(inputs(official = true, clean = 1)).verdict)
        assertEquals(UniversalVerdict.VERIFIED_EXPECTED, VerdictEngine.decide(inputs(official = true, clean = 0)).verdict)
    }

    @Test
    fun officialWithOneIndicatorIsNotVerifiedExpected() {
        val d = VerdictEngine.decide(inputs(official = true, groups = setOf(IndicatorGroup.REDIRECT_CONCERN)))
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, d.verdict)
    }

    @Test
    fun cleanCompletedCheckWithoutIndicatorsIsNoKnownThreat() {
        assertEquals(UniversalVerdict.NO_KNOWN_THREAT, VerdictEngine.decide(inputs(clean = 1)).verdict)
    }

    @Test
    fun noCompletedCheckNeverBecomesNoKnownThreat() {
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, VerdictEngine.decide(inputs(clean = 0)).verdict)
    }

    @Test
    fun nonWebLinkIsNeedsVerificationWithExplanation() {
        val d = VerdictEngine.decide(inputs(web = false))
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, d.verdict)
        assertTrue(d.reasons.single().contains("not a finding about any website"))
    }

    @Test
    fun everyVerdictHasARecommendedAction() {
        UniversalVerdict.values().forEach { assertTrue(VerdictEngine.recommendedAction(it).isNotBlank()) }
    }

    @Test
    fun noVerdictTextContainsAPercentage() {
        UniversalVerdict.values().forEach { assertFalse(VerdictEngine.recommendedAction(it).contains('%')) }
    }

    // ---- Finding invariants

    @Test(expected = IllegalArgumentException::class)
    fun incompleteCheckCannotClaimPositiveOutcome() {
        Finding(
            FindingCategory.REDIRECT, "x", "x", "src", null, Reliability.NOT_AVAILABLE,
            completed = false, outcome = Outcome.NEGATIVE, severity = Severity.NONE
        )
    }

    // ---- AiRedactor

    @Test
    fun redactsEmailPhoneCardAndOtp() {
        val out = AiRedactor.redact("mail me at person@example.com, call 9876543210, card 4111 1111 1111 1111, otp is 482913")
        assertFalse(out.contains("person@example.com"))
        assertFalse(out.contains("9876543210"))
        assertFalse(out.contains("4111"))
        assertFalse(out.contains("482913"))
    }

    @Test
    fun redactsQueryValuesAndSecretPairs() {
        val out = AiRedactor.redact("open https://site.example/a?token=abc123&x=1 password: hunter2")
        assertFalse(out.contains("abc123"))
        assertFalse(out.contains("hunter2"))
        assertTrue(out.contains("https://site.example/a"))
    }

    @Test
    fun aiIsDisabledByDefault() {
        assertFalse(NoAiExplainer.isEnabled)
        var threw = false
        try { NoAiExplainer.explain("x") } catch (e: IllegalStateException) { threw = true }
        assertTrue(threw)
    }

    // ---- AiOutputValidator

    private fun report(verdict: UniversalVerdict): UniversalReport {
        val analysis = com.linkpehle.intel.UrlIntelligence.analyze("https://new-example-shop.com/")
        return UniversalAnalyzer.analyzeAnalysis(
            analysis,
            AnalysisOptions(providers = listOf(NoThreatProvider), today = java.time.LocalDate.of(2026, 12, 29), now = FixtureTime.NOW)
        ).copy(verdict = verdict)
    }

    @Test
    fun validatorRejectsConfirmedScamClaimWithoutListing() {
        val v = AiOutputValidator.validate("This site is a scam.", report(UniversalVerdict.NEEDS_VERIFICATION))
        assertTrue(v.any { it.contains("confirmed threat") })
    }

    @Test
    fun validatorRejectsSafetyClaimsAndPercentages() {
        val r = report(UniversalVerdict.NO_KNOWN_THREAT)
        assertTrue(AiOutputValidator.validate("This link is 100% safe.", r).isNotEmpty())
        assertTrue(AiOutputValidator.validate("Risk is 20%.", r).isNotEmpty())
    }

    @Test
    fun validatorRejectsOfficialClaimForUnverifiedDomain() {
        val v = AiOutputValidator.validate("This is the official website of the bank.", report(UniversalVerdict.NEEDS_VERIFICATION))
        assertTrue(v.any { it.contains("official identity") })
    }

    @Test
    fun validatorRejectsRedirectClaimWhenNotChecked() {
        val v = AiOutputValidator.validate("The redirects were checked and the final destination is safe.", report(UniversalVerdict.NEEDS_VERIFICATION))
        assertTrue(v.any { it.contains("redirects") })
    }

    @Test
    fun validatorRejectsPageDescriptionWhenNoPageWasRetrieved() {
        val v = AiOutputValidator.validate("The page contains a login form asking for OTP.", report(UniversalVerdict.NEEDS_VERIFICATION))
        assertTrue(v.any { it.contains("page content") })
    }

    @Test
    fun validatorAcceptsCautiousExplanation() {
        val v = AiOutputValidator.validate(
            "This domain is not in the verified registry. That alone does not mean it is fraudulent. Check it through an official source.",
            report(UniversalVerdict.NEEDS_VERIFICATION)
        )
        assertTrue(v.isEmpty())
    }
}
