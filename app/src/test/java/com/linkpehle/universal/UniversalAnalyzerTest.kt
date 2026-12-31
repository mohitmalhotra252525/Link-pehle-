package com.linkpehle.universal

import com.linkpehle.intel.UrlIntelligence
import com.linkpehle.intel.identity.CompanyIdentity
import com.linkpehle.intel.identity.IdentityStatus
import com.linkpehle.intel.identity.ProductionRegistry
import com.linkpehle.universal.RedirectInspector.RedirectHop
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

/**
 * Universal pipeline tests. Fixture providers are FIXTURE data and are labelled as such.
 * Production registry entries are used only where the test name says so.
 */
class UniversalAnalyzerTest {

    private val today = LocalDate.of(2026, 12, 29)

    private fun run(
        url: String,
        providers: List<ThreatProvider> = listOf(NoThreatProvider),
        consent: Boolean = false,
        hops: List<RedirectHop>? = null,
        html: String? = null,
        host: String? = null
    ) = UniversalAnalyzer.analyze(
        url,
        AnalysisOptions(
            providers = providers,
            consentToExternalLookup = consent,
            redirectHops = hops,
            pageHtml = html,
            pageHost = host,
            today = today,
            now = FixtureTime.NOW
        )
    )

    private val cleanRep = FixtureProvider(ProviderTrust.REPUTATION_ONLY, ThreatResult.Clean(FixtureTime.NOW))
    private val confirmedListed = FixtureProvider(
        ProviderTrust.CONFIRMED_SOURCE,
        ThreatResult.Listed(ListingScope.EXACT_URL, "FIXTURE label", FixtureTime.NOW)
    )

    // ---- Layer A + B: unknown, new and official domains

    @Test
    fun unknownDomainIsNeedsVerificationNotScam() {
        val r = run("https://new-example-shop.com/products")
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict)
        assertEquals("new-example-shop.com", r.actualDomain)
        assertEquals(IdentityStatus.UNVERIFIED_RELATIONSHIP, r.identity.status)
        assertTrue(r.reasons.any { it.contains("does not mean it is fraudulent") })
    }

    @Test
    fun unknownDomainWithCleanCompletedCheckIsNoKnownThreat() {
        val r = run("https://new-example-shop.com/", providers = listOf(cleanRep))
        assertEquals(UniversalVerdict.NO_KNOWN_THREAT, r.verdict)
    }

    @Test
    fun unknownDomainWithOnlyUnavailableChecksIsNotClean() {
        val r = run("https://new-example-shop.com/", providers = listOf(NoThreatProvider))
        assertFalse(r.verdict == UniversalVerdict.NO_KNOWN_THREAT)
        assertTrue(r.unavailableChecks.any { it.contains("Threat intelligence") })
        assertTrue(r.findings.any { it.category == FindingCategory.THREAT_INTEL && !it.completed && it.outcome == Outcome.UNKNOWN })
    }

    @Test
    fun officialRegistryDomainIsVerifiedExpected() {
        val r = run("https://sbi.bank.in/", providers = listOf(cleanRep))
        assertEquals(IdentityStatus.VERIFIED_OFFICIAL_DOMAIN, r.identity.status)
        assertEquals(UniversalVerdict.VERIFIED_EXPECTED, r.verdict)
    }

    @Test
    fun officialSubdomainPageWithLoginFormStaysVerified() {
        val html = "<form action=\"/login\"><input type=\"password\" name=\"pw\"></form>"
        val r = run("https://onlinesbi.sbi.bank.in/", html = html, host = "onlinesbi.sbi.bank.in")
        assertEquals(UniversalVerdict.VERIFIED_EXPECTED, r.verdict)
        assertTrue(r.behaviour!!.observations.any { it.code == "LOGIN_FORM" })
    }

    @Test
    fun officialDomainWithConfirmedListingIsConfirmedThreat() {
        val r = run("https://sbi.bank.in/", providers = listOf(confirmedListed))
        assertEquals(UniversalVerdict.CONFIRMED_THREAT, r.verdict)
        assertTrue(r.reasons.any { it.contains("does not override") })
    }

    // ---- Fake brands and misleading structures

    @Test
    fun fakeBankWithCredentialWordsIsSuspicious() {
        val r = run("https://sbi-kyc-update.xyz/login")
        assertEquals(UniversalVerdict.SUSPICIOUS, r.verdict)
        assertTrue(IndicatorGroup.IDENTITY_IMPERSONATION in r.groups)
    }

    @Test
    fun officialNameBeforeUnrelatedDomainIsSuspicious() {
        val r = run("https://sbi.bank.in.evil.example/")
        assertEquals(UniversalVerdict.SUSPICIOUS, r.verdict)
        assertEquals("evil.example", r.actualDomain)
    }

    // ---- Confirmed threat intelligence and weak signals

    @Test
    fun confirmedExactListingIsConfirmedThreat() {
        val r = run("https://new-example-shop.com/pay", providers = listOf(confirmedListed))
        assertEquals(UniversalVerdict.CONFIRMED_THREAT, r.verdict)
        val finding = r.findings.single { it.category == FindingCategory.THREAT_INTEL && it.completed && it.outcome == Outcome.POSITIVE }
        assertEquals(Reliability.CONFIRMED_THREAT_INTEL, finding.reliability)
    }

    @Test
    fun weakDomainListingAloneIsNeedsVerification() {
        val weak = FixtureProvider(
            ProviderTrust.REPUTATION_ONLY,
            ThreatResult.Listed(ListingScope.DOMAIN, "FIXTURE reputation", FixtureTime.NOW)
        )
        val r = run("https://new-example-shop.com/", providers = listOf(weak))
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict)
        assertTrue(r.reasons.any { it.contains("single indicator") })
    }

    @Test
    fun domainListingPlusDeceptiveUrlIsSuspicious() {
        val weak = FixtureProvider(
            ProviderTrust.REPUTATION_ONLY,
            ThreatResult.Listed(ListingScope.DOMAIN, "FIXTURE reputation", FixtureTime.NOW)
        )
        // punycode host (URL_DECEPTION) + weak reputation listing = two independent groups
        val r = run("https://xn--pypal-4ve.com/login", providers = listOf(weak))
        assertTrue(IndicatorGroup.URL_DECEPTION in r.groups)
        assertTrue(IndicatorGroup.THREAT_WEAK in r.groups)
        assertEquals(UniversalVerdict.SUSPICIOUS, r.verdict)
    }

    @Test
    fun contradictoryCleanCheckDoesNotHideConfirmedListing() {
        val r = run("https://new-example-shop.com/", providers = listOf(cleanRep, confirmedListed))
        assertEquals(UniversalVerdict.CONFIRMED_THREAT, r.verdict)
    }

    // ---- Provider handling

    @Test
    fun externalProviderIsNotCalledWithoutConsent() {
        val p = FixtureProvider(ProviderTrust.CONFIRMED_SOURCE, ThreatResult.Clean(FixtureTime.NOW), sendsUrlExternally = true)
        val r = run("https://new-example-shop.com/private?x=1", providers = listOf(p), consent = false)
        assertEquals(0, p.calls)
        assertTrue(r.threatChecks.single().result is ThreatResult.Unavailable)
        assertFalse(r.verdict == UniversalVerdict.NO_KNOWN_THREAT)
    }

    @Test
    fun externalProviderIsCalledWithConsent() {
        val p = FixtureProvider(ProviderTrust.CONFIRMED_SOURCE, ThreatResult.Clean(FixtureTime.NOW), sendsUrlExternally = true)
        run("https://new-example-shop.com/", providers = listOf(p), consent = true)
        assertEquals(1, p.calls)
    }

    @Test
    fun throwingProviderBecomesUnavailableWithoutLeakingMessage() {
        val r = run("https://new-example-shop.com/", providers = listOf(FixtureThrowingProvider()))
        val result = r.threatChecks.single().result
        assertTrue(result is ThreatResult.Unavailable)
        assertFalse((result as ThreatResult.Unavailable).reason.contains("secret-looking"))
        assertFalse(r.verdict == UniversalVerdict.NO_KNOWN_THREAT)
    }

    // ---- IP, shortener, punycode, invalid input

    @Test
    fun publicIpLinkIsNotAccusedWithoutEvidence() {
        val r = run("http://8.8.8.8/login")
        assertFalse(r.verdict == UniversalVerdict.CONFIRMED_THREAT || r.verdict == UniversalVerdict.SUSPICIOUS)
        assertEquals(IdentityStatus.NO_BRAND_CLAIM, r.identity.status)
    }

    @Test
    fun privateIpLinkIsSingleIndicatorAtMost() {
        val r = run("http://192.168.1.10/login")
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict)
        assertTrue(IndicatorGroup.URL_DECEPTION in r.groups)
    }

    @Test
    fun shortenedLinkIsNotAVerdictByItselfAndDestinationIsUnknown() {
        val r = run("https://bit.ly/abc123")
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict)
        assertNull(r.finalDestination)
        assertTrue(r.unavailableChecks.any { it.contains("Redirect chain") })
    }

    @Test
    fun punycodeLinkIsReviewedNotCondemned() {
        val r = run("https://xn--pypal-4ve.com/login")
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict)
    }

    @Test
    fun plainTextIsNotAWebLink() {
        val r = run("hello, please call me later")
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict)
        assertTrue(r.reasons.first().contains("not a usable web link"))
    }

    @Test
    fun intentLinkIsNotAWebLink() {
        val r = run("intent://sbi.bank.in/#Intent;scheme=https;end")
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict)
        assertEquals(null, r.actualDomain)
    }

    // ---- Redirects (recorded chains only)

    @Test
    fun noRecordedChainMeansRedirectsAreUnavailableNotClean() {
        val r = run("https://new-example-shop.com/")
        assertFalse(r.redirect?.completed == true)
        assertNull(r.finalDestination)
        val f = r.findings.single { it.category == FindingCategory.REDIRECT }
        assertFalse(f.completed)
        assertEquals(Outcome.UNKNOWN, f.outcome)
    }

    @Test
    fun recordedCrossDomainChainSetsFinalDestination() {
        val hops = listOf(
            RedirectHop("https://new-example-shop.com/offer", 302, "https://cheap-deals.example/go"),
            RedirectHop("https://cheap-deals.example/go", 200)
        )
        val r = run("https://new-example-shop.com/offer", hops = hops)
        assertEquals("https://cheap-deals.example/go", r.finalDestination)
        assertTrue(IndicatorGroup.REDIRECT_CONCERN in r.groups)
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict) // single group only
    }

    @Test
    fun redirectConcernPlusPageConcernIsSuspicious() {
        val hops = listOf(
            RedirectHop("https://new-example-shop.com/offer", 302, "https://collect.example/form"),
            RedirectHop("https://collect.example/form", 200)
        )
        val html = "<form action=\"https://harvest.example/save\"><input type=\"password\"></form>"
        val r = run("https://new-example-shop.com/offer", hops = hops, html = html, host = "collect.example")
        assertTrue(IndicatorGroup.REDIRECT_CONCERN in r.groups)
        assertTrue(IndicatorGroup.PAGE_BEHAVIOUR in r.groups)
        assertEquals(UniversalVerdict.SUSPICIOUS, r.verdict)
    }

    @Test
    fun recordedChainWithInternalTargetIsReported() {
        val hops = listOf(
            RedirectHop("https://new-example-shop.com/", 302, "http://169.254.169.254/"),
            RedirectHop("http://169.254.169.254/", 200)
        )
        val r = run("https://new-example-shop.com/", hops = hops)
        assertNotNullish(r.redirect?.blockedTarget)
        assertTrue(IndicatorGroup.REDIRECT_CONCERN in r.groups)
    }

    // ---- Page content

    @Test
    fun loginFormOnUnknownDomainIsNotSuspicious() {
        val html = "<form action=\"/login\"><input type=\"password\" name=\"pw\"></form>"
        val r = run("https://new-example-shop.com/login", html = html, host = "new-example-shop.com")
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict)
        assertFalse(IndicatorGroup.PAGE_BEHAVIOUR in r.groups)
    }

    @Test
    fun paymentFormOnUnknownDomainIsNotSuspicious() {
        val html = "<form action=\"/pay\"><label>Card number</label><input name=\"c\"></form>"
        val r = run("https://new-example-shop.com/pay", html = html, host = "new-example-shop.com")
        assertFalse(r.verdict == UniversalVerdict.SUSPICIOUS || r.verdict == UniversalVerdict.CONFIRMED_THREAT)
    }

    @Test
    fun otpOnlyOnUnknownDomainIsSingleIndicator() {
        val r = run("https://new-example-shop.com/", html = "<input name=\"otp\">", host = "new-example-shop.com")
        assertTrue(IndicatorGroup.PAGE_BEHAVIOUR in r.groups)
        assertEquals(UniversalVerdict.NEEDS_VERIFICATION, r.verdict)
    }

    @Test
    fun unretrievedPageIsListedAsUnavailable() {
        val r = run("https://new-example-shop.com/")
        assertTrue(r.unavailableChecks.any { it.contains("Page content") })
        assertNull(r.behaviour)
    }

    // ---- Redaction in the report

    @Test
    fun sensitiveParameterValuesDoNotAppearInReport() {
        val r = run("https://new-example-shop.com/verify?otp=123456&password=hunter2")
        assertFalse(r.submittedUrl.contains("123456"))
        assertFalse(r.submittedUrl.contains("hunter2"))
    }

    // ---- Phase 0 / 1 / 2 integration

    @Test
    fun reportAgreesWithPhase1AndPhase2() {
        val url = "https://xn--pypal-4ve.com/login"
        val analysis = UrlIntelligence.analyze(url)
        val identity = CompanyIdentity.evaluate(analysis, ProductionRegistry.data, today)
        val r = run(url)
        assertEquals(analysis.registrableDomain, r.actualDomain)
        assertEquals(identity.status, r.identity.status)
        assertEquals(UniversalAnalyzer.ENGINE_VERSION, r.engineVersion)
    }

    @Test
    fun everyCheckThatDidNotRunIsUnknown() {
        val r = run("https://new-example-shop.com/", providers = listOf(NoThreatProvider))
        r.findings.filter { !it.completed }.forEach { assertEquals(it.title, Outcome.UNKNOWN, it.outcome) }
    }

    // ---- False-positive regression: genuine domains must not be flagged

    @Test
    fun genuineSitesAreNotFlaggedByUniversalRules() {
        listOf(
            "https://github.com/user/repo",
            "https://en.wikipedia.org/wiki/State_Bank_of_India",
            "https://www.irctc.co.in/nget/train-search",
            "https://www.flipkart.com/mobile-phones-store",
            "https://accounts.google.com/"
        ).forEach { url ->
            val r = run(url, providers = listOf(cleanRep))
            assertFalse("$url -> ${r.verdict}", r.verdict == UniversalVerdict.SUSPICIOUS || r.verdict == UniversalVerdict.CONFIRMED_THREAT)
        }
    }

    private fun assertNotNullish(v: Any?) = assertTrue("expected a value", v != null)
}
