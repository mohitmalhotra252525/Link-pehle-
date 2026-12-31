package com.linkpehle.identity

import com.linkpehle.intel.PublicSuffixList
import com.linkpehle.intel.UrlIntelligence
import com.linkpehle.intel.identity.CompanyIdentity
import com.linkpehle.intel.identity.IdentityReport
import com.linkpehle.intel.identity.RegistryData
import com.linkpehle.intel.identity.RegistryParser
import java.time.LocalDate

/**
 * ==========================================================================================
 * TEST FIXTURES ONLY. NOTHING IN THIS FILE IS A PRODUCTION REGISTRY ENTRY.
 * "Zephyr", "Pending Test Co", "Lapsed Test Co" and "Stale Test Co" are invented for tests.
 * Every domain ends in ".example" (reserved for documentation and testing, RFC 2606).
 * Production data lives only in app/src/main/resources/registry/official_registry.txt.
 * ==========================================================================================
 */
internal object IdentityFixtures {

    val TODAY: LocalDate = LocalDate.of(2026, 12, 29)

    val FIXTURE_REGISTRY_TEXT = """
        # FIXTURE REGISTRY - FOR TESTS ONLY - NOT PRODUCTION DATA
        FORMAT: lp-registry/1
        REGISTRY_VERSION: fixture-1
        GENERATED_ON: 2026-12-29
        MAX_REVIEW_AGE_DAYS: 365

        COMPANY
        id: fixture-zephyr
        name: Zephyr Test Bank (FIXTURE)
        brand_tokens: zephyr
        status: VERIFIED
        official_website: https://zephyrbank.example/
        verified_on: 2026-12-01
        last_reviewed: 2026-12-01
        valid_until: 2027-12-01
        notes: FIXTURE company.
        DOMAIN
        domain: zephyrbank.example
        role: PRIMARY
        subdomains: netbank
        notes: FIXTURE domain.
        DOMAIN
        domain: zephyr-old.example
        role: LEGACY
        subdomains:
        notes: FIXTURE legacy domain.
        SOURCE
        url: https://zephyrbank.example/
        publisher: FIXTURE publisher (not real)
        title: FIXTURE source - not a real verification
        kind: COMPANY_WEBSITE
        checked_on: 2026-12-01

        COMPANY
        id: fixture-pending
        name: Pending Test Co (FIXTURE)
        brand_tokens: pendingco
        status: PENDING
        official_website: https://pendingco.example/
        notes: FIXTURE pending record. No verification source on purpose.
        DOMAIN
        domain: pendingco.example
        role: PRIMARY
        subdomains:

        COMPANY
        id: fixture-lapsed
        name: Lapsed Test Co (FIXTURE)
        brand_tokens: lapsedco
        status: VERIFIED
        official_website: https://lapsedco.example/
        verified_on: 2024-01-01
        last_reviewed: 2024-01-01
        valid_until: 2025-06-30
        notes: FIXTURE expired record.
        DOMAIN
        domain: lapsedco.example
        role: PRIMARY
        subdomains:
        SOURCE
        url: https://lapsedco.example/
        publisher: FIXTURE publisher (not real)
        title: FIXTURE expired source
        kind: COMPANY_WEBSITE
        checked_on: 2024-01-01

        COMPANY
        id: fixture-stale
        name: Stale Test Co (FIXTURE)
        brand_tokens: staleco
        status: VERIFIED
        official_website: https://staleco.example/
        verified_on: 2024-01-01
        last_reviewed: 2024-01-01
        valid_until: 2027-12-31
        notes: FIXTURE stale record (review overdue).
        DOMAIN
        domain: staleco.example
        role: PRIMARY
        subdomains:
        SOURCE
        url: https://staleco.example/
        publisher: FIXTURE publisher (not real)
        title: FIXTURE stale source
        kind: COMPANY_WEBSITE
        checked_on: 2024-01-01
    """.trimIndent() + "\n"

    val psl: PublicSuffixList by lazy { PublicSuffixList.loadBundled() }

    val fixture: RegistryData by lazy {
        when (val r = RegistryParser.parse(FIXTURE_REGISTRY_TEXT, psl)) {
            is RegistryParser.Result.Ok -> r.data
            is RegistryParser.Result.Rejected -> error("fixture registry must be valid: ${r.errors}")
        }
    }

    fun identity(url: String, registry: RegistryData = fixture, context: String? = null): IdentityReport =
        CompanyIdentity.evaluate(UrlIntelligence.analyze(url), registry, TODAY, context)
}
