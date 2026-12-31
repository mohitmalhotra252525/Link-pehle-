package com.linkpehle.intel.identity

import com.linkpehle.intel.PublicSuffixList
import java.time.LocalDate

/**
 * Loads the registry bundled with the app (src/main/resources/registry/official_registry.txt).
 *
 * Fallback: if the bundled file is missing or invalid, [data] is [RegistryData.UNAVAILABLE].
 * In that state nothing is verified, so no company relationship is ever reported as official.
 * [loadErrors] says why, so the UI can show it.
 */
object ProductionRegistry {

    const val RESOURCE_PATH = "/registry/official_registry.txt"

    private val psl: PublicSuffixList by lazy { PublicSuffixList.loadBundled() }

    private val loaded: Pair<RegistryData, List<String>> by lazy {
        val text = readBundledText()
        if (text == null) {
            RegistryData.UNAVAILABLE to listOf("bundled registry file not found")
        } else {
            when (val result = RegistryParser.parse(text, psl)) {
                is RegistryParser.Result.Ok -> result.data to emptyList()
                is RegistryParser.Result.Rejected -> RegistryData.UNAVAILABLE to result.errors
            }
        }
    }

    /** The registry in use. Never partly loaded. */
    val data: RegistryData get() = loaded.first

    /** Empty when the bundled registry loaded correctly. */
    val loadErrors: List<String> get() = loaded.second

    /** The PSL instance used for registry validation and matching. */
    fun publicSuffixList(): PublicSuffixList = psl

    /**
     * Brand token -> official registrable domains, only for companies usable on [today].
     * Used by the Phase 1 brand check so the official list and the verified registry do not disagree.
     */
    fun usableDomainsByBrand(today: LocalDate, registry: RegistryData = data): Map<String, Set<String>> {
        val out = mutableMapOf<String, MutableSet<String>>()
        for (company in registry.companies) {
            if (!company.effectiveStatus(today, registry.maxReviewAgeDays).usable) continue
            val domains = company.domains.map { it.domain }
            for (token in company.brandTokens) {
                out.getOrPut(token) { mutableSetOf() }.addAll(domains)
            }
        }
        return out
    }

    private fun readBundledText(): String? =
        ProductionRegistry::class.java.getResourceAsStream(RESOURCE_PATH)?.use { stream ->
            stream.readBytes().toString(Charsets.UTF_8)
        }
}
