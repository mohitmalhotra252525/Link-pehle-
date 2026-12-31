package com.linkpehle.intel.identity

import com.linkpehle.intel.PublicSuffixList
import java.net.URI
import java.security.MessageDigest
import java.time.LocalDate
import java.time.format.DateTimeParseException

/**
 * Parser and validator for the registry text format `lp-registry/1`.
 *
 * Format (line based; '#' starts a comment; each value is one line):
 *
 *     FORMAT: lp-registry/1
 *     REGISTRY_VERSION: 2026.12.29-1
 *     GENERATED_ON: 2026-12-29
 *     MAX_REVIEW_AGE_DAYS: 365            (optional, 30..1000)
 *
 *     COMPANY                              starts a company record
 *     id: sbi
 *     name: State Bank of India
 *     brand_tokens: sbi                    (comma separated, lowercase a-z0-9, 3..30 chars)
 *     status: VERIFIED | PENDING | REVOKED
 *     official_website: https://sbi.bank.in/
 *     verified_on: 2026-12-29              (VERIFIED only)
 *     last_reviewed: 2026-12-29            (VERIFIED only)
 *     valid_until: 2027-06-30              (VERIFIED only)
 *     revoked_reason: ...                  (REVOKED only)
 *     notes: ...
 *
 *     DOMAIN                               belongs to the COMPANY above it
 *     domain: sbi.bank.in                  (must be a registrable domain under the PSL)
 *     role: PRIMARY | LEGACY
 *     subdomains: onlinesbi, retail        (optional, single labels, never "www")
 *     notes: ...
 *
 *     SOURCE                               belongs to the COMPANY above it
 *     url: https://sbi.bank.in/
 *     publisher: State Bank of India
 *     title: ...
 *     kind: COMPANY_WEBSITE | OFFICIAL_ANNOUNCEMENT | REGULATOR_NOTICE | PUBLIC_CORROBORATION
 *     checked_on: 2026-12-29
 *
 * Any error rejects the WHOLE file. A partly valid registry is never used.
 */
object RegistryParser {

    const val FORMAT = "lp-registry/1"
    const val MAX_BYTES = 256 * 1024
    const val DEFAULT_MAX_REVIEW_AGE_DAYS = 365

    private val SECTIONS = setOf("COMPANY", "DOMAIN", "SOURCE")
    private val HEADER_KEYS = setOf("FORMAT", "REGISTRY_VERSION", "GENERATED_ON", "MAX_REVIEW_AGE_DAYS")
    private val COMPANY_KEYS = setOf(
        "id", "name", "brand_tokens", "status", "official_website", "verified_on",
        "last_reviewed", "valid_until", "revoked_reason", "notes"
    )
    private val DOMAIN_KEYS = setOf("domain", "role", "subdomains", "notes")
    private val SOURCE_KEYS = setOf("url", "publisher", "title", "kind", "checked_on")

    private val COMPANY_ID = Regex("[a-z0-9][a-z0-9-]{1,39}")
    private val BRAND_TOKEN = Regex("[a-z0-9]{3,30}")
    private val DNS_LABEL = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
    private val VERSION = Regex("[A-Za-z0-9._-]{1,64}")

    /** Words too generic to identify a company. Rejected as brand tokens to avoid false matches. */
    val GENERIC_BRAND_TOKENS: Set<String> = setOf(
        "bank", "india", "online", "pay", "money", "card", "net", "secure", "login", "official",
        "shop", "store", "care", "help", "support", "service", "services", "group"
    )

    sealed class Result {
        data class Ok(val data: RegistryData) : Result()
        data class Rejected(val errors: List<String>) : Result()
    }

    fun sha256(text: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private class Block(val type: String, val line: Int) {
        val fields = LinkedHashMap<String, Pair<Int, String>>()
    }

    private class Fields(val block: Block, val errors: MutableList<String>) {
        fun get(key: String): String? = block.fields[key]?.second

        fun require(key: String): String? {
            val value = get(key)
            if (value.isNullOrBlank()) {
                errors += "line ${block.line}: ${block.type} is missing '$key'"
                return null
            }
            return value
        }

        fun date(key: String): LocalDate? {
            val value = get(key) ?: return null
            return try {
                LocalDate.parse(value)
            } catch (e: DateTimeParseException) {
                errors += "line ${block.fields[key]?.first}: '$key' must be a date in YYYY-MM-DD form"
                null
            }
        }

        fun checkKeys(allowed: Set<String>) {
            block.fields.forEach { (key, value) ->
                if (key !in allowed) errors += "line ${value.first}: unknown key '$key' in ${block.type}"
            }
        }
    }

    fun parse(text: String, psl: PublicSuffixList): Result {
        if (text.toByteArray(Charsets.UTF_8).size > MAX_BYTES) {
            return Result.Rejected(listOf("registry file is larger than $MAX_BYTES bytes"))
        }
        if (text.any { it.isISOControl() && it != '\n' && it != '\r' && it != '\t' }) {
            return Result.Rejected(listOf("registry file contains control characters"))
        }

        val errors = mutableListOf<String>()
        val blocks = mutableListOf(Block("HEADER", 0))
        text.split('\n').forEachIndexed { index, rawLine ->
            val lineNo = index + 1
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed
            if (line in SECTIONS) {
                blocks += Block(line, lineNo)
                return@forEachIndexed
            }
            val colon = line.indexOf(':')
            if (colon <= 0) {
                errors += "line $lineNo: expected 'key: value' or a section name (COMPANY, DOMAIN, SOURCE)"
                return@forEachIndexed
            }
            val key = line.substring(0, colon).trim()
            val value = line.substring(colon + 1).trim()
            val block = blocks.last()
            if (block.fields.containsKey(key)) {
                errors += "line $lineNo: duplicate key '$key' in ${block.type}"
                return@forEachIndexed
            }
            block.fields[key] = lineNo to value
        }
        if (errors.isNotEmpty()) return Result.Rejected(errors)

        // Header
        val header = blocks.first()
        val headerFields = Fields(header, errors)
        header.fields.keys.filterNot { it in HEADER_KEYS }.forEach {
            errors += "line ${header.fields[it]!!.first}: unknown header key '$it'"
        }
        if (headerFields.get("FORMAT") != FORMAT) errors += "FORMAT must be '$FORMAT'"
        val version = headerFields.get("REGISTRY_VERSION")
        if (version == null || !VERSION.matches(version)) errors += "missing or invalid REGISTRY_VERSION"
        val generatedOn = headerFields.date("GENERATED_ON")
        if (generatedOn == null && headerFields.get("GENERATED_ON") == null) errors += "missing GENERATED_ON"
        val maxAge = headerFields.get("MAX_REVIEW_AGE_DAYS")?.let { raw ->
            raw.toIntOrNull()?.takeIf { it in 30..1000 } ?: run {
                errors += "MAX_REVIEW_AGE_DAYS must be a whole number from 30 to 1000"
                DEFAULT_MAX_REVIEW_AGE_DAYS
            }
        } ?: DEFAULT_MAX_REVIEW_AGE_DAYS

        // Company records with their domain and source blocks attached
        val drafts = mutableListOf<Pair<Block, MutableList<Block>>>() // company block -> (domain/source blocks)
        for (block in blocks.drop(1)) {
            when (block.type) {
                "COMPANY" -> drafts += block to mutableListOf()
                "DOMAIN", "SOURCE" -> {
                    val owner = drafts.lastOrNull()
                    if (owner == null) {
                        errors += "line ${block.line}: ${block.type} must come after a COMPANY block"
                    } else {
                        owner.second += block
                    }
                }
            }
        }
        if (drafts.isEmpty()) errors += "registry contains no COMPANY records"

        val seenIds = mutableSetOf<String>()
        val domainOwner = mutableMapOf<String, String>()
        val companies = mutableListOf<CompanyRecord>()
        for ((companyBlock, children) in drafts) {
            buildCompany(companyBlock, children, generatedOn, psl, seenIds, domainOwner, errors)?.let { companies += it }
        }

        if (errors.isNotEmpty()) return Result.Rejected(errors)
        if (generatedOn == null) return Result.Rejected(listOf("missing GENERATED_ON"))

        return Result.Ok(
            RegistryData(
                version = version!!,
                generatedOn = generatedOn,
                maxReviewAgeDays = maxAge,
                companies = companies,
                sha256 = sha256(text)
            )
        )
    }

    private fun buildCompany(
        block: Block,
        children: List<Block>,
        generatedOn: LocalDate?,
        psl: PublicSuffixList,
        seenIds: MutableSet<String>,
        domainOwner: MutableMap<String, String>,
        errors: MutableList<String>
    ): CompanyRecord? {
        val before = errors.size
        val f = Fields(block, errors)
        f.checkKeys(COMPANY_KEYS)

        val id = f.require("id")
        if (id != null) {
            if (!COMPANY_ID.matches(id)) errors += "line ${block.line}: invalid company id '$id'"
            if (!seenIds.add(id)) errors += "line ${block.line}: duplicate company id '$id'"
        }
        val name = f.require("name")
        if (name != null && name.length > 120) errors += "line ${block.line}: company name is longer than 120 characters"

        val tokens = f.require("brand_tokens")?.split(',')?.map { it.trim() }.orEmpty()
        if (tokens.isEmpty() || tokens.size > 5) errors += "line ${block.line}: brand_tokens must list 1 to 5 tokens"
        tokens.forEach { token ->
            if (!BRAND_TOKEN.matches(token)) {
                errors += "line ${block.line}: brand token '$token' must be 3-30 lowercase letters or digits"
            } else if (token in GENERIC_BRAND_TOKENS) {
                errors += "line ${block.line}: brand token '$token' is too generic to identify one company"
            }
        }

        val status = f.require("status")?.let { raw ->
            runCatching { RegistryStatus.valueOf(raw) }.getOrNull() ?: run {
                errors += "line ${block.line}: status must be VERIFIED, PENDING or REVOKED"
                null
            }
        }

        val website = f.get("official_website")
        if (website != null && !isHttpsUrl(website)) {
            errors += "line ${block.line}: official_website must be an https URL"
        }

        val verifiedOn = f.date("verified_on")
        val lastReviewed = f.date("last_reviewed")
        val validUntil = f.date("valid_until")
        val revokedReason = f.get("revoked_reason")
        val notes = f.get("notes").orEmpty()
        if (notes.length > 500) errors += "line ${block.line}: notes are longer than 500 characters"

        val isVerified = status == RegistryStatus.VERIFIED
        if (isVerified) {
            if (f.get("verified_on") == null) errors += "line ${block.line}: VERIFIED record needs verified_on"
            if (f.get("last_reviewed") == null) errors += "line ${block.line}: VERIFIED record needs last_reviewed"
            if (f.get("valid_until") == null) errors += "line ${block.line}: VERIFIED record needs valid_until"
            if (website == null) errors += "line ${block.line}: VERIFIED record needs official_website"
            if (verifiedOn != null && lastReviewed != null && validUntil != null) {
                if (verifiedOn.isAfter(lastReviewed) || lastReviewed.isAfter(validUntil)) {
                    errors += "line ${block.line}: dates must satisfy verified_on <= last_reviewed <= valid_until"
                }
            }
            if (generatedOn != null && verifiedOn != null && verifiedOn.isAfter(generatedOn)) {
                errors += "line ${block.line}: verified_on is after GENERATED_ON"
            }
        } else {
            if (f.get("verified_on") != null || f.get("last_reviewed") != null || f.get("valid_until") != null) {
                errors += "line ${block.line}: verification dates are only allowed for VERIFIED records"
            }
        }
        if (status == RegistryStatus.REVOKED && revokedReason.isNullOrBlank()) {
            errors += "line ${block.line}: REVOKED record needs revoked_reason"
        }
        if (status != RegistryStatus.REVOKED && revokedReason != null) {
            errors += "line ${block.line}: revoked_reason is only allowed for REVOKED records"
        }

        // Domains
        val domains = mutableListOf<DomainRecord>()
        val sources = mutableListOf<SourceRecord>()
        for (child in children) {
            if (child.type == "DOMAIN") buildDomain(child, psl, domainOwner, id, domains, errors)
            else buildSource(child, generatedOn, sources, errors)
        }
        if (domains.isEmpty()) errors += "line ${block.line}: company '${id ?: "?"}' has no DOMAIN"

        if (isVerified) {
            if (sources.none { it.kind.official }) {
                errors += "line ${block.line}: VERIFIED company '${id ?: "?"}' has no official SOURCE " +
                    "(PUBLIC_CORROBORATION alone cannot verify a company)"
            }
            if (domains.none { it.role == DomainRole.PRIMARY }) {
                errors += "line ${block.line}: VERIFIED company '${id ?: "?"}' needs a PRIMARY domain"
            }
            website?.let { url ->
                val host = runCatching { URI(url).host?.lowercase() }.getOrNull()
                val hostRegistrable = host?.let { psl.lookup(it).registrableDomain }
                if (hostRegistrable == null || domains.none { it.domain == hostRegistrable }) {
                    errors += "line ${block.line}: official_website host is not one of this company's DOMAIN records"
                }
            }
        }

        if (errors.size > before || id == null || name == null || status == null || tokens.isEmpty()) return null

        return CompanyRecord(
            id = id,
            name = name,
            brandTokens = tokens,
            status = status,
            officialWebsite = website,
            verifiedOn = verifiedOn,
            lastReviewedOn = lastReviewed,
            validUntil = validUntil,
            notes = notes,
            revokedReason = revokedReason,
            domains = domains,
            sources = sources
        )
    }

    private fun buildDomain(
        block: Block,
        psl: PublicSuffixList,
        domainOwner: MutableMap<String, String>,
        companyId: String?,
        out: MutableList<DomainRecord>,
        errors: MutableList<String>
    ) {
        val f = Fields(block, errors)
        f.checkKeys(DOMAIN_KEYS)
        val domain = f.require("domain")
        if (domain != null) {
            val reg = psl.lookup(domain).registrableDomain
            when {
                domain != domain.lowercase() || !domain.all { it.code < 128 } ->
                    errors += "line ${block.line}: domain must be lowercase ASCII (use punycode for IDN)"
                reg != domain ->
                    errors += "line ${block.line}: '$domain' is not a registrable domain under the Public Suffix List"
                else -> {
                    val owner = domainOwner[domain]
                    if (owner != null && owner != companyId) {
                        errors += "line ${block.line}: domain '$domain' is already assigned to company '$owner'"
                    }
                    domainOwner[domain] = companyId ?: "?"
                }
            }
        }
        val role = f.require("role")?.let { raw ->
            runCatching { DomainRole.valueOf(raw) }.getOrNull() ?: run {
                errors += "line ${block.line}: role must be PRIMARY or LEGACY"
                null
            }
        }
        val subs = f.get("subdomains")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        subs.forEach { label ->
            if (!DNS_LABEL.matches(label)) errors += "line ${block.line}: subdomain '$label' is not a single valid label"
            if (label == "www") errors += "line ${block.line}: 'www' is implicit and must not be listed"
        }
        if (subs.distinct().size != subs.size) errors += "line ${block.line}: duplicate subdomain"
        if (subs.size > 50) errors += "line ${block.line}: more than 50 subdomains"

        if (domain != null && role != null) {
            out += DomainRecord(domain, role, subs.toSet(), f.get("notes").orEmpty())
        }
    }

    private fun buildSource(
        block: Block,
        generatedOn: LocalDate?,
        out: MutableList<SourceRecord>,
        errors: MutableList<String>
    ) {
        val f = Fields(block, errors)
        f.checkKeys(SOURCE_KEYS)
        val url = f.require("url")
        if (url != null && !isHttpsUrl(url)) errors += "line ${block.line}: source url must be https"
        val publisher = f.require("publisher")
        val title = f.require("title")
        if (title != null && title.length > 200) errors += "line ${block.line}: source title is too long"
        val kind = f.require("kind")?.let { raw ->
            runCatching { SourceKind.valueOf(raw) }.getOrNull() ?: run {
                errors += "line ${block.line}: unknown source kind '$raw'"
                null
            }
        }
        val checked = f.date("checked_on")
        if (checked == null && f.get("checked_on") == null) errors += "line ${block.line}: SOURCE needs checked_on"
        if (checked != null && generatedOn != null && checked.isAfter(generatedOn)) {
            errors += "line ${block.line}: checked_on is after GENERATED_ON"
        }
        if (url != null && publisher != null && title != null && kind != null && checked != null) {
            out += SourceRecord(url, publisher, title, kind, checked)
        }
    }

    private fun isHttpsUrl(value: String): Boolean {
        val uri = runCatching { URI(value) }.getOrNull() ?: return false
        return uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.userInfo == null
    }
}
