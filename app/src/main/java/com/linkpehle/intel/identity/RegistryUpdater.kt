package com.linkpehle.intel.identity

import com.linkpehle.intel.PublicSuffixList

/**
 * Applies a candidate registry update to the installed registry.
 *
 * This phase has NO network update service. An update is a text file that someone hands to the app
 * (the app exposes this as an API; no import screen exists yet). Rules:
 *
 *  1. An update MUST come with an expected SHA-256 checksum, obtained out of band. Without it the
 *     update is refused. This is an integrity check only: no digital signature is verified yet,
 *     because there is no signing key infrastructure. A signed-update scheme is future work.
 *  2. The candidate must parse and validate completely (see [RegistryParser]).
 *  3. Rollback is refused: the candidate's GENERATED_ON must not be older than the installed one.
 *  4. Verified records are never silently replaced:
 *      - a VERIFIED company may not disappear from the candidate;
 *      - its official (PRIMARY or LEGACY) domains may not be removed;
 *      - it may not become PENDING. Only an explicit REVOKED record, with a reason, may end it.
 *  5. Changes are listed in [Applied.changes] so they can be shown to the user.
 *
 * On any rejection the installed registry stays in use. Nothing is partly applied.
 */
object RegistryUpdater {

    sealed class Result {
        data class Applied(val data: RegistryData, val changes: List<String>) : Result()
        data class Rejected(val errors: List<String>) : Result()
    }

    fun apply(
        current: RegistryData,
        candidateText: String,
        expectedSha256: String?,
        psl: PublicSuffixList
    ): Result {
        if (expectedSha256.isNullOrBlank()) {
            return Result.Rejected(listOf("update has no expected SHA-256 checksum; unchecked updates are refused"))
        }
        val actual = RegistryParser.sha256(candidateText)
        if (!actual.equals(expectedSha256.trim(), ignoreCase = true)) {
            return Result.Rejected(listOf("checksum mismatch: the update file does not match the expected SHA-256"))
        }

        val candidate = when (val parsed = RegistryParser.parse(candidateText, psl)) {
            is RegistryParser.Result.Rejected -> return Result.Rejected(parsed.errors)
            is RegistryParser.Result.Ok -> parsed.data
        }

        val errors = mutableListOf<String>()
        val changes = mutableListOf<String>()

        val currentDate = current.generatedOn
        val candidateDate = candidate.generatedOn
        if (currentDate != null && candidateDate != null && candidateDate.isBefore(currentDate)) {
            errors += "candidate is older than the installed registry ($candidateDate < $currentDate); rollback refused"
        }

        val candidateById = candidate.companies.associateBy { it.id }
        for (old in current.companies) {
            if (old.status != RegistryStatus.VERIFIED) continue
            val new = candidateById[old.id]
            if (new == null) {
                errors += "verified company '${old.id}' is missing from the update; removal refused"
                continue
            }
            when (new.status) {
                RegistryStatus.VERIFIED -> {
                    val oldOfficial = old.domains.map { it.domain }.toSet()
                    val newOfficial = new.domains.map { it.domain }.toSet()
                    val removed = oldOfficial - newOfficial
                    if (removed.isNotEmpty()) {
                        errors += "verified company '${old.id}' loses official domain(s) ${removed.sorted()}; refused"
                    }
                    val oldTokens = old.brandTokens.toSet()
                    if (!new.brandTokens.toSet().containsAll(oldTokens)) {
                        errors += "verified company '${old.id}' drops brand token(s); refused"
                    }
                    val added = newOfficial - oldOfficial
                    if (added.isNotEmpty()) changes += "company '${old.id}': domain(s) added ${added.sorted()}"
                }
                RegistryStatus.REVOKED -> {
                    changes += "company '${old.id}' REVOKED: ${new.revokedReason}"
                }
                RegistryStatus.PENDING -> {
                    errors += "verified company '${old.id}' would become PENDING without a revocation; refused"
                }
            }
        }

        for (new in candidate.companies) {
            if (current.companies.none { it.id == new.id }) {
                changes += "company '${new.id}' added with status ${new.status}"
            }
        }

        if (errors.isNotEmpty()) return Result.Rejected(errors)
        return Result.Applied(candidate, changes)
    }
}
