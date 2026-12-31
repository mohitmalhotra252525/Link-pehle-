package com.linkpehle.core

/** One link found in user input. [url] is the form that is checked; [original] is what the user supplied. */
data class Candidate(val original: String, val url: String) {
    /** True when https:// was assumed because the text started with "www.". */
    val schemeAssumed: Boolean get() = url != original
}

/** Outcome of turning user input into links to check. */
sealed interface Resolution {
    data class Links(val candidates: List<Candidate>) : Resolution
    data class Rejected(val reason: String) : Resolution
}

/**
 * Turns manual input, shared text, or an opened link into validated http/https candidates.
 * Pure logic: no Android APIs, no network.
 */
object InputResolver {

    /** Manual entry: a single valid link, or any valid links found inside the pasted text. */
    fun resolveManual(input: String): Resolution {
        val trimmed = input.trim()
        val direct = UrlValidator.validate(trimmed)
        if (direct is UrlCheck.Valid) {
            return Resolution.Links(listOf(Candidate(trimmed, direct.url)))
        }
        val fromText = validCandidates(UrlExtractor.extract(trimmed))
        if (fromText.isNotEmpty()) return Resolution.Links(fromText)
        return Resolution.Rejected((direct as? UrlCheck.Invalid)?.reason ?: "No link to check.")
    }

    /** Shared text (ACTION_SEND or a notification): every valid link in the text. */
    fun resolveShared(text: String): Resolution {
        if (text.isBlank()) return Resolution.Rejected("The shared content was empty.")
        val found = validCandidates(UrlExtractor.extract(text))
        return if (found.isEmpty()) {
            Resolution.Rejected("No http:// or https:// link was found in the shared text.")
        } else {
            Resolution.Links(found)
        }
    }

    /** A link opened from another app (ACTION_VIEW): exactly one URL. */
    fun resolveOpened(url: String): Resolution =
        when (val check = UrlValidator.validate(url)) {
            is UrlCheck.Valid -> Resolution.Links(listOf(Candidate(url.trim(), check.url)))
            is UrlCheck.Invalid -> Resolution.Rejected(check.reason)
        }

    private fun validCandidates(rawLinks: List<String>): List<Candidate> =
        rawLinks
            .map { original ->
                val checkable = if (original.startsWith("www.", ignoreCase = true)) "https://$original" else original
                Candidate(original, checkable)
            }
            .filter { UrlValidator.validate(it.url) is UrlCheck.Valid }
            .distinctBy { it.url }
}
