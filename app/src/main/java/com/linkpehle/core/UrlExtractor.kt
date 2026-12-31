package com.linkpehle.core

/**
 * Finds web-link candidates inside plain text that the user has typed, pasted
 * or explicitly shared into the app.
 *
 * Phase 0 scope: only links that start with http://, https:// or www.
 * Bare domains such as "example.com" are NOT extracted yet, because doing so
 * reliably needs a public-suffix list and produces false matches on file names.
 */
object UrlExtractor {

    private val candidate = Regex("""(?i)(?:https?://|www\.)[^\s<>"'`]+""")

    /** Returns distinct link candidates in order of appearance. */
    fun extract(text: String): List<String> =
        candidate.findAll(text)
            .map { trimTrailingPunctuation(it.value) }
            .filter { it.length > 4 }
            .distinct()
            .toList()

    private fun trimTrailingPunctuation(input: String): String {
        var end = input.length
        while (end > 0) {
            val c = input[end - 1]
            val trim = when (c) {
                '.', ',', ';', ':', '!', '?', '}', ']', '>' -> true
                // Keep a closing ')' only when it balances an opening '(' inside the link.
                ')' -> input.substring(0, end).count { it == ')' } > input.substring(0, end).count { it == '(' }
                else -> false
            }
            if (!trim) break
            end--
        }
        return input.substring(0, end)
    }
}
