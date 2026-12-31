package com.linkpehle.intel

import java.net.IDN
import java.util.Locale

/**
 * Public Suffix List (PSL) lookup, used to find the real registrable domain of a host.
 *
 * Example: "irctc.co.in.example.com" -> public suffix "com", registrable domain "example.com".
 * The list is bundled as a resource (psl/public_suffix_list.dat) and its VERSION header is kept
 * so every report can say which list was used. Both ICANN and PRIVATE sections are used, so
 * hosts such as "user.github.io" are treated as separate sites.
 *
 * Algorithm: https://github.com/publicsuffix/list/wiki/Format (wildcards, exceptions, default "*").
 */
class PublicSuffixList private constructor(
    private val exact: Set<String>,
    private val wildcardParents: Set<String>,
    private val exceptions: Set<String>,
    val version: String?,
    val ruleCount: Int
) {

    data class Lookup(
        /** The public suffix, e.g. "co.in" or "com". Equals the whole host if the host is itself a suffix. */
        val publicSuffix: String,
        /** Registrable domain (one label more than the public suffix), or null if none exists. */
        val registrableDomain: String?
    )

    /** [asciiHost] must be lowercase ASCII (punycode for IDN), without a trailing dot. */
    fun lookup(asciiHost: String): Lookup {
        val labels = asciiHost.split('.')
        val n = labels.size
        var exceptionSuffixLength: Int? = null
        var bestLength = 0

        for (i in 0 until n) {
            val length = n - i
            val suffix = labels.subList(i, n).joinToString(".")
            if (suffix in exceptions) {
                // "!www.ck" means the public suffix is "ck" (the exception minus its first label).
                exceptionSuffixLength = length - 1
                break
            }
            if (suffix in exact && length > bestLength) bestLength = length
            if (i + 1 < n && labels.subList(i + 1, n).joinToString(".") in wildcardParents && length > bestLength) {
                bestLength = length
            }
        }

        // No rule matched: the default rule "*" makes the last label the public suffix.
        val suffixLength = exceptionSuffixLength ?: maxOf(bestLength, 1)
        if (suffixLength >= n) {
            return Lookup(publicSuffix = asciiHost, registrableDomain = null)
        }
        return Lookup(
            publicSuffix = labels.subList(n - suffixLength, n).joinToString("."),
            registrableDomain = labels.subList(n - suffixLength - 1, n).joinToString(".")
        )
    }

    /** True when [label-sequence] is itself a rule in the list (used for look-alike detection). */
    fun isKnownSuffix(asciiName: String): Boolean = asciiName in exact || asciiName in wildcardParents

    companion object {
        const val RESOURCE_PATH = "psl/public_suffix_list.dat"

        /** Parses the text of a public_suffix_list.dat file. Unknown or invalid lines are skipped. */
        fun parse(text: String): PublicSuffixList {
            val exact = HashSet<String>()
            val wildcard = HashSet<String>()
            val exceptions = HashSet<String>()
            var version: String? = null
            var rules = 0

            for (rawLine in text.lineSequence()) {
                val line = rawLine.trim()
                if (line.isEmpty()) continue
                if (line.startsWith("//")) {
                    if (version == null && line.startsWith("// VERSION:")) {
                        version = line.removePrefix("// VERSION:").trim()
                    }
                    continue
                }
                // Only the first whitespace-separated token is the rule.
                val rule = line.split(' ', '\t').first().lowercase(Locale.ROOT)
                val ascii = toAscii(rule.removePrefix("*.").removePrefix("!")) ?: continue
                when {
                    rule.startsWith("!") -> exceptions += ascii
                    rule.startsWith("*.") -> wildcard += ascii
                    else -> exact += ascii
                }
                rules++
            }
            return PublicSuffixList(exact, wildcard, exceptions, version, rules)
        }

        private fun toAscii(name: String): String? {
            if (name.isEmpty()) return null
            return try {
                IDN.toASCII(name, IDN.ALLOW_UNASSIGNED).lowercase(Locale.ROOT)
            } catch (e: IllegalArgumentException) {
                null
            }
        }

        /** Loads the bundled list from the classpath (works on the JVM tests and inside the APK). */
        fun loadBundled(): PublicSuffixList {
            val stream = PublicSuffixList::class.java.classLoader?.getResourceAsStream(RESOURCE_PATH)
                ?: throw IllegalStateException("Public Suffix List resource is missing: $RESOURCE_PATH")
            val text = stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            return parse(text)
        }
    }
}
