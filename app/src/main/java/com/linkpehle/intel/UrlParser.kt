package com.linkpehle.intel

import java.util.Locale

/**
 * Safe, self-contained URL splitter. It does not use java.net.URI for the analysis, so every rule
 * (what counts as a host, a port, credentials) is visible here. It never resolves or fetches anything.
 */
internal object UrlParser {

    /** Hard limit for a single link. Longer input is rejected before any other work. */
    const val MAX_URL_LENGTH = 2048

    sealed interface Result {
        data class Ok(val url: ParsedUrl) : Result
        /** No "scheme:" at all, so this is plain text rather than a link. */
        data class NotALink(val reason: String) : Result
        data class Unsupported(val scheme: String) : Result
        data class Invalid(val reason: String) : Result
    }

    /**
     * All parts are the RAW text as typed (not decoded). [password] is deliberately not kept:
     * the parser only records that one exists.
     */
    data class ParsedUrl(
        val scheme: String,
        val hostRaw: String,
        val bracketedHost: Boolean,
        val port: Int?,
        val username: String?,
        val hasPassword: Boolean,
        val path: String,
        val query: String?,
        val fragment: String?,
        /** True when a backslash ended the authority, which browsers treat like a slash. */
        val backslashInAuthority: Boolean
    ) {
        val hasCredentials: Boolean get() = username != null || hasPassword
    }

    private val schemeRegex = Regex("""^([A-Za-z][A-Za-z0-9+.\-]*):""")

    fun parse(input: String): Result {
        if (input.length > MAX_URL_LENGTH) {
            return Result.Invalid("This link is longer than $MAX_URL_LENGTH characters, so it was not analysed.")
        }
        if (input.any { it.code < 0x20 || it.code == 0x7F }) {
            return Result.Invalid("The link contains control characters, which are not allowed in web links.")
        }
        val schemeMatch = schemeRegex.find(input) ?: return Result.NotALink("No web address scheme (such as https://) was found.")
        val scheme = schemeMatch.groupValues[1].lowercase(Locale.ROOT)
        if (scheme != "http" && scheme != "https") return Result.Unsupported(scheme)

        val afterScheme = input.substring(schemeMatch.range.last + 1)
        if (!afterScheme.startsWith("//")) {
            return Result.Invalid("After $scheme: there should be // and a website name.")
        }
        val rest = afterScheme.substring(2)

        // The authority ends at the first '/', '?', '#', or backslash.
        val authorityEnd = rest.indexOfFirst { it == '/' || it == '?' || it == '#' || it == '\\' }
            .let { if (it < 0) rest.length else it }
        val authority = rest.substring(0, authorityEnd)
        val afterAuthority = rest.substring(authorityEnd)
        val backslash = authorityEnd < rest.length && rest[authorityEnd] == '\\'

        // Credentials: everything before the LAST '@' in the authority is userinfo.
        var username: String? = null
        var hasPassword = false
        var hostPort = authority
        if (authority.contains('@')) {
            val userinfo = authority.substringBeforeLast('@')
            hostPort = authority.substringAfterLast('@')
            username = userinfo.substringBefore(':')
            hasPassword = userinfo.contains(':')
        }
        if (hostPort.isEmpty()) return Result.Invalid("Could not find a website name in this link.")

        val host: String
        val bracketed: Boolean
        val port: Int?
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close < 0) return Result.Invalid("The IPv6 address in this link is missing its closing ].")
            host = hostPort.substring(1, close)
            bracketed = true
            val after = hostPort.substring(close + 1)
            port = when {
                after.isEmpty() -> null
                after.startsWith(":") -> parsePort(after.substring(1)) ?: return Result.Invalid("The port number is not valid.")
                else -> return Result.Invalid("The IPv6 address is followed by unexpected characters.")
            }
        } else {
            bracketed = false
            if (hostPort.count { it == ':' } > 1) return Result.Invalid("The website name contains more than one ':'.")
            if (hostPort.contains(':')) {
                host = hostPort.substringBefore(':')
                val portText = hostPort.substringAfter(':')
                port = if (portText.isEmpty()) null else parsePort(portText) ?: return Result.Invalid("The port number is not valid.")
            } else {
                host = hostPort
                port = null
            }
        }
        if (host.isEmpty()) return Result.Invalid("Could not find a website name in this link.")

        // Path stays exactly as typed; the analysis normalises backslashes separately.
        val path = afterAuthority.substringBefore('?').substringBefore('#')
        val query = if (afterAuthority.contains('?')) {
            afterAuthority.substringAfter('?').substringBefore('#')
        } else {
            null
        }
        val fragment = if (afterAuthority.contains('#')) afterAuthority.substringAfter('#') else null

        return Result.Ok(
            ParsedUrl(
                scheme = scheme,
                hostRaw = host,
                bracketedHost = bracketed,
                port = port,
                username = username?.takeIf { it.isNotEmpty() },
                hasPassword = hasPassword,
                path = path,
                query = query,
                fragment = fragment,
                backslashInAuthority = backslash
            )
        )
    }

    private fun parsePort(text: String): Int? {
        if (text.isEmpty() || text.length > 5 || !text.all { it in '0'..'9' }) return null
        val n = text.toInt()
        return if (n in 1..65535) n else null
    }
}
