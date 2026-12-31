package com.linkpehle.core

import java.net.URI
import java.util.Locale

/** Result of validating one manually entered or opened link. */
sealed interface UrlCheck {
    data class Valid(val url: String, val host: String) : UrlCheck
    data class Invalid(val reason: String) : UrlCheck
}

/**
 * Accepts only absolute http:// and https:// URLs and explains why anything else is rejected.
 * Makes no network request.
 */
object UrlValidator {
    private const val MAX_LENGTH = 2048
    private val schemeRegex = Regex("""^([a-zA-Z][a-zA-Z0-9+.\-]*):""")

    fun validate(raw: String): UrlCheck {
        val input = raw.trim()
        if (input.isEmpty()) return UrlCheck.Invalid("Paste a link first.")
        if (input.length > MAX_LENGTH) return UrlCheck.Invalid("This link is too long to check.")
        if (input.any { it.isWhitespace() }) {
            return UrlCheck.Invalid("The link contains spaces. Paste one link at a time.")
        }

        val lower = input.lowercase(Locale.ROOT)
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            val scheme = schemeRegex.find(lower)?.groupValues?.get(1)
            return UrlCheck.Invalid(
                if (scheme != null) {
                    "Only http:// and https:// links can be checked. This one uses \"$scheme:\"."
                } else {
                    "Add http:// or https:// at the start of the link."
                }
            )
        }

        val uri = try {
            URI(input)
        } catch (e: Exception) {
            return UrlCheck.Invalid("This does not look like a valid link.")
        }
        val host = uri.host?.lowercase(Locale.ROOT)
        if (host.isNullOrEmpty()) return UrlCheck.Invalid("Could not read the website name in this link.")
        return UrlCheck.Valid(input, host)
    }
}
