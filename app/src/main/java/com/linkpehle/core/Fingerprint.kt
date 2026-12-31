package com.linkpehle.core

import java.net.URI
import java.security.MessageDigest
import java.util.Locale

/**
 * Stable identity for a link, used to recognise repeated links.
 *
 * Normalisation: lowercase scheme and host, drop default ports, drop the #fragment
 * (browsers never send it to servers), drop a few well-known tracking parameters,
 * and drop trailing slashes from the path. Query parameter order is kept, because
 * reordering can change which page a site serves.
 */
object Fingerprint {

    private val trackingParams = setOf(
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid"
    )

    fun normalize(url: String): String? {
        val uri = try {
            URI(url.trim())
        } catch (e: Exception) {
            return null
        }
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return null
        if (scheme != "http" && scheme != "https") return null
        val host = uri.host?.lowercase(Locale.ROOT) ?: return null

        val port = when {
            uri.port == -1 -> ""
            scheme == "http" && uri.port == 80 -> ""
            scheme == "https" && uri.port == 443 -> ""
            else -> ":${uri.port}"
        }
        val path = (uri.rawPath ?: "").trimEnd('/')
        val query = uri.rawQuery
            ?.split('&')
            ?.filter { it.isNotEmpty() && it.substringBefore('=').lowercase(Locale.ROOT) !in trackingParams }
            ?.joinToString("&")
            ?.ifEmpty { null }

        return buildString {
            append(scheme).append("://").append(host).append(port).append(path)
            if (query != null) append('?').append(query)
        }
    }

    /** SHA-256 hex digest of the normalised link, or null if the link cannot be normalised. */
    fun of(url: String): String? = normalize(url)?.let { sha256Hex(it) }

    private fun sha256Hex(text: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
}
