package com.linkpehle.core

/**
 * Builds readable text from the parts of a notification that Android actually exposes.
 * Hidden, redacted, or missing parts are simply absent. Nothing is inferred or guessed.
 */
object NotificationTextExtractor {

    /** Joins the non-blank, distinct parts. Returns null when no readable text was exposed. */
    fun readableText(vararg parts: CharSequence?): String? {
        val text = parts.asSequence()
            .mapNotNull { part -> part?.toString()?.trim()?.takeIf { s -> s.isNotEmpty() } }
            .distinct()
            .joinToString("\n")
        return text.ifEmpty { null }
    }
}
