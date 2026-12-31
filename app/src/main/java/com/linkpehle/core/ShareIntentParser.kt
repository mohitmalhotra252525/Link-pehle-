package com.linkpehle.core

/** Text received through the Android share sheet, capped at [ShareIntentParser.MAX_CHARS]. */
data class SharedPayload(val text: String, val truncated: Boolean)

/**
 * Decides whether an incoming intent is a plain-text share and extracts its text.
 * Takes plain values rather than Android types so it can be unit-tested on the JVM.
 */
object ShareIntentParser {

    const val MAX_CHARS = 10_000
    private const val ACTION_SEND = "android.intent.action.SEND"

    /**
     * Returns null for anything that is not a text share (wrong action or non-text MIME type).
     * A text share with missing or blank text returns a payload with empty text, so the UI can
     * explain the problem instead of failing silently.
     */
    fun parse(action: String?, mimeType: String?, extraText: CharSequence?): SharedPayload? {
        if (action != ACTION_SEND) return null
        if (mimeType?.startsWith("text/") != true) return null
        val full = extraText?.toString().orEmpty()
        return SharedPayload(text = full.take(MAX_CHARS), truncated = full.length > MAX_CHARS)
    }
}
