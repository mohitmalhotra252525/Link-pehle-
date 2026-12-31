package com.linkpehle.core

/** What the notification listener decided to do with one posted notification. */
sealed interface NotificationDecision {
    /** Not processed at all. Nothing was read. */
    data class Ignored(val reason: IgnoreReason) : NotificationDecision

    /** Processed, but Android exposed no readable text (hidden, redacted, or image-only). */
    data object NoReadableText : NotificationDecision

    /** Readable text was exposed. [links] may be empty when the text has no web links. */
    data class ReadableText(val text: String, val links: List<Candidate>) : NotificationDecision
}

enum class IgnoreReason { PROCESSING_OFF, ACCESS_NOT_GRANTED, OWN_APP, GROUP_SUMMARY }

/**
 * Gate-keeping for notification processing. Order matters: nothing is read unless
 * every gate passes. Pure logic, so the permission and privacy gates are testable on the JVM.
 */
object NotificationPipeline {

    fun evaluate(
        processingEnabled: Boolean,
        accessGranted: Boolean,
        isOwnPackage: Boolean,
        isGroupSummary: Boolean,
        parts: List<CharSequence?>
    ): NotificationDecision {
        if (!processingEnabled) return NotificationDecision.Ignored(IgnoreReason.PROCESSING_OFF)
        if (!accessGranted) return NotificationDecision.Ignored(IgnoreReason.ACCESS_NOT_GRANTED)
        if (isOwnPackage) return NotificationDecision.Ignored(IgnoreReason.OWN_APP)
        if (isGroupSummary) return NotificationDecision.Ignored(IgnoreReason.GROUP_SUMMARY)

        val text = NotificationTextExtractor.readableText(*parts.toTypedArray())
            ?: return NotificationDecision.NoReadableText
        val links = (InputResolver.resolveShared(text) as? Resolution.Links)?.candidates ?: emptyList()
        return NotificationDecision.ReadableText(text, links)
    }
}
