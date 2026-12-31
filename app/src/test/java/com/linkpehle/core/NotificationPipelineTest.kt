package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Requirements 6, 7 and 9: notifications with visible URLs, hidden or redacted content,
 * and permission granted or denied. Android's own delivery is not tested here; these tests cover
 * the gates and the text handling that run once Android delivers a notification.
 */
class NotificationPipelineTest {

    private fun evaluate(
        parts: List<CharSequence?>,
        processingEnabled: Boolean = true,
        accessGranted: Boolean = true,
        isOwnPackage: Boolean = false,
        isGroupSummary: Boolean = false
    ) = NotificationPipeline.evaluate(processingEnabled, accessGranted, isOwnPackage, isGroupSummary, parts)

    // --- Requirement 6: visible URLs ---

    @Test
    fun visibleLinkInNotificationIsExtracted() {
        val decision = evaluate(listOf("Payment due", "Pay here https://pay.example.in/bill"))
        val readable = decision as NotificationDecision.ReadableText
        assertEquals(listOf("https://pay.example.in/bill"), readable.links.map { it.url })
    }

    @Test
    fun multipleVisibleLinksAreAllExtracted() {
        val decision = evaluate(listOf("Offer: https://a.example.in/1 or https://b.example.in/2"))
        assertEquals(2, (decision as NotificationDecision.ReadableText).links.size)
    }

    @Test
    fun visibleTextWithoutLinksIsReadableButHasNoLinks() {
        val decision = evaluate(listOf("Your OTP will expire soon"))
        assertTrue((decision as NotificationDecision.ReadableText).links.isEmpty())
    }

    // --- Requirement 7: hidden or redacted content ---

    @Test
    fun fullyHiddenNotificationHasNoReadableText() {
        assertEquals(NotificationDecision.NoReadableText, evaluate(listOf(null, null, null)))
    }

    @Test
    fun blankOrRedactedEmptyFieldsCountAsNoReadableText() {
        assertEquals(NotificationDecision.NoReadableText, evaluate(listOf("", "   ", null)))
    }

    @Test
    fun placeholderTextIsNotTreatedAsALink() {
        // Android may replace hidden content with a generic placeholder. It is text, but not a link.
        val decision = evaluate(listOf("Sensitive content hidden"))
        assertTrue((decision as NotificationDecision.ReadableText).links.isEmpty())
    }

    // --- Requirement 9: permission granted and denied ---

    @Test
    fun processingOffMeansNothingIsReadEvenIfLinkIsPresent() {
        val decision = evaluate(listOf("https://evil.example.net/x"), processingEnabled = false)
        assertEquals(NotificationDecision.Ignored(IgnoreReason.PROCESSING_OFF), decision)
    }

    @Test
    fun deniedNotificationAccessMeansNothingIsReadEvenIfProcessingIsOn() {
        val decision = evaluate(listOf("https://evil.example.net/x"), accessGranted = false)
        assertEquals(NotificationDecision.Ignored(IgnoreReason.ACCESS_NOT_GRANTED), decision)
    }

    @Test
    fun grantedAccessAndProcessingOnReadsNotifications() {
        assertTrue(evaluate(listOf("https://a.example.in/x")) is NotificationDecision.ReadableText)
    }

    @Test
    fun ownAppNotificationsAreIgnored() {
        assertEquals(
            NotificationDecision.Ignored(IgnoreReason.OWN_APP),
            evaluate(listOf("https://a.example.in/x"), isOwnPackage = true)
        )
    }

    @Test
    fun groupSummaryNotificationsAreIgnored() {
        assertEquals(
            NotificationDecision.Ignored(IgnoreReason.GROUP_SUMMARY),
            evaluate(listOf("https://a.example.in/x"), isGroupSummary = true)
        )
    }
}
