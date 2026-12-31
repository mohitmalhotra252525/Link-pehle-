package com.linkpehle.service

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import com.linkpehle.core.NotificationDecision
import com.linkpehle.core.NotificationPipeline
import com.linkpehle.data.InspectionRecord
import com.linkpehle.data.InspectionRepository
import com.linkpehle.data.NotificationFeed
import com.linkpehle.data.PrivacySettingsStore

/**
 * Reads only the text Android exposes in posted notifications, and only after the user has
 * turned on notification link checks AND granted notification access in system settings.
 * The gating and text selection live in [NotificationPipeline]; this class only adapts Android types.
 *
 * Limits: hidden, redacted, lock-screen-private, or image-only content is not readable here.
 * Raw notification text is not stored and is not sent anywhere.
 */
class LinkNotificationListenerService : NotificationListenerService() {

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val notification = sbn.notification
        val extras = notification?.extras

        val parts: List<CharSequence?> = if (extras == null) {
            emptyList()
        } else {
            listOf(
                extras.getCharSequence(Notification.EXTRA_TITLE),
                extras.getCharSequence(Notification.EXTRA_TEXT),
                extras.getCharSequence(Notification.EXTRA_BIG_TEXT),
                extras.getCharSequence(Notification.EXTRA_SUB_TEXT),
                extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.joinToString("\n")
            )
        }

        val decision = NotificationPipeline.evaluate(
            processingEnabled = PrivacySettingsStore(this).notificationProcessingEnabled,
            accessGranted = isNotificationAccessGranted(this),
            isOwnPackage = sbn.packageName == packageName,
            isGroupSummary = notification != null &&
                (notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0,
            parts = parts
        )

        when (decision) {
            is NotificationDecision.Ignored -> return
            NotificationDecision.NoReadableText -> NotificationFeed.onNotificationSeen(readable = false)
            is NotificationDecision.ReadableText -> {
                NotificationFeed.onNotificationSeen(readable = true)
                val repository = InspectionRepository(applicationContext)
                val newItems = decision.links.mapNotNull { candidate ->
                    val result = repository.check(candidate, InspectionRecord.Source.NOTIFICATION)
                        ?: return@mapNotNull null
                    if (result.previous != null) {
                        null // Already checked earlier: not processed or reported again.
                    } else {
                        NotificationFeed.Item(candidate.url, result.report.verdict, sbn.packageName, sbn.postTime)
                    }
                }
                NotificationFeed.addNewLinks(newItems)
            }
        }
    }
}
