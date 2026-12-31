package com.linkpehle.data

import android.content.Context

/**
 * User-controlled settings. Defaults are the most private option:
 * notification processing is OFF until the user explicitly turns it on.
 */
class PrivacySettingsStore(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    var historyEnabled: Boolean
        get() = prefs.getBoolean(KEY_HISTORY, true)
        set(value) = prefs.edit().putBoolean(KEY_HISTORY, value).apply()

    var notificationProcessingEnabled: Boolean
        get() = prefs.getBoolean(KEY_NOTIFICATIONS, false)
        set(value) = prefs.edit().putBoolean(KEY_NOTIFICATIONS, value).apply()

    companion object {
        private const val PREFS = "link_pehle_settings"
        private const val KEY_HISTORY = "history_enabled"
        private const val KEY_NOTIFICATIONS = "notification_processing_enabled"
    }
}
