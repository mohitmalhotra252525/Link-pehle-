package com.linkpehle.service

import android.content.ComponentName
import android.content.Context
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Requirement 9: notification access granted and denied, as Android reports it.
 * Robolectric models the system setting that Android writes when the user enables a listener.
 * This does not test the real Android settings screen.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NotificationAccessTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @Before
    fun clearListenerSetting() {
        // Robolectric does not reset Settings.Secure between tests, so start each test from "nothing enabled".
        Settings.Secure.putString(context.contentResolver, "enabled_notification_listeners", "")
    }

    @Test
    fun accessIsDeniedByDefault() {
        assertFalse(isNotificationAccessGranted(context))
    }

    @Test
    fun accessIsGrantedWhenTheUserEnablesOurListener() {
        val listener = ComponentName(context.packageName, LinkNotificationListenerService::class.java.name)
        Settings.Secure.putString(context.contentResolver, "enabled_notification_listeners", listener.flattenToString())
        assertTrue(isNotificationAccessGranted(context))
    }

    @Test
    fun accessIsDeniedWhenOnlyAnotherAppIsEnabled() {
        val other = ComponentName("org.example.other", "org.example.other.Listener")
        Settings.Secure.putString(context.contentResolver, "enabled_notification_listeners", other.flattenToString())
        assertFalse(isNotificationAccessGranted(context))
    }
}
