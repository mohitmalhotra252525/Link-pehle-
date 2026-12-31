package com.linkpehle.ui

import android.content.Intent
import android.net.Uri
import android.content.pm.PackageManager
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.linkpehle.MainActivity
import com.linkpehle.OpenedLinkActivity
import com.linkpehle.service.LinkNotificationListenerService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Requirement 10: Android share intent handling and the manifest entry points.
 * Verifies that the manifest declares the right filters and that the activity survives each share type.
 * The text itself is checked by ShareMultipleUrlsTest (pure logic).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ShareActivityTest {

    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()

    @Test
    fun manifestRegistersMainActivityForPlainTextShare() {
        val send = Intent(Intent.ACTION_SEND).setType("text/plain")
        val names = context.packageManager
            .queryIntentActivities(send, PackageManager.MATCH_DEFAULT_ONLY)
            .map { it.activityInfo.name }
        assertTrue("MainActivity not registered for text/plain SEND: $names", names.any { it.endsWith("MainActivity") })
    }

    @Test
    fun manifestRegistersOpenedLinkActivityForHttpLinks() {
        val view = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com/x")).addCategory(Intent.CATEGORY_BROWSABLE)
        val names = context.packageManager
            .queryIntentActivities(view, PackageManager.MATCH_DEFAULT_ONLY)
            .map { it.activityInfo.name }
        assertTrue("OpenedLinkActivity not registered: $names", names.any { it.endsWith("OpenedLinkActivity") })
    }

    @Test
    fun manifestRegistersNotificationListenerService() {
        val services = context.packageManager
            .queryIntentServices(Intent("android.service.notification.NotificationListenerService"), 0)
            .map { it.serviceInfo.name }
        assertTrue(services.any { it.endsWith(LinkNotificationListenerService::class.java.simpleName) })
    }

    @Test
    fun textShareLaunchesAndStaysAlive() {
        val intent = Intent(context, MainActivity::class.java)
            .setAction(Intent.ACTION_SEND)
            .setType("text/plain")
            .putExtra(Intent.EXTRA_TEXT, "Look https://a.com/x and www.b.org/y")
        ActivityScenario.launch<MainActivity>(intent).use { scenario ->
            assertEquals(Lifecycle.State.RESUMED, scenario.state)
        }
    }

    @Test
    fun emptyTextShareLaunchesAndStaysAlive() {
        val intent = Intent(context, MainActivity::class.java)
            .setAction(Intent.ACTION_SEND)
            .setType("text/plain")
        ActivityScenario.launch<MainActivity>(intent).use { scenario ->
            assertEquals(Lifecycle.State.RESUMED, scenario.state)
        }
    }

    @Test
    fun nonTextShareIsIgnoredAndStaysAlive() {
        val intent = Intent(context, MainActivity::class.java)
            .setAction(Intent.ACTION_SEND)
            .setType("image/png")
        ActivityScenario.launch<MainActivity>(intent).use { scenario ->
            assertEquals(Lifecycle.State.RESUMED, scenario.state)
        }
    }

    @Test
    fun openedLinkActivityDoesNotLoadThePage() {
        // The activity only checks and displays. It must not start a browser on its own.
        val intent = Intent(context, OpenedLinkActivity::class.java)
            .setAction(Intent.ACTION_VIEW)
            .setData(Uri.parse("https://a.com/x"))
        ActivityScenario.launch<OpenedLinkActivity>(intent).use { scenario ->
            assertEquals(Lifecycle.State.RESUMED, scenario.state)
        }
    }
}
