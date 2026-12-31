package com.linkpehle.browser

import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.ResolveInfo
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Requirement 11 (link handling): the link is handed to another browser only, never to Link Pehle itself,
 * and only when this code is called (after a user tap).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ExternalBrowserTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    private val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))
        .addCategory(Intent.CATEGORY_BROWSABLE)
        .addCategory(Intent.CATEGORY_DEFAULT)

    private fun browser(packageName: String) = ResolveInfo().apply {
        activityInfo = ActivityInfo().apply {
            this.packageName = packageName
            name = "$packageName.MainActivity"
            applicationInfo = ApplicationInfo().apply { this.packageName = packageName }
        }
    }

    @Test
    fun choosesAnotherBrowserAndNeverLinkPehleItself() {
        Shadows.shadowOf(context.packageManager).addResolveInfoForIntent(
            probe,
            listOf(browser(context.packageName), browser("org.example.browser"))
        )
        val intent = ExternalBrowser.intentFor(context, "https://target.example/x")
        assertNotNull(intent)
        assertEquals("org.example.browser", intent!!.getPackage())
        assertEquals("https://target.example/x", intent.dataString)
    }

    @Test
    fun returnsNullWhenOnlyLinkPehleCanHandleLinks() {
        Shadows.shadowOf(context.packageManager).addResolveInfoForIntent(probe, listOf(browser(context.packageName)))
        assertNull(ExternalBrowser.intentFor(context, "https://target.example/x"))
    }
}
