package com.linkpehle.browser

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Requirement 11 (eligibility): RoleManager.ROLE_BROWSER is only available on Android 10 (API 29)+.
 * The role grant itself is a system dialog and cannot be completed in a unit test.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28])
class BrowserRoleBelowAndroid10Test {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @Test
    fun roleIsNotSupportedBelowAndroid10AndNothingCrashes() {
        assertFalse(BrowserRole.isRoleSupported())
        assertFalse(BrowserRole.isRoleAvailable(context))
        assertFalse(BrowserRole.isRoleHeld(context))
        assertNull(BrowserRole.createRequestIntent(context))
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BrowserRoleAndroid14Test {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @Test
    fun roleIsSupportedFromAndroid10() {
        assertTrue(BrowserRole.isRoleSupported())
    }

    @Test
    fun requestIntentOnlyExistsWhenRoleIsAvailableAndNotHeld() {
        // Invariant check. Whether Robolectric reports the role as available is not a real device result.
        val available = BrowserRole.isRoleAvailable(context)
        val held = BrowserRole.isRoleHeld(context)
        val intent = BrowserRole.createRequestIntent(context)
        if (!available || held) {
            assertNull(intent)
        }
    }
}
