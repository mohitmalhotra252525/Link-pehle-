package com.linkpehle.browser

import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.os.Build

/**
 * Default-browser role eligibility. RoleManager.ROLE_BROWSER exists from Android 10 (API 29).
 * Every RoleManager call is guarded by an SDK check and a null check, so the app runs on API 26-28
 * and on devices where the service is unavailable.
 *
 * Holding this role only means Android may send http/https links to Link Pehle when the
 * user picks it. It does not intercept links inside other apps' embedded browsers.
 */
object BrowserRole {

    fun isRoleSupported(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q

    fun isRoleAvailable(context: Context): Boolean =
        isRoleSupported() && roleManager(context)?.isRoleAvailable(RoleManager.ROLE_BROWSER) == true

    fun isRoleHeld(context: Context): Boolean =
        isRoleSupported() && roleManager(context)?.isRoleHeld(RoleManager.ROLE_BROWSER) == true

    /** System request intent, or null when the role is unsupported, unavailable, or already held. */
    fun createRequestIntent(context: Context): Intent? {
        if (!isRoleAvailable(context) || isRoleHeld(context)) return null
        return roleManager(context)?.createRequestRoleIntent(RoleManager.ROLE_BROWSER)
    }

    private fun roleManager(context: Context): RoleManager? =
        if (isRoleSupported()) context.getSystemService(RoleManager::class.java) else null
}
