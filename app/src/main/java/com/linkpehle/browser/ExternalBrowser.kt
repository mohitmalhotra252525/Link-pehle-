package com.linkpehle.browser

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri

/**
 * Finds another installed browser to hand a link to. Used only after the user taps
 * "Open in another browser". Link Pehle never opens a link on its own.
 */
object ExternalBrowser {

    fun intentFor(context: Context, url: String): Intent? {
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .addCategory(Intent.CATEGORY_DEFAULT)
        val packageName = context.packageManager
            .queryIntentActivities(probe, PackageManager.MATCH_DEFAULT_ONLY)
            .map { it.activityInfo.packageName }
            .firstOrNull { it != context.packageName }
            ?: return null
        return Intent(Intent.ACTION_VIEW, Uri.parse(url)).setPackage(packageName)
    }
}
