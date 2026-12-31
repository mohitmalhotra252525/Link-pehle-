package com.linkpehle.service

import android.content.Context
import androidx.core.app.NotificationManagerCompat

/** True when the user has granted this app notification access in system settings. */
fun isNotificationAccessGranted(context: Context): Boolean =
    NotificationManagerCompat.getEnabledListenerPackages(context).contains(context.packageName)
