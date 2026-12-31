package com.linkpehle.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.linkpehle.browser.BrowserRole
import com.linkpehle.data.PrivacySettingsStore
import com.linkpehle.service.isNotificationAccessGranted

/** Shows the real state of each permission, role, and privacy boundary. */
@Composable
fun PermissionStatusScreen() {
    val context = LocalContext.current
    val settings = remember { PrivacySettingsStore(context) }

    var accessGranted by remember { mutableStateOf(isNotificationAccessGranted(context)) }
    var roleSupported by remember { mutableStateOf(BrowserRole.isRoleSupported()) }
    var roleAvailable by remember { mutableStateOf(BrowserRole.isRoleAvailable(context)) }
    var roleHeld by remember { mutableStateOf(BrowserRole.isRoleHeld(context)) }

    fun refresh() {
        accessGranted = isNotificationAccessGranted(context)
        roleAvailable = BrowserRole.isRoleAvailable(context)
        roleHeld = BrowserRole.isRoleHeld(context)
    }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refresh() }

    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        refresh()
    }

    ScreenColumn {
        StatusRow(
            "Notification access",
            if (accessGranted) "Granted in Android settings" else "Not granted"
        )
        StatusRow(
            "Notification link checks (in Link Pehle)",
            if (settings.notificationProcessingEnabled) "On" else "Off"
        )
        StatusRow(
            "Default browser role",
            when {
                !roleSupported -> "Not available: needs Android 10 or newer"
                !roleAvailable -> "Not offered on this phone"
                roleHeld -> "Link Pehle is the default browser"
                else -> "Not set to Link Pehle"
            }
        )
        if (roleSupported && roleAvailable && !roleHeld) {
            Button(
                onClick = {
                    BrowserRole.createRequestIntent(context)?.let { roleLauncher.launch(it) }
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Set Link Pehle as default browser")
            }
        }
        Text(
            "The browser role only lets Android send http and https links to Link Pehle when you choose it. " +
                "It does not intercept links inside other apps' built-in browsers, so it is not universal protection.",
            style = MaterialTheme.typography.bodySmall
        )

        StatusRow("Internet access", "Not requested. The app declares no INTERNET permission.")
        StatusRow("Clipboard", "Never read by Link Pehle.")
        StatusRow(
            "Private chats (for example WhatsApp)",
            "Not accessed. Only text Android exposes in notifications is used, and only when you turn it on."
        )
        StatusRow("Passwords and OTPs", "Never requested or collected.")
    }
}

@Composable
private fun StatusRow(label: String, value: String) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(label, style = MaterialTheme.typography.titleSmall)
        Text(value, style = MaterialTheme.typography.bodyMedium)
    }
}
