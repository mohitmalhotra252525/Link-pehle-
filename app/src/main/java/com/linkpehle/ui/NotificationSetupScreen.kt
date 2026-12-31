package com.linkpehle.ui

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.linkpehle.data.NotificationFeed
import com.linkpehle.data.PrivacySettingsStore
import com.linkpehle.service.isNotificationAccessGranted

/**
 * Explains and controls optional notification link checks.
 * Two separate gates must both be open: the in-app consent switch AND Android notification access.
 */
@Composable
fun NotificationSetupScreen() {
    val context = LocalContext.current
    val settings = remember { PrivacySettingsStore(context) }

    var processingOn by remember { mutableStateOf(settings.notificationProcessingEnabled) }
    var accessGranted by remember { mutableStateOf(isNotificationAccessGranted(context)) }
    var showConsent by remember { mutableStateOf(false) }
    var openError by remember { mutableStateOf<String?>(null) }

    val stats by NotificationFeed.stats.collectAsState()
    val items by NotificationFeed.items.collectAsState()

    // Re-check access when the user returns from the system settings screen.
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        accessGranted = isNotificationAccessGranted(context)
    }

    if (showConsent) {
        AlertDialog(
            onDismissRequest = { showConsent = false },
            title = { Text("Allow link checks in notifications?") },
            text = {
                Text(
                    "When notification access is granted, Link Pehle reads the title and text that Android " +
                        "exposes in notifications from other apps, only to find web links. This runs on this " +
                        "phone. Raw notification text is not stored or sent anywhere. Hidden or private " +
                        "content is not available to Link Pehle. You can turn this off at any time."
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    settings.notificationProcessingEnabled = true
                    processingOn = true
                    showConsent = false
                }) { Text("Turn on") }
            },
            dismissButton = {
                TextButton(onClick = { showConsent = false }) { Text("Cancel") }
            }
        )
    }

    ScreenColumn {
        Row(verticalAlignment = Alignment.CenterVertically) {
            ShieldLogo(size = 44.dp)
            Spacer(Modifier.width(12.dp))
            Column {
                Text("Notification link checks", style = MaterialTheme.typography.titleLarge)
                Text(
                    "Optional. Off until you turn it on.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Text(
            "Link Pehle can only see what Android gives to notification listeners. It cannot read " +
                "WhatsApp or other private chat history, and it cannot read content that an app or the " +
                "lock screen hides.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        // Gate 1: in-app consent switch
        SetupCard(
            icon = Icons.Filled.Check,
            title = "1. Your consent in Link Pehle",
            status = { StatusPill(if (processingOn) "On" else "Off", positive = processingOn) }
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Check links in notifications",
                    style = MaterialTheme.typography.bodyLarge,
                    modifier = Modifier.weight(1f)
                )
                Switch(
                    checked = processingOn,
                    onCheckedChange = { wantOn ->
                        if (wantOn) {
                            showConsent = true
                        } else {
                            settings.notificationProcessingEnabled = false
                            processingOn = false
                        }
                    }
                )
            }
        }

        // Gate 2: Android notification access
        SetupCard(
            icon = Icons.Filled.Notifications,
            title = "2. Android notification access",
            status = {
                StatusPill(
                    if (accessGranted) "Granted" else "Not granted",
                    positive = accessGranted
                )
            }
        ) {
            if (!accessGranted) {
                Text(
                    "If Android says \"App was denied access\", this is a restricted setting for apps " +
                        "installed outside the Play Store. Allow it first:",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                StepLine("a", "Open App info below.")
                StepLine("b", "Tap the ⋮ menu at the top right.")
                StepLine("c", "Tap \"Allow restricted settings\" and confirm with your screen lock.")
                OutlinedButton(
                    onClick = {
                        openError = openIntent(context, Intent(
                            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            Uri.fromParts("package", context.packageName, null)
                        ))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Open App info") }

                Spacer(Modifier.height(4.dp))
                Text(
                    "Then open notification access and turn on Link Pehle:",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Button(
                    onClick = {
                        openError = openIntent(context, Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Open notification access") }
            } else {
                Text(
                    "Access is on. You can turn it off in Android settings at any time.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedButton(
                    onClick = {
                        openError = openIntent(context, Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Open notification access") }
            }
            openError?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        }

        if (processingOn && !accessGranted) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.Top) {
                    Icon(Icons.Filled.Info, contentDescription = null, tint = MaterialTheme.colorScheme.onTertiaryContainer)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        "Checks are not running yet. Finish step 2 to start.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onTertiaryContainer
                    )
                }
            }
        }

        // Activity
        SetupCard(icon = Icons.Filled.Lock, title = "Activity since app start") {
            Text(
                "${stats.seen} notifications seen. ${stats.readable} had readable text. " +
                    "${stats.hiddenOrEmpty} had no readable text (hidden, redacted, or image-only). " +
                    "${stats.notificationsWithNewLinks} contained links that were checked.",
                style = MaterialTheme.typography.bodyMedium
            )
            Text(
                "These counts reset when the app process restarts. Only URLs and verdicts are kept in memory.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        items.forEach { item ->
            SectionCard {
                VerdictChip(item.verdict)
                Text(item.url, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                Text(
                    "From ${item.packageName} · ${formatTime(item.atMillis)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        if (items.isNotEmpty()) {
            OutlinedButton(onClick = { NotificationFeed.clear() }) { Text("Clear notification results") }
        }
    }
}

@Composable
private fun SetupCard(
    icon: ImageVector,
    title: String,
    status: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconBadge(icon)
            Spacer(Modifier.width(12.dp))
            Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            status?.invoke()
        }
        Column(verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
    }
}

@Composable
private fun StepLine(letter: String, text: String) {
    Row(verticalAlignment = Alignment.Top) {
        Text(
            "$letter.",
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary
        )
        Spacer(Modifier.width(8.dp))
        Text(text, style = MaterialTheme.typography.bodySmall)
    }
}

/** Starts a system settings screen. Returns an error message only if the phone cannot open it. */
private fun openIntent(context: android.content.Context, intent: Intent): String? =
    try {
        context.startActivity(intent)
        null
    } catch (e: ActivityNotFoundException) {
        "This phone does not offer that settings screen."
    }
