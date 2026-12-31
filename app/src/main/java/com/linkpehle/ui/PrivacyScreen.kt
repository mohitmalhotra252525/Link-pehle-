package com.linkpehle.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.linkpehle.data.InspectionRepository
import com.linkpehle.data.PrivacySettingsStore

@Composable
fun PrivacyScreen() {
    val context = LocalContext.current
    val settings = remember { PrivacySettingsStore(context) }
    var historyOn by remember { mutableStateOf(settings.historyEnabled) }
    var cleared by remember { mutableStateOf(false) }

    ScreenColumn {
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Row(
                modifier = Modifier.padding(14.dp).fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Save check history on this phone", style = MaterialTheme.typography.titleSmall)
                    Text(
                        "Stores the link address, verdict, and time. Message text is never stored.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(
                    checked = historyOn,
                    onCheckedChange = {
                        historyOn = it
                        settings.historyEnabled = it
                    }
                )
            }
        }

        OutlinedButton(onClick = {
            InspectionRepository(context.applicationContext).clearHistory()
            cleared = true
        }) {
            Text("Clear history now")
        }
        if (cleared) {
            Text("History cleared.", style = MaterialTheme.typography.bodySmall)
        }

        Text("What Link Pehle does", style = MaterialTheme.typography.titleSmall)
        Text(
            "• Checks link text on this phone only, when you paste, share, or (if enabled) receive a notification with a link.\n" +
                "• Keeps notification results in memory only, and clears them when the app restarts.",
            style = MaterialTheme.typography.bodyMedium
        )

        Text("What Link Pehle does not do", style = MaterialTheme.typography.titleSmall)
        Text(
            "• Does not open links automatically.\n" +
                "• Does not read the clipboard in the background.\n" +
                "• Does not read WhatsApp or other private chats, or any private databases.\n" +
                "• Does not collect passwords or OTPs.\n" +
                "• Does not send notification text or links to any AI or server. The app has no internet permission.\n" +
                "• Does not claim to detect every scam. Accuracy is limited, and a \"no warning\" result is not a safety guarantee.",
            style = MaterialTheme.typography.bodyMedium
        )
    }
}
