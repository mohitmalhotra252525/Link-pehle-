package com.linkpehle.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.linkpehle.data.InspectionRecord
import com.linkpehle.data.InspectionRepository
import com.linkpehle.data.PrivacySettingsStore

/**
 * Local-only scan history. Nothing is synced to a server in Phase 0;
 * cloud history is not built yet.
 */
@Composable
fun HistoryScreen() {
    val context = LocalContext.current
    val repository = remember { InspectionRepository(context.applicationContext) }
    val settings = remember { PrivacySettingsStore(context) }
    var records by remember { mutableStateOf(repository.history()) }

    ScreenColumn {
        Text(
            "Links checked on this phone. Saved locally only; there is no cloud sync in this version.",
            style = MaterialTheme.typography.bodyMedium
        )
        if (!settings.historyEnabled) {
            Text(
                "History saving is off, so new checks are not saved. Turn it on in Privacy settings.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        if (records.isEmpty()) {
            Text("No saved checks yet.", style = MaterialTheme.typography.bodyMedium)
        }

        records.forEach { record -> HistoryRow(record) }

        if (records.isNotEmpty()) {
            OutlinedButton(onClick = {
                repository.clearHistory()
                records = emptyList()
            }) {
                Text("Clear history")
            }
        }
    }
}

@Composable
private fun HistoryRow(record: InspectionRecord) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            VerdictChip(record.verdict)
            Text(
                record.url,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                "${record.source.label} · ${formatTime(record.checkedAtMillis)}",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}
