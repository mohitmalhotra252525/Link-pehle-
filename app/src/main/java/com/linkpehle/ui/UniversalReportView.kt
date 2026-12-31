package com.linkpehle.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.linkpehle.universal.Outcome
import com.linkpehle.universal.UniversalReport
import com.linkpehle.universal.UniversalVerdict

/**
 * Universal analysis result (Phase 2.1). Shows what was checked, what could not be checked,
 * the verdict and its reasons. Verdicts are never shown as percentages.
 */
@Composable
fun UniversalReportView(report: UniversalReport) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(top = 6.dp)) {
            Text("Universal link analysis", style = MaterialTheme.typography.titleSmall)
            Text("सार्वभौमिक लिंक जाँच", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        Text(
            "Verdict: ${report.verdict.title}  ·  ${report.verdict.titleHi}",
            style = MaterialTheme.typography.bodyMedium
        )
        Text(report.recommendedAction, style = MaterialTheme.typography.bodySmall)

        UniversalLine("Submitted link", report.submittedUrl)
        UniversalLine("Actual domain", report.actualDomain ?: "not available")
        UniversalLine("Final destination", report.finalDestination ?: "not inspected (no redirect chain recorded)")

        if (report.reasons.isNotEmpty()) {
            Text("Why this verdict", style = MaterialTheme.typography.labelLarge)
            report.reasons.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
        }

        Text("Checks", style = MaterialTheme.typography.labelLarge)
        report.findings.filter { it.completed && it.outcome == Outcome.POSITIVE }.forEach {
            Text("• ${it.title}: ${it.description}", style = MaterialTheme.typography.bodySmall)
        }
        report.threatChecks.forEach {
            Text("• ${it.providerName}: ${threatText(it.result)}", style = MaterialTheme.typography.bodySmall)
        }

        if (report.unavailableChecks.isNotEmpty()) {
            Text("Not checked (unknown, not clean)", style = MaterialTheme.typography.labelLarge)
            report.unavailableChecks.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
        }
    }
}

private fun threatText(r: com.linkpehle.universal.ThreatResult): String = when (r) {
    is com.linkpehle.universal.ThreatResult.Listed -> "listed (${r.scope.name.lowercase()})"
    is com.linkpehle.universal.ThreatResult.Clean -> "no listing found"
    is com.linkpehle.universal.ThreatResult.Unavailable -> "unavailable: ${r.reason}"
}

@Composable
private fun UniversalLine(label: String, value: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(120.dp))
        Text(value, style = MaterialTheme.typography.bodySmall)
    }
}
