package com.linkpehle.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.linkpehle.core.Finding
import com.linkpehle.core.Severity
import com.linkpehle.core.Verdict
import com.linkpehle.data.InspectionRepository
import java.text.DateFormat
import java.util.Date

/** Standard scrollable screen body with consistent padding. */
@Composable
fun ScreenColumn(content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        content = content
    )
}

/** Standard app card: rounded, subtle border, no heavy shadow. */
@Composable
fun SectionCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    val border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    val shape = RoundedCornerShape(16.dp)
    if (onClick != null) {
        Card(onClick = onClick, modifier = modifier.fillMaxWidth(), shape = shape, colors = colors, border = border) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
        }
    } else {
        Card(modifier = modifier.fillMaxWidth(), shape = shape, colors = colors, border = border) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
        }
    }
}

/** Small coloured status label, e.g. "Granted" or "Off". */
@Composable
fun StatusPill(text: String, positive: Boolean) {
    val scheme = MaterialTheme.colorScheme
    val container = if (positive) scheme.primaryContainer else scheme.tertiaryContainer
    val content = if (positive) scheme.onPrimaryContainer else scheme.onTertiaryContainer
    Surface(color = container, shape = RoundedCornerShape(50)) {
        Text(
            text,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
            style = MaterialTheme.typography.labelMedium,
            color = content
        )
    }
}

@Composable
fun VerdictChip(verdict: Verdict) {
    val scheme = MaterialTheme.colorScheme
    val (label, container, content) = when (verdict) {
        Verdict.REVIEW_BEFORE_OPENING -> Triple("Review before opening", scheme.errorContainer, scheme.onErrorContainer)
        Verdict.NO_LOCAL_WARNING_SIGNS -> Triple("No local warning signs", scheme.secondaryContainer, scheme.onSecondaryContainer)
        Verdict.NOT_A_WEB_LINK -> Triple("Not a web link", scheme.surface, scheme.onSurface)
    }
    Surface(color = container, shape = RoundedCornerShape(50)) {
        Text(
            label,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
            style = MaterialTheme.typography.labelLarge,
            color = content
        )
    }
}

/** Shows one checked link: verdict, the link, duplicate notice, and findings. */
@Composable
fun LinkResultCard(result: InspectionRepository.CheckResult, onCheckAgain: (() -> Unit)?) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            VerdictChip(result.report.verdict)

            SelectionContainer {
                Text(
                    result.analysis?.displayUrl ?: result.candidate.url,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodyMedium
                )
            }

            if (result.candidate.schemeAssumed) {
                Text(
                    "https:// was assumed because the text started with www.",
                    style = MaterialTheme.typography.bodySmall
                )
            }

            val analysis = result.analysis
            if (analysis != null) {
                AnalysisReportView(analysis)
                result.identity?.let { IdentityReportView(it) }
                result.universal?.let { UniversalReportView(it) }
            } else {
                result.report.host?.let {
                    Text("Domain: $it", style = MaterialTheme.typography.bodySmall)
                }
            }

            if (result.report.verdict == Verdict.NO_LOCAL_WARNING_SIGNS) {
                Text(
                    "No local warning signs does not mean the link is safe.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            result.previous?.let { previous ->
                Text(
                    "Already checked on ${formatTime(previous.checkedAtMillis)} (${previous.source.label.lowercase()}). " +
                        "Duplicate links are not processed again. Use Check again for a fresh inspection.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            if (analysis == null) result.report.findings.forEach { FindingRow(it) }

            onCheckAgain?.let {
                OutlinedButton(onClick = it) { Text("Check again") }
            }
        }
    }
}

@Composable
fun FindingRow(finding: Finding) {
    Row(verticalAlignment = Alignment.Top) {
        Text(
            if (finding.severity == Severity.CAUTION) "Caution  " else "Note  ",
            style = MaterialTheme.typography.labelMedium,
            color = if (finding.severity == Severity.CAUTION) {
                MaterialTheme.colorScheme.error
            } else {
                MaterialTheme.colorScheme.primary
            }
        )
        Text(finding.message, style = MaterialTheme.typography.bodySmall)
    }
}

fun formatTime(millis: Long): String =
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(millis))
