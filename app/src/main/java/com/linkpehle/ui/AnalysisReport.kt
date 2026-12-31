package com.linkpehle.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.linkpehle.intel.ReportFormatter
import com.linkpehle.intel.Signal
import com.linkpehle.intel.SignalLevel
import com.linkpehle.intel.UrlAnalysis

/** Readable analysis report: domain structure, observations with evidence, and checks done / not done. */
@Composable
fun AnalysisReportView(analysis: UrlAnalysis) {
    val report = ReportFormatter.build(analysis)
    Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        Text(report.headline, style = MaterialTheme.typography.bodyMedium)
        Text(
            report.headlineHi,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        SectionTitle("Domain structure", "डोमेन संरचना")
        report.structure.forEach { line ->
            Text(
                "${line.label}: ${line.value}",
                style = MaterialTheme.typography.bodySmall
            )
        }

        if (report.signals.isNotEmpty()) {
            SectionTitle("What was noticed", "क्या देखा गया")
            report.signals.forEach { SignalRow(it) }
        }

        SectionTitle("Checks completed", "पूरी हुई जाँचें")
        report.checksCompleted.forEach { BulletLine(it) }

        SectionTitle("Not checked in this version", "इस संस्करण में नहीं हुईं")
        report.checksUnavailable.forEach { BulletLine(it) }

        Text(
            report.disclaimer,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun SectionTitle(english: String, hindi: String) {
    Column(modifier = Modifier.padding(top = 6.dp)) {
        Text(english, style = MaterialTheme.typography.titleSmall)
        Text(hindi, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun SignalRow(signal: Signal) {
    val isReview = signal.level == SignalLevel.REVIEW
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row {
            Text(
                if (isReview) "Review  " else "Note  ",
                style = MaterialTheme.typography.labelMedium,
                color = if (isReview) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary
            )
            Text(signal.title, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
        }
        Text(
            ReportFormatter.titleHi(signal.code),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(signal.explanation, style = MaterialTheme.typography.bodySmall)
        signal.evidence.forEach { evidence ->
            Row {
                Spacer(Modifier.width(12.dp))
                Text("• $evidence", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
            }
        }
    }
}

@Composable
private fun BulletLine(text: String) {
    Row {
        Text("•  ", style = MaterialTheme.typography.bodySmall)
        Text(text, style = MaterialTheme.typography.bodySmall)
    }
}
