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
import com.linkpehle.intel.identity.BrandAssessment
import com.linkpehle.intel.identity.IdentityReport
import com.linkpehle.intel.identity.Indicator
import com.linkpehle.intel.identity.IndicatorStrength
import com.linkpehle.intel.identity.OfficialMatch

/**
 * Company identity section (Phase 2). Shows who the link claims to be and whether the domain is an
 * official domain in the local registry. This is not a safety verdict for the site.
 */
@Composable
fun IdentityReportView(report: IdentityReport) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(top = 6.dp)) {
            Text("Company identity", style = MaterialTheme.typography.titleSmall)
            Text("कंपनी पहचान", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        Text(
            "${report.status.title}  ·  ${report.status.titleHi}",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface
        )

        LabelLine("Claimed company", report.claimedCompany ?: "Unknown (no registry company named)")
        LabelLine("Actual registered domain", report.actualRegistrableDomain ?: "not available")
        LabelLine("Official domain match", officialText(report.officialMatch))
        LabelLine(
            "Approved subdomain",
            when (report.approvedSubdomainMatch) {
                true -> "Yes"
                false -> "No"
                null -> "Not applicable"
            }
        )

        report.primary?.let { IndicatorBlock(it) }

        report.others.forEach { other ->
            Text(
                "Also mentions ${other.companyName}: ${other.status.title}",
                style = MaterialTheme.typography.bodySmall
            )
        }

        Text(report.explanation, style = MaterialTheme.typography.bodySmall)

        report.primary?.let { SourceBlock(it) }

        Text(
            "Registry version ${report.registryVersion}" +
                (report.registryGeneratedOn?.let { ", last updated $it" } ?: "") + ".",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        report.registryNotice?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
        }

        Text("Identity checks not done", style = MaterialTheme.typography.labelLarge)
        report.missingChecks.forEach { line ->
            Row {
                Text("•  ", style = MaterialTheme.typography.bodySmall)
                Text(line, style = MaterialTheme.typography.bodySmall)
            }
        }

        Text(
            "Identity is about who owns a domain. It does not show whether a page is safe, and a verified " +
                "domain can still be compromised.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

private fun officialText(match: OfficialMatch): String = when (match) {
    OfficialMatch.YES -> "Yes"
    OfficialMatch.NO -> "No"
    OfficialMatch.UNKNOWN -> "Unknown"
}

@Composable
private fun LabelLine(label: String, value: String) {
    Row {
        Text("$label: ", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun IndicatorBlock(assessment: BrandAssessment) {
    val all = assessment.indicators
    if (all.isEmpty()) return
    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text("Evidence considered", style = MaterialTheme.typography.labelLarge)
        all.forEach { IndicatorRow(it) }
    }
}

@Composable
private fun IndicatorRow(indicator: Indicator) {
    Column {
        Row {
            Text(
                when (indicator.strength) {
                    IndicatorStrength.STRONG -> "Strong  "
                    IndicatorStrength.MEDIUM -> "Medium  "
                    IndicatorStrength.LOW -> "Low  "
                },
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.tertiary
            )
            Text(indicator.title, style = MaterialTheme.typography.bodySmall)
        }
        indicator.evidence.forEach { line ->
            Row {
                Spacer(Modifier.width(12.dp))
                Text("• $line", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
            }
        }
    }
}

@Composable
private fun SourceBlock(assessment: BrandAssessment) {
    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text("Verification sources", style = MaterialTheme.typography.labelLarge)
        if (assessment.sources.isEmpty()) {
            Text("No source recorded for this entry.", style = MaterialTheme.typography.bodySmall)
        }
        assessment.sources.forEach { source ->
            Text(
                "${source.publisher}: ${source.title} (${source.kind.name.lowercase().replace('_', ' ')}, " +
                    "checked ${source.checkedOn})",
                style = MaterialTheme.typography.bodySmall
            )
            Text(source.url, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
        }
        assessment.verifiedOn?.let {
            Text(
                "Verified on $it; last reviewed ${assessment.lastReviewedOn ?: "unknown"}.",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}
