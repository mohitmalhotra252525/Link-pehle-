package com.linkpehle.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import com.linkpehle.core.InputResolver
import com.linkpehle.core.Resolution
import com.linkpehle.data.InspectionRecord
import com.linkpehle.data.InspectionRepository

/**
 * Manual paste/type entry and the target for shared text.
 * Accepts only http:// and https:// links. Checking is local; nothing is opened.
 */
@Composable
fun ManualInspectionScreen(prefill: Prefill?) {
    val context = LocalContext.current
    val repository = remember { InspectionRepository(context.applicationContext) }

    var input by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }
    var results by remember { mutableStateOf<List<InspectionRepository.CheckResult>>(emptyList()) }
    var source by remember { mutableStateOf(InspectionRecord.Source.MANUAL) }

    fun runChecks(resolution: Resolution, newSource: InspectionRecord.Source) {
        source = newSource
        when (resolution) {
            is Resolution.Rejected -> {
                results = emptyList()
                message = resolution.reason
            }
            is Resolution.Links -> {
                message = null
                results = resolution.candidates.mapNotNull { repository.check(it, newSource) }
                if (results.isEmpty()) message = "These links could not be read."
            }
        }
    }

    LaunchedEffect(prefill?.id) {
        val shared = prefill ?: return@LaunchedEffect
        input = shared.text
        runChecks(InputResolver.resolveShared(shared.text), InspectionRecord.Source.SHARED)
    }

    ScreenColumn {
        Text(
            "Paste a link or a message. Only http:// and https:// links are checked. " +
                "Checking happens on this phone and no link is opened.",
            style = MaterialTheme.typography.bodyMedium
        )

        OutlinedTextField(
            value = input,
            onValueChange = { input = it.take(MAX_INPUT_CHARS) },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Link or message") },
            minLines = 3
        )

        Button(
            onClick = { runChecks(InputResolver.resolveManual(input), InspectionRecord.Source.MANUAL) },
            enabled = input.isNotBlank(),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Check link")
        }

        message?.let {
            Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
        }

        if (results.size > 1) {
            Text("${results.size} links found", style = MaterialTheme.typography.titleSmall)
        }

        results.forEach { result ->
            LinkResultCard(
                result = result,
                onCheckAgain = {
                    val fresh = repository.check(result.candidate, source, force = true)
                    if (fresh != null) {
                        results = results.map { if (it === result) fresh else it }
                    }
                }
            )
        }
    }
}
