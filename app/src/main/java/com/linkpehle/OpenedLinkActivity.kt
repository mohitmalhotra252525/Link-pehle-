package com.linkpehle

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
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
import androidx.compose.ui.unit.dp
import com.linkpehle.browser.ExternalBrowser
import com.linkpehle.core.InputResolver
import com.linkpehle.core.Resolution
import com.linkpehle.data.InspectionRecord
import com.linkpehle.data.InspectionRepository
import com.linkpehle.ui.LinkResultCard
import com.linkpehle.ui.ScreenColumn

/**
 * Receives an http/https link when Link Pehle is chosen to open it (ACTION_VIEW).
 * It checks the link and shows the result. It does NOT load the page. Opening happens
 * in another browser only after the user taps the button.
 */
class OpenedLinkActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val raw = intent?.dataString.orEmpty()
        setContent {
            MaterialTheme {
                OpenedLinkScreen(raw)
            }
        }
    }
}

@Composable
private fun OpenedLinkScreen(raw: String) {
    val context = LocalContext.current
    val repository = remember { InspectionRepository(context.applicationContext) }
    val resolution = remember(raw) { InputResolver.resolveOpened(raw) }
    val result = remember(raw) {
        (resolution as? Resolution.Links)?.candidates?.firstOrNull()?.let {
            repository.check(it, InspectionRecord.Source.OPENED_LINK)
        }
    }
    val openUrl = (resolution as? Resolution.Links)?.candidates?.firstOrNull()?.url
    var notice by remember { mutableStateOf<String?>(null) }

    ScreenColumn {
        Text("Link Pehle checked this link", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Checking happens on this phone. Link Pehle has not opened the page. " +
                "A result here does not confirm that the site is safe or unsafe.",
            style = MaterialTheme.typography.bodyMedium
        )

        when (resolution) {
            is Resolution.Rejected -> Text(
                resolution.reason,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error
            )
            is Resolution.Links -> if (result != null) {
                LinkResultCard(result = result, onCheckAgain = null)
            }
        }

        if (openUrl != null) {
            Button(
                onClick = { notice = openInOtherBrowser(context, openUrl) },
                modifier = Modifier.padding(top = 4.dp)
            ) {
                Text("Open in another browser")
            }
        }
        notice?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        OutlinedButton(onClick = { (context as? Activity)?.finish() }) {
            Text("Close")
        }
    }
}

/** Returns an error message, or null when the link was handed to another browser. */
private fun openInOtherBrowser(context: Context, url: String): String? {
    val intent = ExternalBrowser.intentFor(context, url)
        ?: return "No other browser was found on this phone."
    return try {
        context.startActivity(intent)
        null
    } catch (e: ActivityNotFoundException) {
        "Could not open a browser for this link."
    }
}
