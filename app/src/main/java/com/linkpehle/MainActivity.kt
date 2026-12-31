package com.linkpehle

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import com.linkpehle.ui.LinkPehleTheme
import androidx.compose.runtime.mutableStateOf
import com.linkpehle.core.ShareIntentParser
import com.linkpehle.ui.AppRoot
import com.linkpehle.ui.Prefill

/**
 * Launcher entry point and the target of the Android share sheet (ACTION_SEND, text/plain).
 * Shared text is handed to the app UI for checking. It is never opened or followed.
 */
class MainActivity : ComponentActivity() {

    private val prefill = mutableStateOf<Prefill?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIntent(intent)
        setContent {
            LinkPehleTheme {
                AppRoot(prefill = prefill.value)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        val payload = ShareIntentParser.parse(
            action = intent?.action,
            mimeType = intent?.type,
            extraText = intent?.getCharSequenceExtra(Intent.EXTRA_TEXT)
        ) ?: return
        // Empty text is passed on too, so the UI can explain it instead of failing silently.
        prefill.value = Prefill(id = System.nanoTime(), text = payload.text)
    }
}
