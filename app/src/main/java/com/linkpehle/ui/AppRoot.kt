package com.linkpehle.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier

/** Text handed to the app by the Android share sheet. [id] changes on every new share. */
data class Prefill(val id: Long, val text: String)

/** Upper bound for text typed or shared into the app. */
const val MAX_INPUT_CHARS = 10_000

enum class Screen(val title: String) {
    HOME("Link Pehle"),
    MANUAL("Manual inspection"),
    NOTIFICATIONS("Notification setup"),
    PERMISSIONS("Permission status"),
    HISTORY("Scan history"),
    PRIVACY("Privacy settings")
}

/** Top-level navigation. A simple state-based router keeps Phase 0 dependency-light. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppRoot(prefill: Prefill?) {
    var screen by remember { mutableStateOf(Screen.HOME) }

    // A shared message always opens the manual inspection screen, which checks it.
    LaunchedEffect(prefill?.id) {
        if (prefill != null) screen = Screen.MANUAL
    }

    BackHandler(enabled = screen != Screen.HOME) { screen = Screen.HOME }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(screen.title) },
                navigationIcon = {
                    if (screen != Screen.HOME) {
                        TextButton(onClick = { screen = Screen.HOME }) { Text("Back") }
                    }
                }
            )
        }
    ) { padding ->
        Box(modifier = Modifier.fillMaxSize().padding(padding)) {
            when (screen) {
                Screen.HOME -> HomeScreen(onNavigate = { screen = it })
                Screen.MANUAL -> ManualInspectionScreen(prefill = prefill)
                Screen.NOTIFICATIONS -> NotificationSetupScreen()
                Screen.PERMISSIONS -> PermissionStatusScreen()
                Screen.HISTORY -> HistoryScreen()
                Screen.PRIVACY -> PrivacyScreen()
            }
        }
    }
}
