package com.linkpehle.data

import com.linkpehle.core.Verdict
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * In-memory feed of results from notification checks. Holds URLs and verdicts only,
 * never the notification text. Cleared when the app process ends.
 */
object NotificationFeed {

    private const val MAX_ITEMS = 100

    data class Item(val url: String, val verdict: Verdict, val packageName: String, val atMillis: Long)

    /** Counts of what the listener could actually read in this app process. */
    data class Stats(
        val seen: Int = 0,
        val readable: Int = 0,
        val hiddenOrEmpty: Int = 0,
        val notificationsWithNewLinks: Int = 0
    )

    private val _items = MutableStateFlow<List<Item>>(emptyList())
    val items: StateFlow<List<Item>> = _items.asStateFlow()

    private val _stats = MutableStateFlow(Stats())
    val stats: StateFlow<Stats> = _stats.asStateFlow()

    fun onNotificationSeen(readable: Boolean) {
        _stats.update { s ->
            s.copy(
                seen = s.seen + 1,
                readable = s.readable + (if (readable) 1 else 0),
                hiddenOrEmpty = s.hiddenOrEmpty + (if (readable) 0 else 1)
            )
        }
    }

    fun addNewLinks(newItems: List<Item>) {
        if (newItems.isEmpty()) return
        _items.update { current -> (newItems + current).take(MAX_ITEMS) }
        _stats.update { it.copy(notificationsWithNewLinks = it.notificationsWithNewLinks + 1) }
    }

    fun clear() {
        _items.value = emptyList()
        _stats.value = Stats()
    }
}
