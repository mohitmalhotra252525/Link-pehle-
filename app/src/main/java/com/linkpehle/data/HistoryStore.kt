package com.linkpehle.data

import android.content.Context
import org.json.JSONArray

/** Local-only history in app-private SharedPreferences. Bounded to [MAX_RECORDS]. */
class HistoryStore(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    @Synchronized
    fun all(): List<InspectionRecord> {
        val raw = prefs.getString(KEY, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { index ->
                InspectionRecord.fromJson(array.getJSONObject(index))
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun find(fingerprint: String): InspectionRecord? =
        all().firstOrNull { it.fingerprint == fingerprint }

    /** Inserts or replaces the record for this fingerprint and moves it to the top. */
    @Synchronized
    fun upsert(record: InspectionRecord) {
        val updated = (listOf(record) + all().filter { it.fingerprint != record.fingerprint })
            .take(MAX_RECORDS)
        val array = JSONArray()
        updated.forEach { array.put(it.toJson()) }
        prefs.edit().putString(KEY, array.toString()).apply()
    }

    @Synchronized
    fun clear() {
        prefs.edit().remove(KEY).apply()
    }

    companion object {
        private const val PREFS = "link_pehle_history"
        private const val KEY = "records"
        const val MAX_RECORDS = 200
    }
}
