package com.linkpehle.data

import com.linkpehle.core.Verdict
import org.json.JSONObject

/**
 * One saved check. Stores the link address and the local verdict only.
 * Message text (from share or notifications) is never stored.
 */
data class InspectionRecord(
    val fingerprint: String,
    val url: String,
    val host: String?,
    val verdict: Verdict,
    val source: Source,
    val checkedAtMillis: Long
) {
    enum class Source(val label: String) {
        MANUAL("Manual"),
        SHARED("Shared"),
        NOTIFICATION("Notification"),
        OPENED_LINK("Opened link")
    }

    fun toJson(): JSONObject = JSONObject()
        .put("fp", fingerprint)
        .put("url", url)
        .put("host", host ?: "")
        .put("verdict", verdict.name)
        .put("source", source.name)
        .put("at", checkedAtMillis)

    companion object {
        fun fromJson(json: JSONObject): InspectionRecord? = try {
            InspectionRecord(
                fingerprint = json.getString("fp"),
                url = json.getString("url"),
                host = json.optString("host").ifEmpty { null },
                verdict = Verdict.valueOf(json.getString("verdict")),
                source = Source.valueOf(json.getString("source")),
                checkedAtMillis = json.getLong("at")
            )
        } catch (e: Exception) {
            null
        }
    }
}
