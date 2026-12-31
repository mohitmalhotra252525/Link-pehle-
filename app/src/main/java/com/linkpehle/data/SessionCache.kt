package com.linkpehle.data

/**
 * In-memory record of links checked during this app process. Lets duplicate detection
 * work even when history saving is turned off. Cleared when the process ends.
 */
object SessionCache {

    private const val MAX_ENTRIES = 500
    private val records = LinkedHashMap<String, InspectionRecord>()

    @Synchronized
    fun get(fingerprint: String): InspectionRecord? = records[fingerprint]

    @Synchronized
    fun put(record: InspectionRecord) {
        records[record.fingerprint] = record
        if (records.size > MAX_ENTRIES) {
            records.remove(records.keys.first())
        }
    }

    @Synchronized
    fun clear() {
        records.clear()
    }
}
