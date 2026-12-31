package com.linkpehle.data

import android.content.Context
import com.linkpehle.core.Candidate
import com.linkpehle.core.Fingerprint
import com.linkpehle.core.LinkAnalyzer
import com.linkpehle.core.LinkReport
import com.linkpehle.intel.identity.CompanyIdentity
import com.linkpehle.intel.identity.IdentityReport
import com.linkpehle.intel.identity.ProductionRegistry
import java.time.LocalDate

/**
 * Single entry point for checking a link. Every source (manual, share, notification,
 * opened link) goes through here so duplicate handling is identical everywhere.
 */
class InspectionRepository(context: Context) {

    private val settings = PrivacySettingsStore(context)
    private val store = HistoryStore(context)

    /**
     * [previous] is non-null when this link was already checked and [force] was false.
     * The report is still computed locally so the screen can show it.
     */
    data class CheckResult(
        val candidate: Candidate,
        val fingerprint: String,
        val report: LinkReport,
        val previous: InspectionRecord?
    ) {
        /** Phase 1 analysis (null only if the engine could not run). */
        val analysis: com.linkpehle.intel.UrlAnalysis? get() = report.analysis

        /**
         * Phase 2 company identity, computed locally from the Phase 1 analysis. Kept in memory only;
         * it is not stored in history.
         */
        val identity: IdentityReport? by lazy {
            analysis?.let { CompanyIdentity.evaluate(it, ProductionRegistry.data, LocalDate.now()) }
        }

        /**
         * Universal analysis (Phase 2.1) with no threat provider, no redirect chain and no page content.
         * Those checks are reported as unavailable, not as clean. Kept in memory only.
         */
        val universal: com.linkpehle.universal.UniversalReport? by lazy {
            analysis?.let { com.linkpehle.universal.UniversalAnalyzer.analyzeAnalysis(it) }
        }
    }

    /** Returns null only if the link cannot be normalised (should not happen after validation). */
    fun check(candidate: Candidate, source: InspectionRecord.Source, force: Boolean = false): CheckResult? {
        val fingerprint = Fingerprint.of(candidate.url) ?: return null
        val previous = if (force) null else (SessionCache.get(fingerprint) ?: store.find(fingerprint))
        val report = LinkAnalyzer.analyze(candidate.url)

        if (previous != null) {
            return CheckResult(candidate, fingerprint, report, previous)
        }

        val record = InspectionRecord(
            fingerprint = fingerprint,
            // Stored with sensitive parameter values and credentials masked.
            url = report.analysis?.displayUrl ?: candidate.url,
            host = report.host,
            verdict = report.verdict,
            source = source,
            checkedAtMillis = System.currentTimeMillis()
        )
        SessionCache.put(record)
        if (settings.historyEnabled) store.upsert(record)
        return CheckResult(candidate, fingerprint, report, previous = null)
    }

    fun history(): List<InspectionRecord> = store.all()

    fun clearHistory() {
        store.clear()
        SessionCache.clear()
    }
}
