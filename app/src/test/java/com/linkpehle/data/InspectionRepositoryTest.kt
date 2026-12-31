package com.linkpehle.data

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.linkpehle.core.Candidate
import com.linkpehle.core.InputResolver
import com.linkpehle.core.Resolution
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Requirement 8: duplicate detection through the real repository, with real SharedPreferences. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class InspectionRepositoryTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private lateinit var repo: InspectionRepository

    @Before
    fun setUp() {
        SessionCache.clear()
        context.getSharedPreferences("link_pehle_history", Context.MODE_PRIVATE).edit().clear().commit()
        context.getSharedPreferences("link_pehle_settings", Context.MODE_PRIVATE).edit().clear().commit()
        repo = InspectionRepository(context)
    }

    private fun check(url: String, force: Boolean = false): InspectionRepository.CheckResult {
        val result = repo.check(Candidate(url, url), InspectionRecord.Source.MANUAL, force)
        assertNotNull(result)
        return result!!
    }

    @Test
    fun firstCheckIsNotADuplicateAndIsSaved() {
        assertNull(check("https://a.com/x").previous)
        assertEquals(1, repo.history().size)
    }

    @Test
    fun repeatedLinkIsDetectedAndNotSavedTwice() {
        check("https://a.com/x")
        assertNotNull(check("https://a.com/x").previous)
        assertEquals(1, repo.history().size)
    }

    @Test
    fun trackingAndCaseVariantsAreDetectedAsDuplicates() {
        check("https://a.com/x")
        assertNotNull(check("https://A.com/x/?utm_source=mail#top").previous)
    }

    @Test
    fun differentLinksAreNotDuplicates() {
        check("https://a.com/x?id=1")
        assertNull(check("https://a.com/x?id=2").previous)
    }

    @Test
    fun forcedCheckStartsAFreshInspection() {
        check("https://a.com/x")
        val fresh = check("https://a.com/x", force = true)
        assertNull(fresh.previous)
        assertEquals(1, repo.history().size) // replaces the existing record, does not add a second one
    }

    @Test
    fun duplicateIsDetectedWithinSessionEvenWhenHistoryIsOff() {
        PrivacySettingsStore(context).historyEnabled = false
        check("https://a.com/x")
        assertNotNull(check("https://a.com/x").previous)
        assertTrue(repo.history().isEmpty())
    }

    @Test
    fun duplicateIsDetectedAfterRestartFromSavedHistory() {
        check("https://a.com/x")
        SessionCache.clear() // simulates a new app process
        assertNotNull(check("https://a.com/x").previous)
    }

    @Test
    fun clearingHistoryResetsDuplicateMemory() {
        check("https://a.com/x")
        repo.clearHistory()
        assertNull(check("https://a.com/x").previous)
    }

    @Test
    fun sharedBatchMarksRepeatedLinkInsideTheBatch() {
        val resolution = InputResolver.resolveShared("see https://a.com/x and https://a.com/x/ and https://b.org") as Resolution.Links
        val results = resolution.candidates.map { repo.check(it, InspectionRecord.Source.SHARED)!! }
        assertEquals(listOf(false, true, false), results.map { it.previous != null })
    }
}
