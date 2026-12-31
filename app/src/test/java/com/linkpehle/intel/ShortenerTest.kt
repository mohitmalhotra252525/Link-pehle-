package com.linkpehle.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Requirement F: shorteners are identified, the destination is UNKNOWN, and they are not called scams. */
class ShortenerTest {

    @Test
    fun knownShortenerIsIdentifiedWithUnknownDestination() {
        val a = UrlIntelligence.analyze("https://bit.ly/abc123")
        assertEquals("bit.ly", a.shortener?.domain)
        assertEquals(DestinationStatus.UNKNOWN, a.shortener?.destinationStatus)
    }

    @Test
    fun shortenerIsOnlyANote() {
        val a = UrlIntelligence.analyze("https://tinyurl.com/x")
        assertTrue(a.signals.any { it.code == SignalCode.SHORTENED_LINK && it.level == SignalLevel.INFO })
        assertFalse(a.signals.any { it.level == SignalLevel.REVIEW })
        assertEquals(OverallAssessment.OBSERVATIONS_ONLY, a.overall)
    }

    @Test
    fun shortenerSubdomainIsStillTheShortener() {
        assertEquals("t.co", UrlIntelligence.analyze("https://www.t.co/abc").shortener?.domain)
    }

    @Test
    fun lookalikeNameIsNotAShortener() {
        assertEquals(null, UrlIntelligence.analyze("https://bit.ly.example.net/x").shortener)
    }

    @Test
    fun checksUnavailableSaysDestinationIsNotExpanded() {
        val a = UrlIntelligence.analyze("https://bit.ly/abc")
        assertTrue(a.checksUnavailable.any { it.contains("Shortened or redirect destinations") || it.contains("redirect") })
        assertTrue(a.signals.single { it.code == SignalCode.SHORTENED_LINK }.evidence.any { it.contains("unknown") })
    }
}
