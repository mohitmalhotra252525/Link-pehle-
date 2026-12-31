package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Requirement 5 (multiple URLs in shared text) and requirement 10 (share intent handling, pure part). */
class ShareMultipleUrlsTest {

    @Test
    fun extractsAllValidLinksFromAMessyShare() {
        val text = "Hi! Check https://a.com/x, then www.b.org/y. Also http://c.net/z?q=1) " +
            "and ftp://bad.example and https://a.com/x"
        val urls = (InputResolver.resolveShared(text) as Resolution.Links).candidates.map { it.url }
        assertEquals(listOf("https://a.com/x", "https://www.b.org/y", "http://c.net/z?q=1"), urls)
    }

    @Test
    fun keepsOriginalTextAndAssumedSchemeForWww() {
        val candidates = (InputResolver.resolveShared("see www.b.org/y") as Resolution.Links).candidates
        assertEquals("www.b.org/y", candidates.single().original)
        assertTrue(candidates.single().schemeAssumed)
    }

    @Test
    fun sharedTextWithOnlyUnsupportedLinksIsRejected() {
        assertTrue(InputResolver.resolveShared("open javascript:alert(1) or ftp://x.com") is Resolution.Rejected)
    }

    @Test
    fun repeatedLinksWithDifferentTrackingAreKeptForRepositoryDedup() {
        // Extraction only removes exact string repeats. Tracking-equivalent links are detected
        // later by the fingerprint in InspectionRepository.
        val text = "https://a.com/x?utm_source=mail and https://a.com/x"
        assertEquals(2, (InputResolver.resolveShared(text) as Resolution.Links).candidates.size)
    }

    @Test
    fun shareParserAcceptsPlainTextSend() {
        val payload = ShareIntentParser.parse("android.intent.action.SEND", "text/plain", "hello https://a.com")
        assertEquals("hello https://a.com", payload?.text)
        assertEquals(false, payload?.truncated)
    }

    @Test
    fun shareParserIgnoresOtherActionsAndTypes() {
        assertNull(ShareIntentParser.parse("android.intent.action.VIEW", "text/plain", "https://a.com"))
        assertNull(ShareIntentParser.parse("android.intent.action.SEND", "image/png", null))
        assertNull(ShareIntentParser.parse("android.intent.action.SEND", null, "https://a.com"))
    }

    @Test
    fun shareParserHandlesMissingTextGracefully() {
        val payload = ShareIntentParser.parse("android.intent.action.SEND", "text/plain", null)
        assertEquals("", payload?.text)
        assertTrue(InputResolver.resolveShared(payload!!.text) is Resolution.Rejected)
    }

    @Test
    fun shareParserCapsOversizedText() {
        val big = "a".repeat(ShareIntentParser.MAX_CHARS + 500)
        val payload = ShareIntentParser.parse("android.intent.action.SEND", "text/plain", big)!!
        assertEquals(ShareIntentParser.MAX_CHARS, payload.text.length)
        assertTrue(payload.truncated)
    }
}
