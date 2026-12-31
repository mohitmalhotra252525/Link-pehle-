package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class InputResolverTest {

    @Test
    fun acceptsHttpsManualLink() {
        val r = InputResolver.resolveManual("https://example.com/a")
        assertTrue(r is Resolution.Links)
        assertEquals(1, (r as Resolution.Links).candidates.size)
    }

    @Test
    fun rejectsUnsupportedSchemes() {
        listOf(
            "javascript:alert(1)",
            "ftp://example.com/file",
            "file:///sdcard/a.txt",
            "intent://scan/#Intent;scheme=zxing;end"
        ).forEach { input ->
            assertTrue("should reject: $input", InputResolver.resolveManual(input) is Resolution.Rejected)
        }
    }

    @Test
    fun rejectsBareDomainWithoutScheme() {
        assertTrue(InputResolver.resolveManual("example.com") is Resolution.Rejected)
    }

    @Test
    fun extractsMultipleLinksFromSharedText() {
        val r = InputResolver.resolveShared("Look https://a.com/x, and https://b.org/y!") as Resolution.Links
        assertEquals(listOf("https://a.com/x", "https://b.org/y"), r.candidates.map { it.url })
    }

    @Test
    fun handlesEmptyShare() {
        assertTrue(InputResolver.resolveShared("   ") is Resolution.Rejected)
        assertTrue(InputResolver.resolveShared("no links here") is Resolution.Rejected)
    }

    @Test
    fun assumesHttpsForWwwInSharedText() {
        val c = (InputResolver.resolveShared("see www.example.in/a") as Resolution.Links).candidates.single()
        assertEquals("https://www.example.in/a", c.url)
        assertTrue(c.schemeAssumed)
    }

    @Test
    fun opensOnlyValidHttpLinks() {
        assertTrue(InputResolver.resolveOpened("https://example.com") is Resolution.Links)
        assertTrue(InputResolver.resolveOpened("javascript:void(0)") is Resolution.Rejected)
    }
}
