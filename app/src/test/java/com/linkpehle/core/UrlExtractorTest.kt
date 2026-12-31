package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Test

class UrlExtractorTest {

    @Test
    fun findsHttpAndHttpsLinksInText() {
        val text = "Pay here https://example.com/pay and also http://test.org/x."
        assertEquals(
            listOf("https://example.com/pay", "http://test.org/x"),
            UrlExtractor.extract(text)
        )
    }

    @Test
    fun findsWwwLinks() {
        assertEquals(listOf("www.example.in/a?b=c"), UrlExtractor.extract("see www.example.in/a?b=c"))
    }

    @Test
    fun trimsTrailingPunctuationButKeepsBalancedParens() {
        assertEquals(
            listOf("https://en.wikipedia.org/wiki/Foo_(bar)"),
            UrlExtractor.extract("(https://en.wikipedia.org/wiki/Foo_(bar)).")
        )
    }

    @Test
    fun deduplicatesAndIgnoresPlainWords() {
        val text = "no links here, just words. https://a.com https://a.com"
        assertEquals(listOf("https://a.com"), UrlExtractor.extract(text))
    }

    @Test
    fun bareDomainsAreNotExtractedInPhase0() {
        assertEquals(emptyList<String>(), UrlExtractor.extract("visit example.com or open report.pdf"))
    }
}
