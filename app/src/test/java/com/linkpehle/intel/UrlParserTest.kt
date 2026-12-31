package com.linkpehle.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Requirement A: safe parsing, scheme rules, malformed and oversized input. */
class UrlParserTest {

    private fun ok(input: String): UrlParser.ParsedUrl {
        val result = UrlParser.parse(input)
        if (result is UrlParser.Result.Ok) return result.url
        fail("expected Ok for '$input': $result")
        throw IllegalStateException("unreachable")
    }

    @Test
    fun httpAndHttpsAreAccepted() {
        assertEquals("https", ok("https://example.com/a").scheme)
        assertEquals("http", ok("HTTP://Example.COM/a").scheme)
    }

    @Test
    fun otherSchemesAreUnsupported() {
        for (input in listOf("ftp://example.com/x", "javascript:alert(1)", "intent://scan/#Intent;end", "file:///etc/passwd", "market://details?id=x")) {
            assertTrue("should be unsupported: $input", UrlParser.parse(input) is UrlParser.Result.Unsupported)
        }
    }

    @Test
    fun textWithoutSchemeIsNotALink() {
        assertTrue(UrlParser.parse("example.com") is UrlParser.Result.NotALink)
        assertTrue(UrlParser.parse("hello there") is UrlParser.Result.NotALink)
    }

    @Test
    fun malformedHttpUrlsAreInvalid() {
        for (input in listOf("https:example.com", "https://", "https:///path", "https://[::1/x", "https://example.com:99999", "https://example.com:port")) {
            assertTrue("should be invalid: $input", UrlParser.parse(input) is UrlParser.Result.Invalid)
        }
    }

    @Test
    fun controlCharactersAreRejected() {
        assertTrue(UrlParser.parse("https://example.com/\u0001x") is UrlParser.Result.Invalid)
        assertTrue(UrlParser.parse("https://example.com/\u007F") is UrlParser.Result.Invalid)
    }

    @Test
    fun oversizedInputIsRejectedBeforeParsing() {
        val long = "https://example.com/" + "a".repeat(UrlParser.MAX_URL_LENGTH)
        assertTrue(UrlParser.parse(long) is UrlParser.Result.Invalid)
    }

    @Test
    fun credentialsAreSplitAndPasswordIsNotKept() {
        val parsed = ok("https://alice:s3cret@bank.example.in/login")
        assertEquals("alice", parsed.username)
        assertTrue(parsed.hasPassword)
        assertEquals("bank.example.in", parsed.hostRaw)
        assertFalse(parsed.toString().contains("s3cret"))
    }

    @Test
    fun lastAtSignSeparatesUserinfoFromHost() {
        assertEquals("evil.example.net", ok("https://www.paypal.com@evil.example.net/login").hostRaw)
    }

    @Test
    fun portsAndIpv6Brackets() {
        assertEquals(8443, ok("https://example.com:8443/a").port)
        val v6 = ok("https://[2001:db8::1]:444/x")
        assertTrue(v6.bracketedHost)
        assertEquals("2001:db8::1", v6.hostRaw)
        assertEquals(444, v6.port)
    }

    @Test
    fun queryFragmentAndPathAreSeparated() {
        val parsed = ok("https://a.com/p/q?x=1&y=2#frag")
        assertEquals("/p/q", parsed.path)
        assertEquals("x=1&y=2", parsed.query)
        assertEquals("frag", parsed.fragment)
    }

    @Test
    fun backslashEndsTheAuthorityAndIsReported() {
        val parsed = ok("https://example.com\\@evil.net/x")
        assertTrue(parsed.backslashInAuthority)
        assertEquals("example.com", parsed.hostRaw)
    }

    @Test
    fun fuzzedInputNeverThrows() {
        val alphabet = "https://:/?#@[]%.\\ abcxyz0189-_\u200B\u202E\uFF0E\u3002\u0430\u00e9"
        val random = kotlin.random.Random(12345)
        repeat(3000) {
            val length = random.nextInt(0, 120)
            val text = buildString { repeat(length) { append(alphabet[random.nextInt(alphabet.length)]) } }
            try {
                UrlIntelligence.analyze(text)
            } catch (e: Throwable) {
                fail("analysis threw for input '${text.replace("\u0000", "\\0")}': $e")
            }
        }
    }
}
