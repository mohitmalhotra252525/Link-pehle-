package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Requirement 2: invalid URLs and unsupported URL schemes. */
class InvalidUrlTest {

    private fun assertInvalid(input: String) {
        assertTrue("should be invalid: '$input'", UrlValidator.validate(input) is UrlCheck.Invalid)
    }

    @Test
    fun rejectsEmptyAndBlankInput() {
        assertInvalid("")
        assertInvalid("   ")
    }

    @Test
    fun rejectsSchemeOnlyAndHostlessUrls() {
        assertInvalid("http://")
        assertInvalid("https://")
        assertInvalid("https:///path-without-host")
    }

    @Test
    fun rejectsUrlsWithSpaces() {
        assertInvalid("https://exa mple.com")
    }

    @Test
    fun rejectsUnsupportedSchemes() {
        listOf(
            "javascript:alert(document.cookie)",
            "data:text/html;base64,PGgxPg==",
            "file:///storage/emulated/0/a.html",
            "content://com.android.providers.media/x",
            "intent://scan/#Intent;scheme=zxing;end",
            "ftp://example.com/file",
            "tel:+911234567890",
            "mailto:someone@example.com"
        ).forEach { assertInvalid(it) }
    }

    @Test
    fun unsupportedSchemeReasonNamesTheScheme() {
        val reason = (UrlValidator.validate("javascript:void(0)") as UrlCheck.Invalid).reason
        assertTrue(reason.contains("javascript"))
    }

    @Test
    fun rejectsBareDomainWithoutScheme() {
        val reason = (UrlValidator.validate("example.com") as UrlCheck.Invalid).reason
        assertTrue(reason.contains("Add http://"))
    }

    @Test
    fun rejectsOverlongInput() {
        assertInvalid("https://" + "a".repeat(2050))
    }

    @Test
    fun manualEntryOfUnsupportedSchemeIsRejected() {
        assertTrue(InputResolver.resolveManual("ftp://example.com/file") is Resolution.Rejected)
        assertTrue(InputResolver.resolveManual("javascript:alert(1)") is Resolution.Rejected)
        assertEquals(
            "Only http:// and https:// links can be checked. This one uses \"ftp:\".",
            (InputResolver.resolveManual("ftp://example.com/file") as Resolution.Rejected).reason
        )
    }
}
