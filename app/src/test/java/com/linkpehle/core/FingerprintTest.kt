package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Requirement 8 (fingerprint part): duplicate URL fingerprint detection. */
class FingerprintTest {

    @Test
    fun normalizesSchemeHostPortFragmentAndTracking() {
        assertEquals(
            "https://example.com/a?b=1",
            Fingerprint.normalize("HTTPS://Example.com:443/a/?utm_source=x&b=1#frag")
        )
    }

    @Test
    fun trailingSlashIsIgnored() {
        assertEquals(Fingerprint.of("https://a.com/x/"), Fingerprint.of("https://A.com/x"))
    }

    @Test
    fun defaultPortIsIgnored() {
        assertEquals(Fingerprint.of("https://a.com:443/x"), Fingerprint.of("https://a.com/x"))
        assertEquals(Fingerprint.of("http://a.com:80/x"), Fingerprint.of("http://a.com/x"))
    }

    @Test
    fun fragmentIsIgnored() {
        assertEquals(Fingerprint.of("https://a.com/x#one"), Fingerprint.of("https://a.com/x#two"))
    }

    @Test
    fun knownTrackingParametersAreIgnored() {
        assertEquals(
            Fingerprint.of("https://a.com/x"),
            Fingerprint.of("https://a.com/x?utm_medium=email&fbclid=zz&gclid=1")
        )
    }

    @Test
    fun differentPathsGetDifferentFingerprints() {
        assertNotEquals(Fingerprint.of("https://a.com/x"), Fingerprint.of("https://a.com/y"))
    }

    @Test
    fun differentMeaningfulQueryValuesGetDifferentFingerprints() {
        assertNotEquals(Fingerprint.of("https://a.com/x?id=1"), Fingerprint.of("https://a.com/x?id=2"))
    }

    @Test
    fun queryOrderIsKeptSoPagesAreNotMerged() {
        assertNotEquals(Fingerprint.of("https://a.com/x?b=2&a=1"), Fingerprint.of("https://a.com/x?a=1&b=2"))
    }

    @Test
    fun schemeIsPartOfIdentity() {
        assertNotEquals(Fingerprint.of("http://a.com/x"), Fingerprint.of("https://a.com/x"))
    }

    @Test
    fun fingerprintIsSha256Hex() {
        assertEquals(64, Fingerprint.of("https://a.com/x")!!.length)
    }

    @Test
    fun nonHttpLinksHaveNoFingerprint() {
        assertNull(Fingerprint.normalize("ftp://a.com"))
        assertNull(Fingerprint.of("javascript:alert(1)"))
    }
}
