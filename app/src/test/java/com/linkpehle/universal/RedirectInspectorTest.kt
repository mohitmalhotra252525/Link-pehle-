package com.linkpehle.universal

import com.linkpehle.universal.RedirectInspector.RedirectHop
import com.linkpehle.universal.RedirectInspector.TargetCheck
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class RedirectInspectorTest {

    private fun blocked(url: String) = RedirectInspector.checkTarget(url) is TargetCheck.Blocked
    private fun addr(vararg b: Int) = InetAddress.getByAddress(ByteArray(b.size) { b[it].toByte() })

    @Test
    fun onlyHttpAndHttpsAreAllowed() {
        assertTrue(blocked("ftp://example.com/file"))
        assertTrue(blocked("file:///etc/passwd"))
        assertTrue(blocked("javascript:alert(1)"))
        assertTrue(blocked("intent://example.com/#Intent;end"))
        assertFalse(blocked("https://example.com/"))
        assertFalse(blocked("http://example.com/"))
    }

    @Test
    fun localhostAndInternalNamesAreBlocked() {
        assertTrue(blocked("http://localhost/admin"))
        assertTrue(blocked("http://app.localhost/"))
        assertTrue(blocked("http://metadata.google.internal/computeMetadata/v1/"))
        assertTrue(blocked("http://printer.local/"))
        assertTrue(blocked("http://intranet/")) // single-label host
    }

    @Test
    fun privateAndMetadataIpLiteralsAreBlocked() {
        assertTrue(blocked("http://127.0.0.1/"))
        assertTrue(blocked("http://10.1.2.3/"))
        assertTrue(blocked("http://192.168.1.10/"))
        assertTrue(blocked("http://169.254.169.254/latest/meta-data/"))
        assertTrue(blocked("http://[::1]/"))
        assertFalse(blocked("https://8.8.8.8/"))
    }

    @Test
    fun credentialsAndNonStandardPortsAreBlocked() {
        assertTrue(blocked("https://user:pass@example.com/"))
        assertTrue(blocked("http://example.com:8080/"))
        assertFalse(blocked("https://example.com:443/"))
    }

    @Test
    fun resolvedAddressBlockList() {
        assertTrue(RedirectInspector.isBlockedAddress(addr(127, 0, 0, 1)))
        assertTrue(RedirectInspector.isBlockedAddress(addr(10, 0, 0, 5)))
        assertTrue(RedirectInspector.isBlockedAddress(addr(169, 254, 169, 254)))
        assertTrue(RedirectInspector.isBlockedAddress(addr(100, 64, 1, 1)))   // shared address space
        assertTrue(RedirectInspector.isBlockedAddress(addr(0, 0, 0, 0)))
        assertTrue(RedirectInspector.isBlockedAddress(addr(0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1))) // fd00::1
        assertFalse(RedirectInspector.isBlockedAddress(addr(8, 8, 8, 8)))
        assertFalse(RedirectInspector.isBlockedAddress(addr(100, 128, 0, 1))) // just outside 100.64/10
    }

    @Test
    fun emptyChainIsNotCompleted() {
        val r = RedirectInspector.analyzeChain(emptyList())
        assertFalse(r.completed)
        assertFalse(r.hasConcern)
        assertNotNull(r.reason)
    }

    @Test
    fun crossDomainChainIsCompletedWithConcern() {
        val r = RedirectInspector.analyzeChain(listOf(
            RedirectHop("https://shop-a.example/item", 302, "https://pay-b.example/checkout"),
            RedirectHop("https://pay-b.example/checkout", 200)
        ))
        assertTrue(r.completed)
        assertTrue(r.crossDomain)
        assertEquals(listOf("shop-a.example", "pay-b.example"), r.domains)
        assertEquals("https://pay-b.example/checkout", r.finalUrl)
        assertTrue(r.hasConcern)
    }

    @Test
    fun sameDomainChainHasNoConcern() {
        val r = RedirectInspector.analyzeChain(listOf(
            RedirectHop("https://shop.example/a", 301),
            RedirectHop("https://www.shop.example/b", 200)
        ))
        assertTrue(r.completed)
        assertFalse(r.crossDomain)
        assertFalse(r.hasConcern)
    }

    @Test
    fun loopIsDetected() {
        val r = RedirectInspector.analyzeChain(listOf(
            RedirectHop("https://a.example/x", 302),
            RedirectHop("https://b.example/y", 302),
            RedirectHop("https://a.example/x/", 302)
        ))
        assertTrue(r.loop)
        assertTrue(r.hasConcern)
    }

    @Test
    fun fiveRedirectsAllowedSixNot() {
        fun chain(n: Int) = (0..n).map { RedirectHop("https://site$it.example/", 302) }
        assertFalse(RedirectInspector.analyzeChain(chain(5)).excessive)  // 5 redirects = limit
        assertTrue(RedirectInspector.analyzeChain(chain(6)).excessive)   // 6 redirects = over limit
    }

    @Test
    fun httpsToHttpDowngradeIsDetected() {
        val r = RedirectInspector.analyzeChain(listOf(
            RedirectHop("https://a.example/", 302),
            RedirectHop("http://a.example/login", 200)
        ))
        assertTrue(r.schemeDowngrade)
    }

    @Test
    fun redirectToInternalTargetIsReported() {
        val r = RedirectInspector.analyzeChain(listOf(
            RedirectHop("https://a.example/", 302),
            RedirectHop("http://169.254.169.254/latest/meta-data/", 200)
        ))
        assertNotNull(r.blockedTarget)
        assertTrue(r.hasConcern)
    }
}
