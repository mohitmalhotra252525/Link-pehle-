package com.linkpehle.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Requirement E: IPv4/IPv6 detection, private/loopback/link-local/reserved ranges, obfuscated forms. */
class IpAddressEngineTest {

    private fun analyze(url: String) = UrlIntelligence.analyze(url)
    private fun scopeOf(url: String): IpScope = analyze(url).ipAddress!!.scope

    @Test
    fun privateIpv4RangesAreDetected() {
        assertEquals(IpScope.PRIVATE, scopeOf("http://10.1.2.3/"))
        assertEquals(IpScope.PRIVATE, scopeOf("http://172.16.0.1/"))
        assertEquals(IpScope.PRIVATE, scopeOf("http://172.31.255.255/"))
        assertEquals(IpScope.PRIVATE, scopeOf("http://192.168.1.1/login"))
    }

    @Test
    fun boundariesOutsidePrivateRangesArePublic() {
        assertEquals(IpScope.PUBLIC, scopeOf("https://172.32.0.1/"))
        assertEquals(IpScope.PUBLIC, scopeOf("https://8.8.8.8/"))
    }

    @Test
    fun loopbackLinkLocalAndSharedRangesAreDetected() {
        assertEquals(IpScope.LOOPBACK, scopeOf("http://127.0.0.1:8080/"))
        assertEquals(IpScope.LINK_LOCAL, scopeOf("http://169.254.10.10/"))
        assertEquals(IpScope.SHARED_ADDRESS_SPACE, scopeOf("http://100.64.0.1/"))
    }

    @Test
    fun reservedAndDocumentationRangesAreDetected() {
        assertEquals(IpScope.DOCUMENTATION, scopeOf("https://203.0.113.9/"))
        assertEquals(IpScope.RESERVED, scopeOf("https://255.255.255.255/"))
        assertEquals(IpScope.MULTICAST, scopeOf("https://224.0.0.1/"))
    }

    @Test
    fun ipv6LoopbackLinkLocalUniqueLocalAndPublic() {
        assertEquals(IpScope.LOOPBACK, scopeOf("http://[::1]:8080/"))
        assertEquals(IpScope.LINK_LOCAL, scopeOf("http://[fe80::1]/"))
        assertEquals(IpScope.PRIVATE, scopeOf("http://[fd00::5]/"))
        assertEquals(IpScope.PUBLIC, scopeOf("https://[2606:4700::1111]/"))
        assertEquals(IpScope.UNSPECIFIED, scopeOf("http://[::]/"))
    }

    @Test
    fun ipv4MappedIpv6IsClassifiedByItsIpv4Part() {
        val ip = analyze("http://[::ffff:192.168.0.1]/").ipAddress!!
        assertEquals(IpScope.PRIVATE, ip.scope)
        assertTrue(ip.viaIpv4Mapping)
    }

    @Test
    fun ipv6ZoneIdentifierIsNoted() {
        val a = analyze("http://[fe80::1%25eth0]/")
        assertTrue(a.signals.any { it.code == SignalCode.IPV6_ZONE_ID })
    }

    @Test
    fun publicIpIsOnlyANote_notAReview() {
        val a = analyze("https://8.8.8.8/")
        assertTrue(a.signals.any { it.code == SignalCode.IP_PUBLIC && it.level == SignalLevel.INFO })
        assertEquals(OverallAssessment.OBSERVATIONS_ONLY, a.overall)
    }

    @Test
    fun privateIpIsAReviewSignal() {
        val a = analyze("http://192.168.10.5:8080/pay")
        assertTrue(a.signals.any { it.code == SignalCode.IP_PRIVATE_OR_LOCAL && it.level == SignalLevel.REVIEW })
        assertEquals(8080, a.port)
        assertEquals(OverallAssessment.REVIEW_SIGNALS, a.overall)
    }

    @Test
    fun obfuscatedIpv4FormsAreReadAndFlagged() {
        // 3232235777 == 192.168.1.1, 0xC0A80101 == 192.168.1.1, 0300.0250.0.01 == 192.168.0.1 (octal).
        val decimal = analyze("http://3232235777/")
        assertEquals("192.168.1.1", decimal.ipAddress?.address)
        assertTrue(decimal.signals.any { it.code == SignalCode.IP_OBFUSCATED_FORMAT })

        val hex = analyze("http://0xC0A80101/")
        assertEquals("192.168.1.1", hex.ipAddress?.address)

        val octal = analyze("http://0300.0250.0.01/")
        assertEquals("192.168.0.1", octal.ipAddress?.address)
    }

    @Test
    fun numericHostThatIsNotAnAddressIsInvalid() {
        assertEquals(OverallAssessment.INVALID, analyze("https://999.1.1.1/").overall)
    }

    @Test
    fun domainStartingWithDigitsIsNotAnIp() {
        val a = analyze("https://123.example.com/")
        assertEquals(null, a.ipAddress)
        assertEquals("example.com", a.registrableDomain)
        assertFalse(a.signals.any { it.code == SignalCode.IP_OBFUSCATED_FORMAT })
    }

    @Test
    fun ipLiteralHasNoRegisteredDomain() {
        val a = analyze("https://203.0.113.9/")
        assertEquals(null, a.registrableDomain)
        assertTrue(a.checksUnavailable.any { it.contains("not applicable to IP addresses") })
    }
}
