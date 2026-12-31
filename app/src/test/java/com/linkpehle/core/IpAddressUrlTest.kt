package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Requirement 4: IP-address-based URLs. */
class IpAddressUrlTest {

    private fun hasIpFinding(url: String) =
        LinkAnalyzer.analyze(url).findings.any { it.code == FindingCode.IP_ADDRESS_HOST }

    @Test
    fun privateIpv4WithHttpIsFlaggedTwice() {
        val report = LinkAnalyzer.analyze("http://192.168.1.1/login")
        assertEquals("192.168.1.1", report.host)
        assertTrue(hasIpFinding("http://192.168.1.1/login"))
        assertTrue(report.findings.any { it.code == FindingCode.NOT_ENCRYPTED })
        assertEquals(Verdict.REVIEW_BEFORE_OPENING, report.verdict)
    }

    @Test
    fun publicIpv4IsNoteNotReview() {
        // Phase 1 rule (E): a public IP is noted as unusual but is NOT a warning by itself.
        val report = LinkAnalyzer.analyze("https://8.8.8.8/")
        assertTrue(report.findings.any { it.code == FindingCode.IP_ADDRESS_HOST && it.severity == Severity.INFO })
        assertEquals(Verdict.NO_LOCAL_WARNING_SIGNS, report.verdict)
    }

    @Test
    fun ipWithUnusualPortIsFlaggedAndPortIsNoted() {
        val report = LinkAnalyzer.analyze("http://10.0.0.5:8080/pay")
        assertTrue(report.findings.any { it.code == FindingCode.IP_ADDRESS_HOST })
        assertTrue(report.findings.any { it.code == FindingCode.NON_STANDARD_PORT })
    }

    @Test
    fun ipv6LiteralIsFlagged() {
        val report = LinkAnalyzer.analyze("https://[2001:db8::1]/path")
        assertTrue(report.findings.any { it.code == FindingCode.IP_ADDRESS_HOST })
        assertEquals("2001:db8::1", report.host)
    }

    @Test
    fun numericLookingDomainIsNotTreatedAsIp() {
        assertFalse(hasIpFinding("https://123.example.com/"))
    }

    @Test
    fun domainNameWithoutIpIsNotFlagged() {
        assertFalse(hasIpFinding("https://example.com/"))
    }
}
