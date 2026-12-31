package com.linkpehle.universal

import com.linkpehle.intel.IpScope
import com.linkpehle.intel.UrlIntelligence
import java.net.InetAddress
import java.util.Locale

/**
 * Layer D: redirect safety rules and chain analysis.
 *
 * This object does NOT fetch anything. It validates targets and analyses a chain that a separate,
 * isolated fetcher has already recorded. Without such a fetcher, no redirect check is reported as done.
 */
object RedirectInspector {
    const val MAX_REDIRECTS = 5

    data class RedirectHop(val url: String, val statusCode: Int?, val location: String? = null)

    sealed class TargetCheck {
        object Allowed : TargetCheck()
        data class Blocked(val reason: String) : TargetCheck()
    }

    data class RedirectReport(
        /** True only when a real recorded chain was analysed. */
        val completed: Boolean,
        val reason: String?,
        val hopCount: Int,
        val finalUrl: String?,
        val domains: List<String>,
        val crossDomain: Boolean,
        val loop: Boolean,
        val excessive: Boolean,
        val schemeDowngrade: Boolean,
        val blockedTarget: String?
    ) {
        val hasConcern: Boolean
            get() = completed && (crossDomain || loop || excessive || schemeDowngrade || blockedTarget != null)
    }

    /** Checks one URL before it may be requested. Pure string and IP-literal rules. */
    fun checkTarget(url: String): TargetCheck {
        val trimmed = url.trim()
        val lower = trimmed.lowercase(Locale.ROOT)
        if (!(lower.startsWith("https://") || lower.startsWith("http://"))) {
            return TargetCheck.Blocked("only http and https are allowed")
        }
        val a = UrlIntelligence.analyze(trimmed)
        val host = a.hostname ?: return TargetCheck.Blocked("no host name")
        if (a.credentialsPresent) return TargetCheck.Blocked("URL contains login details")
        val port = a.port
        if (port != null && port != 80 && port != 443) return TargetCheck.Blocked("non-standard port $port")
        val ip = a.ipAddress
        if (ip != null) {
            return if (ip.scope == IpScope.PUBLIC) TargetCheck.Allowed
            else TargetCheck.Blocked("${ip.scope.name.lowercase(Locale.ROOT)} IP address ${ip.address}")
        }
        if (isInternalName(host)) return TargetCheck.Blocked("internal host name")
        return TargetCheck.Allowed
    }

    fun isInternalName(host: String): Boolean {
        val h = host.lowercase(Locale.ROOT).trimEnd('.')
        return h == "localhost" || h.endsWith(".localhost") ||
            h == "metadata" || h.endsWith(".internal") || h.endsWith(".local") ||
            !h.contains('.')
    }

    /**
     * Address-level block list. Intended for use AFTER DNS resolution in the isolated fetcher,
     * so every resolved address is checked (protection against DNS rebinding to private ranges).
     */
    fun isBlockedAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) return true
        val b = addr.address
        if (b.size == 4) {
            val o0 = b[0].toInt() and 0xFF
            val o1 = b[1].toInt() and 0xFF
            if (o0 == 100 && (o1 and 0xC0) == 64) return true // 100.64.0.0/10 shared address space
            if (o0 == 169 && o1 == 254) return true           // includes cloud metadata 169.254.169.254
        }
        if (b.size == 16 && (b[0].toInt() and 0xFE) == 0xFC) return true // fc00::/7 unique local
        return false
    }

    /** Analyses a chain that was really recorded by a fetcher. An empty chain is NOT completed. */
    fun analyzeChain(hops: List<RedirectHop>): RedirectReport {
        if (hops.isEmpty()) {
            return RedirectReport(
                completed = false,
                reason = "no redirect chain was recorded (live inspection is not enabled)",
                hopCount = 0, finalUrl = null, domains = emptyList(), crossDomain = false,
                loop = false, excessive = false, schemeDowngrade = false, blockedTarget = null
            )
        }
        val urls = hops.map { it.url.trim() }
        val domains = urls.map { u ->
            val a = UrlIntelligence.analyze(u)
            a.registrableDomain ?: a.hostname ?: "?"
        }
        val distinctDomains = domains.distinct()
        val loop = urls.map { normalise(it) }.let { it.size != it.distinct().size }
        val excessive = hops.size - 1 > MAX_REDIRECTS
        val downgrade = urls.zipWithNext().any { (a, b) ->
            a.lowercase(Locale.ROOT).startsWith("https://") && b.lowercase(Locale.ROOT).startsWith("http://")
        }
        val blocked = urls.firstNotNullOfOrNull { u ->
            (checkTarget(u) as? TargetCheck.Blocked)?.let { "$u (${it.reason})" }
        }
        return RedirectReport(
            completed = true,
            reason = null,
            hopCount = hops.size,
            finalUrl = urls.last(),
            domains = distinctDomains,
            crossDomain = distinctDomains.size > 1,
            loop = loop,
            excessive = excessive,
            schemeDowngrade = downgrade,
            blockedTarget = blocked
        )
    }

    private fun normalise(u: String): String = u.trim().trimEnd('/').lowercase(Locale.ROOT)
}
