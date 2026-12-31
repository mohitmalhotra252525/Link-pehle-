package com.linkpehle.intel

import java.util.Locale

/**
 * Parses and classifies IP-address hosts. Pure arithmetic: NO DNS lookups and no sockets.
 * A parsed address is only classified (public / private / loopback / ...), never judged malicious.
 */
internal object IpAddresses {

    /** Parsed IPv4 as an unsigned 32-bit value in a Long. */
    data class V4(val value: Long, val dotted: String)

    /** Strict dotted-decimal IPv4: exactly four decimal parts 0-255, no leading zeros. */
    fun parseStrictIpv4(text: String): V4? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        var value = 0L
        for (part in parts) {
            if (part.isEmpty() || part.length > 3 || !part.all { it in '0'..'9' }) return null
            if (part.length > 1 && part.startsWith("0")) return null
            val n = part.toInt()
            if (n > 255) return null
            value = (value shl 8) or n.toLong()
        }
        return V4(value, dotted(value))
    }

    /**
     * inet_aton-style IPv4 (what browsers accept): 1 to 4 parts, each decimal, octal (leading 0),
     * or hex (0x). Used only to explain obfuscated hosts such as "0x7f.1" or "3232235777".
     */
    fun parseInetAtonIpv4(text: String): V4? {
        val parts = text.split('.')
        if (parts.isEmpty() || parts.size > 4) return null
        val numbers = parts.map { part -> parseNumberPart(part) ?: return null }
        for (i in 0 until numbers.size - 1) {
            if (numbers[i] > 255) return null
        }
        val lastBits = 8 * (5 - numbers.size)
        if (numbers.last() >= (1L shl lastBits)) return null
        var value = numbers.last()
        for (i in 0 until numbers.size - 1) {
            value = value or (numbers[i] shl (8 * (3 - i)))
        }
        return V4(value, dotted(value))
    }

    /** True when every dot-separated label looks like a number (decimal, octal, or hex). */
    fun looksNumeric(host: String): Boolean {
        val parts = host.split('.')
        return parts.isNotEmpty() && parts.size <= 4 && parts.all { parseNumberPart(it) != null }
    }

    private fun parseNumberPart(part: String): Long? {
        if (part.isEmpty()) return null
        return try {
            when {
                part.startsWith("0x", ignoreCase = true) -> {
                    val digits = part.substring(2)
                    if (digits.isEmpty()) 0L else digits.toLong(16).takeIf { digits.all { it.isLetterOrDigit() } }
                }
                part.length > 1 && part.startsWith("0") -> part.toLong(8)
                part.all { it in '0'..'9' } -> part.toLong()
                else -> null
            }
        } catch (e: NumberFormatException) {
            null
        }
    }

    /** Parses an IPv6 literal (without brackets or zone id). Returns eight 16-bit groups, or null. */
    fun parseIpv6(text: String): IntArray? {
        if (text.isEmpty() || !text.contains(':')) return null
        var working = text
        var embeddedV4: V4? = null
        if (working.contains('.')) {
            val lastColon = working.lastIndexOf(':')
            if (lastColon < 0) return null
            embeddedV4 = parseStrictIpv4(working.substring(lastColon + 1)) ?: return null
            working = working.substring(0, lastColon + 1) + "0:0"
        }
        if (working.indexOf("::") != working.lastIndexOf("::")) return null

        val groups: List<String>
        val compressAt = working.indexOf("::")
        if (compressAt >= 0) {
            val head = working.substring(0, compressAt).let { if (it.isEmpty()) emptyList() else it.split(':') }
            val tail = working.substring(compressAt + 2).let { if (it.isEmpty()) emptyList() else it.split(':') }
            val missing = 8 - head.size - tail.size
            if (missing < 1) return null
            groups = head + List(missing) { "0" } + tail
        } else {
            groups = working.split(':')
        }
        if (groups.size != 8) return null

        val out = IntArray(8)
        for (i in groups.indices) {
            val g = groups[i]
            if (g.isEmpty() || g.length > 4 || !g.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) return null
            out[i] = g.toInt(16)
        }
        if (embeddedV4 != null) {
            out[6] = (embeddedV4.value shr 16).toInt()
            out[7] = (embeddedV4.value and 0xFFFF).toInt()
        }
        return out
    }

    /** Classifies an IPv4 value by its well-known reserved ranges. */
    fun classifyV4(value: Long): Pair<IpScope, String> {
        fun inRange(base: String, prefix: Int): Boolean {
            val b = parseStrictIpv4(base)!!.value
            val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
            return (value and mask) == (b and mask)
        }
        return when {
            value == 0xFFFFFFFFL -> IpScope.RESERVED to "255.255.255.255 (broadcast)"
            inRange("0.0.0.0", 8) -> IpScope.RESERVED to "0.0.0.0/8 (this-network range)"
            inRange("10.0.0.0", 8) -> IpScope.PRIVATE to "10.0.0.0/8 (private)"
            inRange("100.64.0.0", 10) -> IpScope.SHARED_ADDRESS_SPACE to "100.64.0.0/10 (carrier-grade NAT)"
            inRange("127.0.0.0", 8) -> IpScope.LOOPBACK to "127.0.0.0/8 (loopback)"
            inRange("169.254.0.0", 16) -> IpScope.LINK_LOCAL to "169.254.0.0/16 (link-local)"
            inRange("172.16.0.0", 12) -> IpScope.PRIVATE to "172.16.0.0/12 (private)"
            inRange("192.0.0.0", 24) -> IpScope.RESERVED to "192.0.0.0/24 (IETF protocol assignments)"
            inRange("192.0.2.0", 24) || inRange("198.51.100.0", 24) || inRange("203.0.113.0", 24) ->
                IpScope.DOCUMENTATION to "documentation range (RFC 5737)"
            inRange("192.168.0.0", 16) -> IpScope.PRIVATE to "192.168.0.0/16 (private)"
            inRange("198.18.0.0", 15) -> IpScope.BENCHMARKING to "198.18.0.0/15 (benchmarking)"
            inRange("224.0.0.0", 4) -> IpScope.MULTICAST to "224.0.0.0/4 (multicast)"
            inRange("240.0.0.0", 4) -> IpScope.RESERVED to "240.0.0.0/4 (reserved)"
            else -> IpScope.PUBLIC to "public address space"
        }
    }

    /** Classifies IPv6 groups. IPv4-mapped addresses are classified by their IPv4 part. */
    fun classifyV6(g: IntArray): Pair<IpScope, String> {
        val allZeroPrefix = g.take(5).all { it == 0 }
        if (g.all { it == 0 }) return IpScope.UNSPECIFIED to "::/128 (unspecified)"
        if (g.take(7).all { it == 0 } && g[7] == 1) return IpScope.LOOPBACK to "::1/128 (loopback)"
        if (allZeroPrefix && g[5] == 0xFFFF) {
            val v4 = (g[6].toLong() shl 16) or g[7].toLong()
            return classifyV4(v4).let { (scope, note) -> scope to "IPv4-mapped: $note" }
        }
        if ((g[0] and 0xFFC0) == 0xFE80) return IpScope.LINK_LOCAL to "fe80::/10 (link-local)"
        if ((g[0] and 0xFE00) == 0xFC00) return IpScope.PRIVATE to "fc00::/7 (unique local, private)"
        if ((g[0] and 0xFF00) == 0xFF00) return IpScope.MULTICAST to "ff00::/8 (multicast)"
        if (g[0] == 0x2001 && g[1] == 0x0DB8) return IpScope.DOCUMENTATION to "2001:db8::/32 (documentation)"
        if ((g[0] and 0xE000) == 0x2000) return IpScope.PUBLIC to "2000::/3 (global unicast)"
        return IpScope.RESERVED to "outside the global unicast range"
    }

    /** Text form of an IPv6 address (eight groups, lowercase). Not RFC 5952 compressed; that is not needed here. */
    fun formatV6(g: IntArray): String = g.joinToString(":") { "%x".format(Locale.ROOT, it) }

    private fun dotted(value: Long): String =
        listOf(24, 16, 8, 0).joinToString(".") { ((value shr it) and 0xFF).toString() }
}
