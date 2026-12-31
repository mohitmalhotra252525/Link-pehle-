package com.linkpehle.intel

import java.net.IDN
import java.util.Locale

/**
 * URL Intelligence Engine (Phase 1).
 *
 * Analyses ONE link using only its text and bundled rules. It never:
 *  - makes a network request, resolves DNS, or contacts the site,
 *  - executes scripts, downloads files, or opens the link,
 *  - follows redirects or expands shortened links,
 *  - decides that a link is safe or malicious.
 *
 * Every signal names the evidence it is based on. The rules are documented in
 * docs/URL_INTELLIGENCE_RULES.md and each rule has tests in app/src/test/.../intel/.
 */
object UrlIntelligence {

    /** Version of these rules. Bump when a rule changes, so stored results can be told apart. */
    const val ENGINE_VERSION = "phase1.0"

    /** Escapes above this count are noted as "heavy percent-encoding". Common in non-English search terms. */
    private const val HEAVY_ESCAPE_THRESHOLD = 25
    private const val LONG_VALUE_THRESHOLD = 300
    private const val LONG_QUERY_THRESHOLD = 1000
    private const val MANY_PARAMETERS_THRESHOLD = 25
    private const val DEEP_SUBDOMAIN_THRESHOLD = 4

    private val bundledPsl: PublicSuffixList? by lazy {
        try {
            PublicSuffixList.loadBundled()
        } catch (e: Exception) {
            null
        }
    }

    /** Analyses [raw] with the bundled Public Suffix List (or [psl] when given, e.g. in tests). */
    fun analyze(raw: String, psl: PublicSuffixList? = bundledPsl): UrlAnalysis {
        val original = raw.trim()
        if (original.isEmpty()) {
            return emptyResult(OverallAssessment.INVALID, "Paste a link first.", original, psl)
        }
        return when (val parsed = UrlParser.parse(original)) {
            is UrlParser.Result.NotALink -> emptyResult(OverallAssessment.NOT_A_LINK, parsed.reason, original, psl)
            is UrlParser.Result.Invalid -> emptyResult(OverallAssessment.INVALID, parsed.reason, original, psl)
            is UrlParser.Result.Unsupported -> {
                val signal = Signal(
                    code = SignalCode.UNSUPPORTED_SCHEME,
                    category = SignalCategory.PROTOCOL,
                    level = SignalLevel.REVIEW,
                    title = "Not a normal web address",
                    explanation = "Uses the \"${parsed.scheme}:\" scheme. Such links can open apps or run actions on " +
                        "your phone instead of a web page. This app does not follow them.",
                    evidence = listOf("scheme: ${parsed.scheme}:")
                )
                emptyResult(OverallAssessment.UNSUPPORTED_SCHEME, null, original, psl, listOf(signal))
            }
            is UrlParser.Result.Ok -> analyzeParsed(original, parsed.url, psl)
        }
    }

    private fun analyzeParsed(original: String, p: UrlParser.ParsedUrl, psl: PublicSuffixList?): UrlAnalysis {
        val signals = mutableListOf<Signal>()
        val unavailable = mutableListOf(
            "Live contents of the website (the site is never contacted in Phase 1)",
            "DNS records and domain registration age (no network checks in Phase 1)",
            "TLS certificate details (no network checks in Phase 1)",
            "Reputation and threat databases (not available in Phase 1)",
            "Shortened or redirect destinations (not expanded or visited in Phase 1)",
            "Company or brand ownership (planned for Phase 2; not checked)"
        )
        val completed = mutableListOf(
            "Link format, scheme (http/https only), and port",
            "Credentials before '@' (values never shown)",
            "Hostname format, invalid characters, and empty parts",
            "IPv4 and IPv6 address ranges, including obfuscated IPv4 forms",
            "Punycode, internationalised names, mixed scripts, and look-alike letters (partial list)",
            "Invisible and unusual characters",
            "Percent-encoding and nested encoding (decoded only for inspection, never followed)",
            "Query parameter names, sensitive names, and redirect-style parameters (values never shown)",
            "Brand-name placement against ${Registries.brandOfficialDomains.size} brands (partial registry)",
            "URL-shortener registry (${Registries.shortenerDomains.size} domains)"
        )

        val defaultPort = if (p.scheme == "http") 80 else 443
        if (p.scheme == "http") {
            signals += Signal(
                SignalCode.NOT_ENCRYPTED, SignalCategory.PROTOCOL, SignalLevel.REVIEW,
                title = "Connection is not encrypted (http://)",
                explanation = "Anyone on the same network may be able to see or change what the page shows. " +
                    "This is a fact about the link, not proof that the site is unsafe.",
                evidence = listOf("scheme: http")
            )
        }

        if (p.hasCredentials) {
            val evidence = mutableListOf<String>()
            if (p.username != null) evidence += "a username before '@' (value hidden)"
            if (p.hasPassword) evidence += "a password-like part after ':' (value hidden)"
            evidence += "the website name after '@' is: ${p.hostRaw}"
            signals += Signal(
                SignalCode.CREDENTIALS_IN_URL, SignalCategory.CREDENTIALS, SignalLevel.REVIEW,
                title = "Username or password written inside the link",
                explanation = "The address that counts is the part after '@'. Hidden usernames are sometimes used to " +
                    "disguise where a link really goes. Such values are hidden in this report.",
                evidence = evidence
            )
        }

        if (p.backslashInAuthority) {
            signals += Signal(
                SignalCode.BACKSLASH_SEPARATOR, SignalCategory.HOST_FORMAT, SignalLevel.REVIEW,
                title = "Backslash used where a slash belongs",
                explanation = "Browsers may read a backslash as a slash, so the website name can look different from " +
                    "what the link appears to say.",
                evidence = listOf("a backslash ends the website name")
            )
        }

        if (p.port != null && p.port != defaultPort) {
            signals += Signal(
                SignalCode.NON_STANDARD_PORT, SignalCategory.PORT, SignalLevel.INFO,
                title = "Unusual port number",
                explanation = "Ordinary websites use the standard port. An unusual port is not wrong on its own.",
                evidence = listOf("port ${p.port}")
            )
        }

        // ---- Hostname: raw checks before any normalisation ----
        val hostRaw = p.hostRaw
        val hostInvisible = TextChecks.describeInvisible(hostRaw)
        if (hostInvisible.isNotEmpty()) {
            signals += Signal(
                SignalCode.INVISIBLE_IN_HOST, SignalCategory.CHARACTERS, SignalLevel.REVIEW,
                title = "Hidden or unusual character in the website name",
                explanation = "Invisible characters can make two addresses look the same while pointing to different places.",
                evidence = hostInvisible
            )
        }
        if (hostRaw.codePoints().toArray().any { TextChecks.isUnusualDot(it) }) {
            signals += Signal(
                SignalCode.UNUSUAL_DOT_CHARACTER, SignalCategory.HOST_FORMAT, SignalLevel.REVIEW,
                title = "Unusual dot character in the website name",
                explanation = "Some dot-like characters are read as a normal '.' separator by browsers, which can hide the real domain.",
                evidence = listOf("dot-like character(s) in the website name")
            )
        }
        val hostHasPercent = hostRaw.contains('%')
        if (hostHasPercent) {
            signals += Signal(
                SignalCode.HOST_PERCENT_ENCODED, SignalCategory.HOST_FORMAT, SignalLevel.REVIEW,
                title = "Website name is percent-encoded",
                explanation = "Normal domain names do not use %-encoding. The domain analysis is skipped for this link " +
                    "and its encoded name is not decoded or trusted.",
                evidence = listOf("website name contains '%'")
            )
        }

        // Stripped and compatibility-normalised host, used for analysis only.
        val stripped = TextChecks.stripInvisible(hostRaw)
        val normalizedCompat = TextChecks.nfkc(stripped)
        if (normalizedCompat != stripped) {
            signals += Signal(
                SignalCode.FULLWIDTH_OR_COMPATIBILITY_CHARACTERS, SignalCategory.CHARACTERS, SignalLevel.REVIEW,
                title = "Wide or stylised letters in the website name",
                explanation = "Some letters are alternative forms of ordinary letters. They are converted to standard " +
                    "letters for analysis, but the difference is worth noticing.",
                evidence = listOf("converted: \"$stripped\" -> \"$normalizedCompat\"")
            )
        }
        val cleanHost = normalizedCompat
            .replace('\u3002', '.').replace('\uFF0E', '.').replace('\uFF61', '.')
            .lowercase(Locale.ROOT)
            .trimEnd('.')

        // ---- Host type: IP literal or domain name ----
        var ipClass: IpClassification? = null
        var asciiHost: String? = null
        var unicodeHost: String? = null
        var hostnameForAnalysis: String? = null

        if (p.bracketedHost) {
            val zoneAt = cleanHost.indexOf('%')
            val ipText = if (zoneAt >= 0) cleanHost.substring(0, zoneAt) else cleanHost
            if (zoneAt >= 0) {
                signals += Signal(
                    SignalCode.IPV6_ZONE_ID, SignalCategory.IP_ADDRESS, SignalLevel.INFO,
                    title = "IPv6 address includes a zone identifier",
                    explanation = "A zone identifier (the part after %) selects a local network interface. It is noted only.",
                    evidence = listOf("zone: ${cleanHost.substring(zoneAt + 1)}")
                )
            }
            val groups = IpAddresses.parseIpv6(ipText)
                ?: return emptyResult(OverallAssessment.INVALID, "This is not a valid IPv6 address.", original, psl)
            val (scope, note) = IpAddresses.classifyV6(groups)
            ipClass = IpClassification(
                IpVersion.V6, IpAddresses.formatV6(groups), scope, note,
                viaIpv4Mapping = note.startsWith("IPv4-mapped")
            )
            hostnameForAnalysis = ipText
        } else if (!hostHasPercent) {
            val strict = IpAddresses.parseStrictIpv4(cleanHost)
            if (strict != null) {
                val (scope, note) = IpAddresses.classifyV4(strict.value)
                ipClass = IpClassification(IpVersion.V4, strict.dotted, scope, note)
                hostnameForAnalysis = cleanHost
            } else if (IpAddresses.looksNumeric(cleanHost)) {
                val obfuscated = IpAddresses.parseInetAtonIpv4(cleanHost)
                    ?: return emptyResult(OverallAssessment.INVALID, "This is not a valid IP address or domain name.", original, psl)
                val (scope, note) = IpAddresses.classifyV4(obfuscated.value)
                ipClass = IpClassification(IpVersion.V4, obfuscated.dotted, scope, note)
                hostnameForAnalysis = cleanHost
                signals += Signal(
                    SignalCode.IP_OBFUSCATED_FORMAT, SignalCategory.IP_ADDRESS, SignalLevel.REVIEW,
                    title = "IP address written in an unusual numeric form",
                    explanation = "Browsers read forms like 0x7f.1 or 3232235777 as an IP address. The standard form is " +
                        "${obfuscated.dotted}.",
                    evidence = listOf("written as: $cleanHost", "read as: ${obfuscated.dotted}")
                )
            } else {
                val validation = validateDomainName(cleanHost)
                if (validation != null) {
                    return emptyResult(OverallAssessment.INVALID, validation, original, psl)
                }
                asciiHost = if (cleanHost.any { it.code > 127 }) {
                    try {
                        IDN.toASCII(cleanHost, IDN.ALLOW_UNASSIGNED).lowercase(Locale.ROOT)
                    } catch (e: IllegalArgumentException) {
                        return emptyResult(
                            OverallAssessment.INVALID,
                            "The website name contains characters that cannot be read as a domain name.",
                            original, psl
                        )
                    }
                } else {
                    cleanHost
                }
                hostnameForAnalysis = asciiHost
            }
        }

        if (ipClass != null) {
            signals += ipSignal(ipClass)
        }

        // ---- Domain structure (domain names only) ----
        var registrable: String? = null
        var publicSuffix: String? = null
        var subdomains: List<String> = emptyList()
        val domainHost = if (ipClass == null && !hostHasPercent) asciiHost else null

        if (domainHost != null) {
            val labels = domainHost.split('.')
            unicodeHost = safeToUnicode(domainHost)
            val unicodeLabels = (unicodeHost ?: domainHost).split('.')

            // International and look-alike checks on the domain.
            if (unicodeHost != domainHost) {
                signals += Signal(
                    SignalCode.NON_ASCII_DOMAIN, SignalCategory.INTERNATIONAL_DOMAIN, SignalLevel.INFO,
                    title = "Internationalised domain name",
                    explanation = "The domain uses characters outside basic English letters. This is common and not a " +
                        "warning by itself, but the spelling is worth checking.",
                    evidence = listOf("shown as: $unicodeHost")
                )
            }
            val punycodeLabels = labels.filter { it.startsWith("xn--") }
            if (punycodeLabels.isNotEmpty()) {
                signals += Signal(
                    SignalCode.PUNYCODE_DOMAIN, SignalCategory.INTERNATIONAL_DOMAIN, SignalLevel.INFO,
                    title = "Encoded internationalised name (xn--)",
                    explanation = "The name is stored in an encoded form (punycode). Its readable form is shown in the report.",
                    evidence = punycodeLabels
                )
                val undecodable = punycodeLabels.filter { safeToUnicode(it) == it }
                if (undecodable.isNotEmpty()) {
                    signals += Signal(
                        SignalCode.PUNYCODE_UNDECODABLE, SignalCategory.INTERNATIONAL_DOMAIN, SignalLevel.REVIEW,
                        title = "Encoded name could not be read",
                        explanation = "The encoded part could not be turned back into readable text, so it cannot be compared with normal spellings.",
                        evidence = undecodable
                    )
                }
            }
            scriptAndLookalikeChecks(unicodeLabels, signals)

            // Public Suffix List: the registrable domain.
            if (psl != null) {
                val lookup = psl.lookup(domainHost)
                publicSuffix = lookup.publicSuffix
                registrable = lookup.registrableDomain
                if (registrable != null) {
                    val count = labels.size - registrable.split('.').size
                    subdomains = labels.take(count)
                }
            } else {
                unavailable += "Registrable domain (Public Suffix List is not loaded)"
            }

            if (registrable != null) {
                val subLabels = subdomains
                val subCount = subLabels.size

                // Public-suffix look-alike: e.g. "irctc.co.in.example.com" has "co.in" right before example.com.
                if (psl != null) {
                    var found: String? = null
                    for (i in 0 until subCount) {
                        val tail = subLabels.subList(i, subCount).joinToString(".")
                        if (subCount - i >= 2 && psl.isKnownSuffix(tail)) {
                            found = tail
                            break
                        }
                    }
                    if (found != null) {
                        signals += Signal(
                            SignalCode.PUBLIC_SUFFIX_LOOKALIKE, SignalCategory.STRUCTURE, SignalLevel.REVIEW,
                            title = "Domain ending written in the middle of the name",
                            explanation = "Only the part just before the public ending is the registered domain. Here \"$found\" " +
                                "sits in front of \"$registrable\", so the owner is $registrable. Names written before it do not change that.",
                            evidence = listOf("registered domain: $registrable", "name in front of it: $found")
                        )
                    }
                }

                // Subdomain observations (neutral).
                val loginWords = subLabels.filter { label ->
                    label in Registries.loginRelatedWords || label.split('-').any { it in Registries.loginRelatedWords }
                }
                if (loginWords.isNotEmpty()) {
                    signals += Signal(
                        SignalCode.LOGIN_RELATED_SUBDOMAIN, SignalCategory.STRUCTURE, SignalLevel.INFO,
                        title = "Login-related subdomain",
                        explanation = "The hostname contains a login-related word. Real sites use these words too. This is only a note.",
                        evidence = listOf("detected subdomain: ${loginWords.joinToString()}")
                    )
                }
                if (subCount >= DEEP_SUBDOMAIN_THRESHOLD) {
                    signals += Signal(
                        SignalCode.DEEP_SUBDOMAINS, SignalCategory.STRUCTURE, SignalLevel.INFO,
                        title = "Many subdomain levels",
                        explanation = "The name has $subCount levels before the registered domain. Common for large services; noted only.",
                        evidence = listOf("subdomain levels: $subCount")
                    )
                }
                val registrableLabel = registrable.substringBefore('.')
                if (registrableLabel.count { it == '-' } >= 4) {
                    signals += Signal(
                        SignalCode.MANY_HYPHENS, SignalCategory.STRUCTURE, SignalLevel.INFO,
                        title = "Many hyphens in the domain name",
                        explanation = "Many hyphens are common in legitimate names as well. Noted only.",
                        evidence = listOf("registered domain: $registrable")
                    )
                }

                val suffixLabelCount = publicSuffix?.split('.')?.size ?: 1
                brandChecks(unicodeLabels, labels, suffixLabelCount, registrable, signals)
            }

            // Shortener registry (by registered domain, or the whole host when no list is loaded).
            val shortenerKey = registrable ?: domainHost
            if (shortenerKey in Registries.shortenerDomains || domainHost in Registries.shortenerDomains) {
                signals += Signal(
                    SignalCode.SHORTENED_LINK, SignalCategory.SHORTENER, SignalLevel.INFO,
                    title = "Shortened link",
                    explanation = "A link shortener hides the real destination. The destination is UNKNOWN here because " +
                        "this app does not expand links. Many shorteners are legitimate; this is not a warning.",
                    evidence = listOf("shortener: $shortenerKey", "real destination: unknown (not expanded)")
                )
            }
        } else if (ipClass != null) {
            unavailable += "Registered domain and subdomain check (not applicable to IP addresses)"
        }

        if (domainHost == null && ipClass == null) {
            unavailable += "Registered domain check (the website name could not be analysed)"
        }

        // ---- Invisible characters in the rest of the link ----
        val pathText = p.path
        val queryText = p.query.orEmpty()
        val fragmentText = p.fragment.orEmpty()
        val urlInvisible = TextChecks.describeInvisible(pathText + "?" + queryText + "#" + fragmentText)
            .filterNot { it in TextChecks.describeInvisible(hostRaw) }
        if (urlInvisible.isNotEmpty()) {
            signals += Signal(
                SignalCode.INVISIBLE_IN_URL, SignalCategory.CHARACTERS, SignalLevel.INFO,
                title = "Hidden characters in the path or parameters",
                explanation = "Invisible characters were found after the website name. They are removed for analysis only.",
                evidence = urlInvisible
            )
        }

        // ---- Encoding and nested encoding (decoded for inspection only) ----
        encodingChecks(pathText, queryText, fragmentText, hostnameForAnalysis.orEmpty(), signals)

        // ---- Query parameters ----
        val redirectTargets = queryChecks(queryText, hostnameForAnalysis.orEmpty(), registrable, psl, signals)

        // ---- Normalised, display forms ----
        val normalizedUrl = if (asciiHost != null || ipClass != null) {
            val hostForUrl = when {
                p.bracketedHost -> "[${hostnameForAnalysis.orEmpty()}]"
                else -> hostnameForAnalysis.orEmpty()
            }
            val portPart = if (p.port != null && p.port != defaultPort) ":${p.port}" else ""
            val normPath = TextChecks.stripInvisible(pathText).replace('\\', '/').ifEmpty { "/" }
            val normQuery = if (p.query != null) "?" + maskParameters(TextChecks.stripInvisible(queryText)) else ""
            "${p.scheme}://$hostForUrl$portPart$normPath$normQuery"
        } else {
            null
        }

        val overall = when {
            signals.any { it.level == SignalLevel.REVIEW } -> OverallAssessment.REVIEW_SIGNALS
            signals.isNotEmpty() -> OverallAssessment.OBSERVATIONS_ONLY
            else -> OverallAssessment.NO_LOCAL_SIGNALS
        }

        val displayHost = if (p.bracketedHost) "[$hostRaw]" else hostRaw
        val displayUrl = buildString {
            append(p.scheme).append("://")
            if (p.hasCredentials) append("[credentials hidden]@")
            append(displayHost)
            if (p.port != null) append(":").append(p.port)
            append(pathText)
            if (p.query != null) append("?").append(maskParameters(queryText))
            if (p.fragment != null) append("#").append(maskParameters(fragmentText))
        }

        return UrlAnalysis(
            overall = overall,
            invalidReason = null,
            originalUrl = original,
            displayUrl = displayUrl,
            normalizedUrl = normalizedUrl,
            protocol = p.scheme,
            hostname = hostnameForAnalysis ?: asciiHost,
            hostnameUnicode = unicodeHost?.takeIf { it != asciiHost },
            registrableDomain = registrable,
            publicSuffix = publicSuffix,
            subdomains = subdomains,
            ipAddress = ipClass,
            port = p.port,
            credentialsPresent = p.hasCredentials,
            shortener = signals.firstOrNull { it.code == SignalCode.SHORTENED_LINK }?.let {
                ShortenerInfo(registrable ?: asciiHost.orEmpty())
            },
            redirectTargetHosts = redirectTargets,
            signals = signals.sortedBy { if (it.level == SignalLevel.REVIEW) 0 else 1 },
            checksCompleted = completed,
            checksUnavailable = unavailable.distinct(),
            pslVersion = psl?.version
        )
    }

    /** Registrable domain of an ASCII host using the Public Suffix List, or null if it cannot be determined. */
    fun registrableDomain(asciiHost: String, psl: PublicSuffixList? = bundledPsl): String? =
        psl?.lookup(asciiHost.lowercase(Locale.ROOT).trimEnd('.'))?.registrableDomain

    /** Returns a reason if [host] is not a plausible domain name, or null if it is. */
    private fun validateDomainName(host: String): String? {
        if (host.isEmpty()) return "Could not find a website name in this link."
        if (host.length > 253) return "The website name is longer than 253 characters."
        val labels = host.split('.')
        if (labels.any { it.isEmpty() }) {
            return "The website name has an empty part (for example '..' or a dot at the start)."
        }
        for (label in labels) {
            if (label.length > 63) return "A part of the website name is longer than 63 characters."
            if (label.startsWith('-') || label.endsWith('-')) return "A part of the website name starts or ends with '-'."
            val bad = label.firstOrNull { !(it.isLetterOrDigit() || it == '-' || it == '_' || it.code > 127) }
            if (bad != null) {
                return "The website name contains a character that is not allowed in names: '$bad'."
            }
        }
        return null
    }

    private fun ipSignal(ip: IpClassification): Signal = when (ip.scope) {
        IpScope.PRIVATE, IpScope.LOOPBACK, IpScope.LINK_LOCAL -> Signal(
            SignalCode.IP_PRIVATE_OR_LOCAL, SignalCategory.IP_ADDRESS, SignalLevel.REVIEW,
            title = "Private or local network address",
            explanation = "Addresses like this are normally reachable only inside a home, office, or on the phone itself. " +
                "Check where this link came from before opening it.",
            evidence = listOf("address: ${ip.address}", "range: ${ip.rangeNote}")
        )
        IpScope.PUBLIC -> Signal(
            SignalCode.IP_PUBLIC, SignalCategory.IP_ADDRESS, SignalLevel.INFO,
            title = "Public IP address instead of a domain name",
            explanation = "Many ordinary websites use names, so a raw address is harder to recognise. This is a note, not a warning.",
            evidence = listOf("address: ${ip.address}")
        )
        else -> Signal(
            SignalCode.IP_RESERVED, SignalCategory.IP_ADDRESS, SignalLevel.INFO,
            title = "IP address in a reserved range",
            explanation = "The address is in a range set aside for special use (for example testing or multicast). Noted only.",
            evidence = listOf("address: ${ip.address}", "range: ${ip.rangeNote}")
        )
    }

    private fun safeToUnicode(ascii: String): String =
        try {
            IDN.toUnicode(ascii, IDN.ALLOW_UNASSIGNED)
        } catch (e: IllegalArgumentException) {
            ascii
        }

    private fun scriptAndLookalikeChecks(unicodeLabels: List<String>, signals: MutableList<Signal>) {
        val mixed = mutableListOf<String>()
        val lookalikes = mutableListOf<String>()
        for (label in unicodeLabels) {
            val scripts = TextChecks.scriptsOf(label)
            if (scripts.size > 1) {
                mixed += "\"$label\" mixes ${scripts.joinToString(" and ") { it.name.lowercase(Locale.ROOT).replace('_', ' ') }}"
            }
            val mappedChars = label.codePoints().toArray().filter { Registries.confusableToLatin.containsKey(it) }
            if (mappedChars.isNotEmpty()) {
                val skeleton = TextChecks.skeleton(label)
                if (skeleton.all { it.code < 128 } && skeleton != label) {
                    val names = mappedChars.joinToString { TextChecks.codePointLabel(it) }
                    lookalikes += "\"$label\" looks like \"$skeleton\" (uses $names)"
                }
            }
        }
        if (mixed.isNotEmpty()) {
            signals += Signal(
                SignalCode.MIXED_SCRIPT_LABEL, SignalCategory.INTERNATIONAL_DOMAIN, SignalLevel.REVIEW,
                title = "Letters from different writing systems in one word",
                explanation = "A single word that mixes alphabets is a common trick for look-alike names. Check the spelling carefully.",
                evidence = mixed
            )
        }
        if (lookalikes.isNotEmpty()) {
            signals += Signal(
                SignalCode.CONFUSABLE_CHARACTERS, SignalCategory.CHARACTERS, SignalLevel.REVIEW,
                title = "Letters that look like English letters",
                explanation = "Some characters from other alphabets look almost identical to English letters. " +
                    "The name may be spelled to look like another name.",
                evidence = lookalikes
            )
        }
    }

    /**
     * Brand names: a brand word in the website name is only an observation. It does not prove ownership.
     * A signal is raised only when the registered domain is NOT one of the brand's known official domains.
     */
    private fun brandChecks(
        unicodeLabels: List<String>,
        asciiLabels: List<String>,
        suffixCount: Int,
        registrable: String,
        signals: MutableList<Signal>
    ) {
        val nameLabels = unicodeLabels.dropLast(suffixCount.coerceAtMost(unicodeLabels.size))
        // Index of the registered domain's first label; labels from here on belong to the registered domain.
        val registrableLabelStart = maxOf(0, asciiLabels.size - suffixCount - 1)

        for ((brand, officials) in Registries.brandOfficialDomains) {
            var where: String? = null
            var viaDigits = false
            for ((index, label) in nameLabels.withIndex()) {
                val tokens = TextChecks.skeleton(label).split('-').filter { it.isNotEmpty() }
                if (tokens.any { it == brand }) {
                    where = if (index >= registrableLabelStart) "in the registered domain name" else "in the subdomain part"
                    break
                }
                val folded = tokens.map { foldDigits(it) }
                if (folded.any { it == brand }) {
                    where = if (index >= registrableLabelStart) "in the registered domain name" else "in the subdomain part"
                    viaDigits = true
                    break
                }
            }
            if (where == null) continue
            if (registrable in officials) continue

            signals += Signal(
                SignalCode.BRAND_OUTSIDE_OFFICIAL, SignalCategory.BRAND, SignalLevel.REVIEW,
                title = "Brand name in the link, but not an official domain",
                explanation = "The name \"$brand\" appears $where, but the registered domain is \"$registrable\". " +
                    "This app knows only ${officials.joinToString()} as official domains for $brand. " +
                    "A brand name in a link does not show who owns the site. Confirm through the official app or by typing the address you already know.",
                evidence = buildList {
                    add("brand word: $brand")
                    add("registered domain: $registrable")
                    if (viaDigits) add("digits are used in place of letters in the name")
                    add("known official domains: ${officials.joinToString()}")
                }
            )
        }
    }

    private fun foldDigits(token: String): String = token.map {
        when (it) {
            '0' -> 'o'
            '1' -> 'l'
            else -> it
        }
    }.joinToString("")

    /** Encoding checks. Hidden content is decoded only to inspect it. It is never followed or trusted. */
    private fun encodingChecks(
        path: String,
        query: String,
        fragment: String,
        hostForComparison: String,
        signals: MutableList<Signal>
    ) {
        val source = path + (if (query.isNotEmpty()) "?$query" else "") + (if (fragment.isNotEmpty()) "#$fragment" else "")
        val escapes = TextChecks.percentEscapeCount(source)
        if (escapes >= HEAVY_ESCAPE_THRESHOLD) {
            signals += Signal(
                SignalCode.PERCENT_ENCODING_HEAVY, SignalCategory.ENCODING, SignalLevel.INFO,
                title = "Many percent-encoded characters",
                explanation = "Encoded characters are common in search terms and non-English text. This is only a note.",
                evidence = listOf("percent-encoded sequences: $escapes")
            )
        }

        // Decode up to three times, counting only layers that actually change the text.
        val layers = mutableListOf<String>()
        var current = source
        for (depth in 1..3) {
            val next = TextChecks.percentDecodeOnce(current)
            if (next == current) break
            layers += next
            current = next
        }
        if (layers.size >= 2) {
            signals += Signal(
                SignalCode.NESTED_ENCODING, SignalCategory.ENCODING, SignalLevel.INFO,
                title = "Text encoded more than once",
                explanation = "The link is encoded in layers. Some software does this legitimately; the layers are not followed.",
                evidence = listOf("encoding layers: ${layers.size}")
            )
        }

        // A web address hidden inside the path (decoded) is a review signal.
        val pathLayers = mutableListOf<String>()
        var pathCurrent = path
        for (depth in 1..3) {
            val next = TextChecks.percentDecodeOnce(pathCurrent)
            if (next == pathCurrent) break
            pathLayers += next
            pathCurrent = next
        }
        val hiddenHosts = pathLayers.flatMap { hostsInText(it) }
            .filter { it != hostForComparison }
            .distinct()
        if (hiddenHosts.isNotEmpty()) {
            signals += Signal(
                SignalCode.ENCODED_URL_INSIDE_LINK, SignalCategory.ENCODING, SignalLevel.REVIEW,
                title = "Hidden web address inside the path",
                explanation = "The path contains an encoded web address that points somewhere else. It is not followed here.",
                evidence = hiddenHosts.map { "address inside the path points to: $it" }
            )
        }
    }

    private val webAddressInText = Regex("""(?i)https?://([^\s/?#&"'<>]+)""")

    /** Host parts of web addresses written inside [text]. Userinfo and ports are removed. */
    private fun hostsInText(text: String): List<String> =
        webAddressInText.findAll(text).mapNotNull { match ->
            match.groupValues[1].substringAfterLast('@').substringBefore(':').lowercase(Locale.ROOT).takeIf { it.contains('.') }
        }.toList()

    /**
     * Query checks. Values are never copied into signals. Only names, lengths, and target hosts are reported.
     * Returns the hosts that redirect-style parameters point to (they are not visited).
     */
    private fun queryChecks(
        query: String,
        hostForComparison: String,
        registrable: String?,
        psl: PublicSuffixList?,
        signals: MutableList<Signal>
    ): List<String> {
        if (query.isEmpty()) return emptyList()
        if (query.length > LONG_QUERY_THRESHOLD) {
            signals += Signal(
                SignalCode.LONG_QUERY, SignalCategory.QUERY, SignalLevel.INFO,
                title = "Very long query string",
                explanation = "The link carries a lot of data. Noted only.",
                evidence = listOf("query length: ${query.length} characters")
            )
        }
        val segments = query.split('&').filter { it.isNotEmpty() }
        if (segments.size > MANY_PARAMETERS_THRESHOLD) {
            signals += Signal(
                SignalCode.MANY_PARAMETERS, SignalCategory.QUERY, SignalLevel.INFO,
                title = "Many query parameters",
                explanation = "The link has many parameters. Common for tracking and search pages; noted only.",
                evidence = listOf("parameters: ${segments.size}")
            )
        }
        val pairs = segments.map { segment ->
            val key = segment.substringBefore('=')
            val value = if (segment.contains('=')) segment.substringAfter('=') else ""
            key to value
        }

        val sensitive = pairs.filter { isSensitiveName(it.first) }
        if (sensitive.isNotEmpty()) {
            signals += Signal(
                SignalCode.SENSITIVE_PARAMETER, SignalCategory.QUERY, SignalLevel.REVIEW,
                title = "Parameter named like a password, code, or token",
                explanation = "Links should not carry passwords, one-time codes, or tokens. The values are hidden here and are not stored.",
                evidence = sensitive.map { (key, value) -> "parameter \"$key\" (value hidden, ${value.length} characters)" }
            )
        }

        val longValues = pairs.filter { it.second.length > LONG_VALUE_THRESHOLD }
        if (longValues.isNotEmpty()) {
            signals += Signal(
                SignalCode.LONG_PARAMETER_VALUE, SignalCategory.QUERY, SignalLevel.INFO,
                title = "Very long parameter value",
                explanation = "A parameter holds an unusually long value. Noted only; the value is not shown.",
                evidence = longValues.map { (key, value) -> "parameter \"$key\" has ${value.length} characters" }
            )
        }

        val targets = mutableListOf<String>()
        for ((key, value) in pairs) {
            val name = normalizeName(key)
            val decoded = TextChecks.percentDecodeOnce(value)
            val isRedirectName = name in Registries.redirectParameterNames
            val target = urlLikeHost(decoded)
            if (target != null) {
                targets += target
                val targetRegistrable = psl?.let { list ->
                    try {
                        list.lookup(target).registrableDomain
                    } catch (e: Exception) {
                        null
                    }
                } ?: target
                if (isRedirectName) {
                    val crossSite = targetRegistrable != registrable
                    signals += Signal(
                        SignalCode.REDIRECT_PARAMETER_URL,
                        SignalCategory.QUERY,
                        if (crossSite) SignalLevel.REVIEW else SignalLevel.INFO,
                        title = if (crossSite) "Redirect parameter sends to another website" else "Redirect parameter points within the same site",
                        explanation = if (crossSite) {
                            "The parameter \"$key\" names another website. Login and sharing flows do this legitimately, but it can also " +
                                "send people through a page they did not expect. The destination is not visited here."
                        } else {
                            "The parameter \"$key\" points to another page on the same registered domain. Noted only."
                        },
                        evidence = listOf("parameter: $key", "target host: $target")
                    )
                } else {
                    signals += Signal(
                        SignalCode.ENCODED_URL_INSIDE_LINK, SignalCategory.ENCODING, SignalLevel.INFO,
                        title = "Web address inside a parameter",
                        explanation = "The parameter \"$key\" contains a web address. It is not followed. Noted only.",
                        evidence = listOf("parameter: $key", "target host: $target")
                    )
                }
            } else if (isRedirectName && name in Registries.strongRedirectNames && value.isNotEmpty()) {
                signals += Signal(
                    SignalCode.REDIRECT_PARAMETER_NAME, SignalCategory.QUERY, SignalLevel.INFO,
                    title = "Redirect-style parameter name",
                    explanation = "The parameter \"$key\" is often used to send people to another page. The value does not look like a web address here. Noted only.",
                    evidence = listOf("parameter: $key")
                )
            }
        }
        return targets.distinct()
    }

    private fun urlLikeHost(value: String): String? {
        val v = value.trim()
        val afterScheme = when {
            v.startsWith("https://", ignoreCase = true) -> v.substring(8)
            v.startsWith("http://", ignoreCase = true) -> v.substring(7)
            v.startsWith("//") -> v.substring(2)
            v.startsWith("www.", ignoreCase = true) -> v
            else -> return null
        }
        val authority = afterScheme.takeWhile { it != '/' && it != '?' && it != '#' && it != '\\' }
        val hostPort = authority.substringAfterLast('@')
        val host = if (hostPort.startsWith("[")) {
            hostPort.substringAfter('[').substringBefore(']')
        } else {
            hostPort.substringBefore(':')
        }.lowercase(Locale.ROOT).trimEnd('.')
        return host.takeIf { it.contains('.') && it.length <= 253 }
    }

    private fun normalizeName(key: String): String =
        key.lowercase(Locale.ROOT).filter { it.isLetterOrDigit() }

    private fun isSensitiveName(key: String): Boolean {
        val name = normalizeName(key)
        if (name.isEmpty()) return false
        return name in Registries.sensitiveExactNames || Registries.sensitiveNameFragments.any { name.contains(it) }
    }

    /** Masks values of sensitive parameters, for display and storage. Names are kept. */
    private fun maskParameters(text: String): String =
        text.split('&').joinToString("&") { segment ->
            if (segment.contains('=')) {
                val key = segment.substringBefore('=')
                if (isSensitiveName(key)) "$key=[hidden]" else segment
            } else {
                segment
            }
        }

    private fun emptyResult(
        overall: OverallAssessment,
        reason: String?,
        original: String,
        psl: PublicSuffixList?,
        signals: List<Signal> = emptyList()
    ): UrlAnalysis = UrlAnalysis(
        overall = overall,
        invalidReason = reason,
        originalUrl = original,
        displayUrl = original,
        normalizedUrl = null,
        protocol = null,
        hostname = null,
        hostnameUnicode = null,
        registrableDomain = null,
        publicSuffix = null,
        subdomains = emptyList(),
        ipAddress = null,
        port = null,
        credentialsPresent = false,
        shortener = null,
        redirectTargetHosts = emptyList(),
        signals = signals,
        checksCompleted = listOf("Link format and scheme (http/https only)"),
        checksUnavailable = listOf(
            "Website contents, DNS, certificates, reputation, and ownership (no link was analysed)"
        ),
        pslVersion = psl?.version
    )
}
