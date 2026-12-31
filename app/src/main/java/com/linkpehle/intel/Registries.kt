package com.linkpehle.intel

/**
 * Maintainable rule registries. Each list is a starting point and must be reviewed before release.
 * They are data, not verdicts: an entry here only triggers a neutral observation or a review prompt.
 * See docs/URL_INTELLIGENCE_RULES.md for the rules that use them.
 */
object Registries {

    /**
     * Known URL-shortening services, by registrable domain. Destinations behind these are UNKNOWN
     * until a future safe redirect-inspection phase. Shorteners are often legitimate.
     */
    val shortenerDomains: Set<String> = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly",
        "buff.ly", "shorturl.at", "rebrand.ly", "tiny.cc", "v.gd", "lnkd.in", "han.gl",
        "t.ly", "bl.ink", "short.io", "clck.ru", "s.id"
    )

    /**
     * Brand token -> official registrable domains used by the brand check.
     * Union of the static Phase 1 starting list and the domains of companies that are currently VERIFIED
     * in the Phase 2 official registry (identity/official_registry.txt). The registry is the source of
     * truth for the five verified companies, so an official domain such as sbi.bank.in is never
     * reported as "not official" by Phase 1.
     */
    val brandOfficialDomains: Map<String, Set<String>> by lazy {
        val merged = LinkedHashMap<String, MutableSet<String>>()
        staticBrandOfficialDomains.forEach { (brand, domains) -> merged.getOrPut(brand) { mutableSetOf() }.addAll(domains) }
        com.linkpehle.intel.identity.ProductionRegistry
            .usableDomainsByBrand(java.time.LocalDate.now())
            .forEach { (brand, domains) -> merged.getOrPut(brand) { mutableSetOf() }.addAll(domains) }
        merged
    }

    /**
     * Phase 1 static starting list (not verified). Brand token -> official registrable domains for that brand. A brand token is matched as a whole
     * label of the host (split on '.', '-'), never as a substring. Being on an official domain is the
     * only thing that clears the brand check. A brand in a URL never proves ownership.
     */
    private val staticBrandOfficialDomains: Map<String, Set<String>> = mapOf(
        "paypal" to setOf("paypal.com"),
        "amazon" to setOf("amazon.com", "amazon.in"),
        "google" to setOf("google.com", "google.co.in"),
        "microsoft" to setOf("microsoft.com", "live.com", "office.com"),
        "apple" to setOf("apple.com", "icloud.com"),
        "sbi" to setOf("sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com"),
        "hdfc" to setOf("hdfcbank.com"),
        "icici" to setOf("icicibank.com", "icicilombard.com"),
        "axis" to setOf("axisbank.com"),
        "irctc" to setOf("irctc.co.in"),
        "uidai" to setOf("uidai.gov.in"),
        "npci" to setOf("npci.org.in"),
        "paytm" to setOf("paytm.com"),
        "phonepe" to setOf("phonepe.com"),
        "flipkart" to setOf("flipkart.com")
    )

    /** Parameter names (normalised: lowercase, no '-', '_', '.') that usually hold secrets. Exact match. */
    val sensitiveExactNames: Set<String> = setOf(
        "pass", "pwd", "pin", "mpin", "otp", "cvv", "cvc", "session", "sessionid", "sid", "auth",
        "apikey", "ssn", "cardnumber", "accountnumber", "accesskey"
    )

    /** Substrings that strongly suggest a secret when present in a normalised parameter name. */
    val sensitiveNameFragments: List<String> = listOf(
        "password", "passwd", "token", "secret", "aadhaar", "aadhar", "authorization", "credential", "privatekey"
    )

    /**
     * Redirect-style parameter names that are strong signals when they hold a web address.
     * A name on its own is only noted for this subset (common names like "r" or "to" are ignored alone).
     */
    val strongRedirectNames: Set<String> = setOf(
        "next", "redirect", "redirecturi", "redirecturl", "returnurl", "goto", "dest", "destination", "callback"
    )

    /** Parameter names (normalised) that commonly carry a destination address. */
    val redirectParameterNames: Set<String> = setOf(
        "next", "url", "redirect", "redirecturi", "redirecturl", "return", "returnurl", "returnto",
        "goto", "dest", "destination", "continue", "target", "redir", "callback", "forward",
        "out", "link", "rurl", "location", "to", "r", "u"
    )

    /** Subdomain words that are common on phishing lookalikes AND on legitimate sites. Note only. */
    val loginRelatedWords: Set<String> = setOf(
        "login", "signin", "sign-in", "secure", "verify", "verification", "account", "accounts",
        "update", "kyc", "billing", "payment", "payments", "otp", "auth", "password", "reset"
    )

    /**
     * Common characters that look like Latin letters, mapped to the Latin letter they resemble.
     * PARTIAL list (Cyrillic, Greek, and a few others). Not a full Unicode confusables table.
     */
    val confusableToLatin: Map<Int, Char> = mapOf(
        // Cyrillic lowercase
        0x0430 to 'a', 0x0435 to 'e', 0x043E to 'o', 0x0440 to 'p', 0x0441 to 'c', 0x0443 to 'y',
        0x0445 to 'x', 0x0456 to 'i', 0x0458 to 'j', 0x0455 to 's', 0x0501 to 'd', 0x04BB to 'h',
        0x051B to 'q', 0x051D to 'w',
        // Cyrillic uppercase
        0x0410 to 'a', 0x0412 to 'b', 0x0415 to 'e', 0x041A to 'k', 0x041C to 'm', 0x041D to 'h',
        0x041E to 'o', 0x0420 to 'p', 0x0421 to 'c', 0x0422 to 't', 0x0423 to 'y', 0x0425 to 'x',
        0x0406 to 'i', 0x0408 to 'j', 0x0405 to 's',
        // Greek
        0x03BF to 'o', 0x039F to 'o', 0x03B1 to 'a', 0x0391 to 'a', 0x03BD to 'v', 0x03C1 to 'p',
        0x03A1 to 'p', 0x03B9 to 'i', 0x0399 to 'i', 0x03BA to 'k', 0x039A to 'k', 0x03C5 to 'u',
        0x0392 to 'b', 0x0395 to 'e', 0x0397 to 'h', 0x039C to 'm', 0x039D to 'n', 0x03A4 to 't',
        0x0396 to 'z', 0x03A7 to 'x',
        // Other
        0x0131 to 'i', // dotless i
        0x0261 to 'g'  // latin small letter script g
    )
}
