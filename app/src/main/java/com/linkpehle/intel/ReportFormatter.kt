package com.linkpehle.intel

/**
 * Turns a [UrlAnalysis] into plain, bilingual (English + Hindi) report content.
 * Pure Kotlin so it can be unit-tested. The UI only lays this out.
 */
object ReportFormatter {

    data class Line(val label: String, val value: String)

    data class Report(
        val headline: String,
        val headlineHi: String,
        val structure: List<Line>,
        /** REVIEW signals first, then INFO notes. */
        val signals: List<Signal>,
        val checksCompleted: List<String>,
        val checksUnavailable: List<String>,
        val disclaimer: String
    )

    const val DISCLAIMER =
        "These are local observations from the link text. They are not a verdict on the website. " +
            "Nothing was opened or contacted."

    fun build(a: UrlAnalysis): Report {
        val (headline, headlineHi) = when (a.overall) {
            OverallAssessment.REVIEW_SIGNALS ->
                "Some signals need review before you open this link." to
                    "इस लिंक को खोलने से पहले कुछ संकेत जाँचें।"
            OverallAssessment.OBSERVATIONS_ONLY ->
                "Only neutral notes. This is not a safety verdict." to
                    "सिर्फ़ सामान्य नोट्स हैं। यह सुरक्षा का फ़ैसला नहीं है।"
            OverallAssessment.NO_LOCAL_SIGNALS ->
                "No local signals found. This does NOT mean the link is safe." to
                    "यहाँ कोई संकेत नहीं मिला। इसका मतलब यह नहीं कि लिंक सुरक्षित है।"
            OverallAssessment.UNSUPPORTED_SCHEME ->
                "This is not a normal web link." to "यह सामान्य वेब लिंक नहीं है।"
            OverallAssessment.NOT_A_LINK ->
                "No web link was found in this text." to "इस टेक्स्ट में कोई वेब लिंक नहीं मिला।"
            OverallAssessment.INVALID ->
                "This link could not be analysed." to "इस लिंक का विश्लेषण नहीं हो सका।"
        }

        val structure = mutableListOf<Line>()
        if (a.hostname != null || a.ipAddress != null) {
            structure += Line("Hostname", a.hostnameUnicode?.let { "$it  (${a.hostname})" } ?: a.hostname.orEmpty())
        }
        a.ipAddress?.let { ip ->
            structure += Line("IP address", "${ip.address} — ${ip.rangeNote}")
        }
        if (a.registrableDomain != null) {
            structure += Line("Actual registered domain", a.registrableDomain)
        } else if (a.ipAddress == null && a.hostname != null) {
            structure += Line("Actual registered domain", "Could not be determined")
        }
        a.publicSuffix?.let { structure += Line("Public ending (suffix)", it) }
        if (a.registrableDomain != null) {
            structure += Line(
                "Detected subdomain",
                if (a.subdomains.isEmpty()) "None" else a.subdomains.joinToString(" . ")
            )
        }
        a.protocol?.let { structure += Line("Protocol", "$it://") }
        a.port?.let { structure += Line("Port", it.toString()) }
        if (a.credentialsPresent) structure += Line("Credentials in link", "Present (hidden)")
        a.shortener?.let {
            structure += Line("Shortened link", "Real destination: unknown (not expanded in this phase)")
        }
        if (a.redirectTargetHosts.isNotEmpty()) {
            structure += Line("Redirect-style targets (not visited)", a.redirectTargetHosts.joinToString())
        }
        a.pslVersion?.let { structure += Line("Public Suffix List version", it) }

        val signals = a.signals.sortedBy { if (it.level == SignalLevel.REVIEW) 0 else 1 }
        return Report(
            headline = headline,
            headlineHi = headlineHi,
            structure = structure,
            signals = signals,
            checksCompleted = a.checksCompleted,
            checksUnavailable = a.checksUnavailable,
            disclaimer = DISCLAIMER
        )
    }

    /** Short Hindi title for each signal. The English title remains the primary label. */
    fun titleHi(code: SignalCode): String = when (code) {
        SignalCode.UNSUPPORTED_SCHEME -> "सामान्य वेब लिंक नहीं"
        SignalCode.NOT_ENCRYPTED -> "कनेक्शन एन्क्रिप्टेड नहीं (http)"
        SignalCode.CREDENTIALS_IN_URL -> "लिंक में यूज़रनेम या पासवर्ड जैसा हिस्सा"
        SignalCode.NON_STANDARD_PORT -> "असामान्य पोर्ट नंबर"
        SignalCode.HOST_PERCENT_ENCODED -> "वेबसाइट नाम एन्कोड किया गया"
        SignalCode.UNUSUAL_DOT_CHARACTER -> "अजीब डॉट चिन्ह"
        SignalCode.BACKSLASH_SEPARATOR -> "स्लैश की जगह बैकस्लैश"
        SignalCode.IP_PUBLIC -> "डोमेन की जगह सीधा IP पता"
        SignalCode.IP_PRIVATE_OR_LOCAL -> "लोकल या प्राइवेट नेटवर्क का पता"
        SignalCode.IP_RESERVED -> "आरक्षित IP श्रेणी"
        SignalCode.IP_OBFUSCATED_FORMAT -> "IP पता असामान्य फ़ॉर्मेट में"
        SignalCode.IPV6_ZONE_ID -> "IPv6 ज़ोन आईडी"
        SignalCode.PUNYCODE_DOMAIN -> "एन्कोडेड (xn--) डोमेन"
        SignalCode.PUNYCODE_UNDECODABLE -> "एन्कोडेड डोमेन पढ़ा नहीं जा सका"
        SignalCode.NON_ASCII_DOMAIN -> "गैर-अंग्रेज़ी अक्षरों वाला डोमेन"
        SignalCode.MIXED_SCRIPT_LABEL -> "एक शब्द में अलग-अलग लिपियाँ"
        SignalCode.CONFUSABLE_CHARACTERS -> "अंग्रेज़ी अक्षरों जैसे दिखने वाले अक्षर"
        SignalCode.FULLWIDTH_OR_COMPATIBILITY_CHARACTERS -> "चौड़े या विशेष रूप वाले अक्षर"
        SignalCode.INVISIBLE_IN_HOST -> "डोमेन में छिपा हुआ अक्षर"
        SignalCode.INVISIBLE_IN_URL -> "लिंक में छिपा हुआ अक्षर"
        SignalCode.LOGIN_RELATED_SUBDOMAIN -> "लॉगिन से जुड़ा सबडोमेन"
        SignalCode.DEEP_SUBDOMAINS -> "कई सबडोमेन स्तर"
        SignalCode.MANY_HYPHENS -> "डोमेन में कई हाइफ़न"
        SignalCode.PUBLIC_SUFFIX_LOOKALIKE -> "डोमेन-एक्सटेंशन जैसा हिस्सा बीच में"
        SignalCode.BRAND_OUTSIDE_OFFICIAL -> "ब्रांड का नाम, पर आधिकारिक डोमेन नहीं"
        SignalCode.PERCENT_ENCODING_HEAVY -> "बहुत सारे एन्कोडेड अक्षर"
        SignalCode.NESTED_ENCODING -> "दोहरी एन्कोडिंग"
        SignalCode.ENCODED_URL_INSIDE_LINK -> "लिंक के अंदर छिपा वेब पता"
        SignalCode.SENSITIVE_PARAMETER -> "पासवर्ड/कोड/टोकन जैसा पैरामीटर नाम"
        SignalCode.REDIRECT_PARAMETER_URL -> "रीडायरेक्ट पैरामीटर दूसरी साइट की ओर"
        SignalCode.REDIRECT_PARAMETER_NAME -> "रीडायरेक्ट-जैसा पैरामीटर नाम"
        SignalCode.LONG_PARAMETER_VALUE -> "बहुत लंबा पैरामीटर मान"
        SignalCode.MANY_PARAMETERS -> "बहुत सारे पैरामीटर"
        SignalCode.LONG_QUERY -> "बहुत लंबी क्वेरी"
        SignalCode.SHORTENED_LINK -> "छोटा किया हुआ लिंक"
    }
}
