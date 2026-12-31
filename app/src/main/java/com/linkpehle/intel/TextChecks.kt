package com.linkpehle.intel

import java.text.Normalizer
import java.util.Locale

/** Character-level helpers. Pure functions; they never decode into anything that is then trusted. */
internal object TextChecks {

    /** Invisible, format, control, private-use, and bidi-control characters. */
    fun isInvisible(cp: Int): Boolean {
        if (cp < 0x20 || cp in 0x7F..0x9F) return true
        return when (Character.getType(cp).toByte()) {
            Character.FORMAT, Character.CONTROL, Character.PRIVATE_USE -> true
            else -> cp == 0xFEFF || cp in 0xFFF9..0xFFFB
        }
    }

    /** Spaces other than the ordinary ASCII space. */
    fun isUnusualSpace(cp: Int): Boolean =
        cp != 0x20 && (Character.getType(cp).toByte() == Character.SPACE_SEPARATOR || cp == 0x2028 || cp == 0x2029)

    /** Dot-like characters that browsers may treat as a label separator. */
    fun isUnusualDot(cp: Int): Boolean = cp == 0x3002 || cp == 0xFF0E || cp == 0xFF61

    fun codePointLabel(cp: Int): String = "U+%04X".format(cp)

    /** Describes each invisible or unusual character found, with its code point. */
    fun describeInvisible(text: String): List<String> =
        text.codePoints().toArray()
            .filter { isInvisible(it) || isUnusualSpace(it) }
            .map { cp -> "${codePointLabel(cp)} (${Character.getName(cp) ?: "control character"})".take(90) }
            .distinct()

    fun stripInvisible(text: String): String =
        buildString {
            text.codePoints().forEach { cp ->
                if (!isInvisible(cp) && !isUnusualSpace(cp)) appendCodePoint(cp)
            }
        }

    /** Unicode compatibility normalisation (e.g. fullwidth Latin letters become ASCII). */
    fun nfkc(text: String): String = Normalizer.normalize(text, Normalizer.Form.NFKC)

    /** Scripts of the letters in [label], ignoring characters that belong to every script. */
    fun scriptsOf(label: String): Set<Character.UnicodeScript> {
        val scripts = HashSet<Character.UnicodeScript>()
        label.codePoints().forEach { cp ->
            if (Character.isLetter(cp)) {
                val script = Character.UnicodeScript.of(cp)
                if (script != Character.UnicodeScript.COMMON &&
                    script != Character.UnicodeScript.INHERITED &&
                    script != Character.UnicodeScript.UNKNOWN
                ) {
                    scripts += script
                }
            }
        }
        return scripts
    }

    /**
     * Replaces known look-alike characters with the Latin letter they resemble, lowercased.
     * Used only to COMPARE a label with brand names. The original label is still what is shown.
     */
    fun skeleton(label: String): String =
        buildString {
            label.codePoints().forEach { cp ->
                val mapped = Registries.confusableToLatin[cp]
                if (mapped != null) {
                    append(mapped)
                } else {
                    appendCodePoint(Character.toLowerCase(cp))
                }
            }
        }.lowercase(Locale.ROOT)

    /** Count of %XX escapes in [text]. */
    fun percentEscapeCount(text: String): Int = PERCENT_ESCAPE.findAll(text).count()

    /**
     * Decodes %XX escapes ONCE, but only for sequences that form valid UTF-8. Invalid sequences stay as typed.
     * Used to inspect hidden content. The result is never followed or opened.
     */
    fun percentDecodeOnce(text: String): String {
        if (!text.contains('%')) return text
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < text.length) {
            val c = text[i]
            if (c == '%' && i + 2 < text.length && isHex(text[i + 1]) && isHex(text[i + 2])) {
                out.write(text.substring(i + 1, i + 3).toInt(16))
                i += 3
            } else {
                val bytes = c.toString().toByteArray(Charsets.UTF_8)
                out.write(bytes)
                i++
            }
        }
        return try {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            decoder.decode(java.nio.ByteBuffer.wrap(out.toByteArray())).toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            text
        }
    }

    private fun isHex(c: Char): Boolean = c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'

    private val PERCENT_ESCAPE = Regex("%[0-9A-Fa-f]{2}")
}
