package com.jitunicornfx.mcp.insightappsec.security

/**
 * Normalises untrusted text before it reaches the model.
 *
 * Removes characters that are commonly abused to hide instructions from human reviewers while still being
 * read by an LLM: control characters (including ANSI escape sequences), zero-width characters, bidirectional
 * overrides, Unicode "tag" characters (U+E0000..U+E007F, used for invisible ASCII smuggling) and variation
 * selectors. Overlong strings are truncated so a single field cannot flood the context window.
 */
class TextSanitizer(private val maxStringChars: Int) {

    init {
        require(maxStringChars > 0) { "maxStringChars must be positive" }
    }

    fun sanitize(input: String): String {
        val builder = StringBuilder(minOf(input.length, maxStringChars + 64))
        var index = 0
        var kept = 0
        while (index < input.length) {
            val codePoint = input.codePointAt(index)
            index += Character.charCount(codePoint)
            if (isStripped(codePoint)) continue
            if (kept >= maxStringChars) {
                val remaining = input.codePointCount(index, input.length) + 1
                builder.append("…[truncated ").append(remaining).append(" more characters]")
                break
            }
            builder.appendCodePoint(codePoint)
            kept++
        }
        return builder.toString()
    }

    companion object {
        /** True for characters that are removed from untrusted text. */
        fun isStripped(codePoint: Int): Boolean = when {
            codePoint == '\n'.code || codePoint == '\t'.code -> false
            codePoint < 0x20 -> true // C0 controls (incl. ESC used by ANSI sequences, and CR)
            codePoint in 0x7F..0x9F -> true // DEL and C1 controls
            codePoint == 0x00AD -> true // soft hyphen
            codePoint == 0x061C -> true // Arabic letter mark
            codePoint == 0x180E -> true // Mongolian vowel separator
            codePoint in 0x200B..0x200F -> true // zero-width space/joiners, LRM/RLM
            codePoint in 0x2028..0x2029 -> true // line/paragraph separators
            codePoint in 0x202A..0x202E -> true // bidi embeddings/overrides
            codePoint in 0x2060..0x206F -> true // word joiner, invisible operators, bidi isolates
            codePoint == 0xFEFF -> true // BOM / zero-width no-break space
            codePoint in 0xFE00..0xFE0F -> true // variation selectors
            codePoint in 0xFFF9..0xFFFB -> true // interlinear annotations
            codePoint in 0xE0000..0xE007F -> true // tag characters (ASCII smuggling)
            codePoint in 0xE0100..0xE01EF -> true // variation selectors supplement
            else -> false
        }

        /** True when [value] contains characters that must never appear in an outgoing header or identifier. */
        fun containsControlCharacters(value: String): Boolean =
            value.codePoints().anyMatch { it < 0x20 || it in 0x7F..0x9F }
    }
}
