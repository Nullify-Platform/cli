package ai.nullify.ide.core

private val UNSAFE_CHARS = Regex(
    "[\\x{00}-\\x{08}\\x{0B}-\\x{1F}\\x{7F}-\\x{9F}\\x{200B}-\\x{200F}\\x{2028}-\\x{202E}" +
        "\\x{2060}-\\x{206F}\\x{FEFF}\\x{E0000}-\\x{E007F}]",
)
private val SPACES = Regex("\\s+")

/** Removes control, bidirectional and invisible characters. It keeps tab and newline. */
fun safeText(text: String): String = text.replace("\r\n", "\n").replace(UNSAFE_CHARS, "")

/** Makes a single-line label: no unsafe characters, and each run of spaces is one space. */
fun safeLine(text: String): String = safeText(text).replace(SPACES, " ").trim()

/** Cuts [text] to at most [max] characters, never inside a surrogate pair, and adds an ellipsis when it cuts. */
fun truncate(text: String, max: Int): String {
    if (text.length <= max) return text
    var end = maxOf(0, max - 1)
    if (end > 0 && text[end - 1].isHighSurrogate()) end--
    return text.substring(0, end) + "…"
}

/** Escapes text for an HTML text node or a quoted attribute. */
fun escapeHtml(text: String): String = text
    .replace("&", "&amp;")
    .replace("<", "&lt;")
    .replace(">", "&gt;")
    .replace("\"", "&quot;")
    .replace("'", "&#39;")
