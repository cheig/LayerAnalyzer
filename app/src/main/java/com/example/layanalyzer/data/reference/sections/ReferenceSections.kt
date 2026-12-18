package com.example.layanalyzer.data.reference.sections

import com.example.layanalyzer.data.reference.download.finishSha256
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.MessageDigest
import java.text.Normalizer

internal const val REFERENCE_TEXT_NORMALIZATION = "unicode_nfkc_collapse_ws_v1"
internal const val REFERENCE_SECTION_PATTERN = "(?:[0-9]+|[A-Z])(?:\\.[0-9]+[A-Za-z]*)*"
private val whitespace = Regex("[\u0009-\u000D\u001C-\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]+")
private val referenceLink = Regex("(?i)\\b(?:subclause|clause|section)\\s+($REFERENCE_SECTION_PATTERN)(?![\\w]|\\.[0-9])")

internal data class ReferencePosition(
    val kind: String,
    val normalizedTextHash: String,
    val anchor: String? = null,
    val tableId: String? = null
)

internal data class ReferenceSection(
    val id: String,
    val sectionId: String,
    val title: String,
    val level: Int,
    val ordinal: Int,
    val htmlName: String,
    val textName: String,
    val positions: List<ReferencePosition>
)

/** Writes generated files and sends one section at a time to the local index. */
internal class ReferenceSectionWriter(directory: File, private val emit: (ReferenceSection, CharSequence) -> Unit) {
    private val sections = File(directory, "sections").also { Files.createDirectories(it.toPath()) }
    private val fileIds = HashSet<String>()
    private var ordinal = 0

    fun write(sectionId: String, title: String, level: Int, html: CharSequence, text: CharSequence, positions: List<ReferencePosition>) {
        if (!SECTION_NAME.matches(sectionId) || ordinal >= MAX_SECTIONS) throw IOException("Invalid reference section identity")
        val number = ++ordinal
        var safeId = sectionId
        while (!fileIds.add(safeId.lowercase(java.util.Locale.ROOT))) safeId = "duplicate-$number-$safeId"
        val section = ReferenceSection(safeId, sectionId, title, level, number, "$safeId.html", "$safeId.txt", positions)
        File(sections, section.htmlName).bufferedWriter().use { output ->
            output.append(HTML_HEADER)
            output.append(html)
            output.append("</body></html>\n")
        }
        File(sections, section.textName).bufferedWriter().use { it.append(text) }
        emit(section, text)
    }

    private companion object {
        const val MAX_SECTIONS = 8192
        val SECTION_NAME = Regex("[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}")
        const val HTML_HEADER = "<!doctype html><html><head><meta charset=\"utf-8\">" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src 'self'; style-src 'unsafe-inline'\">" +
            "<style>body{font:1rem system-ui,sans-serif;overflow-wrap:anywhere}" +
            ".table-scroll,pre{overflow-x:auto}table{border-collapse:collapse}td,th{border:1px solid;padding:.2em}" +
            "img{max-width:100%;height:auto}aside{font-size:.9em}</style></head><body>\n"
    }
}

internal fun normalizeReferenceText(text: CharSequence): String = Normalizer.normalize(text, Normalizer.Form.NFKC)
    .replace(whitespace, " ").trim(' ')

internal fun referenceTextHash(text: CharSequence): String = MessageDigest.getInstance("SHA-256").apply {
    update(text.toString().toByteArray(Charsets.UTF_8))
}.finishSha256()

internal fun StringBuilder.appendReferenceHtml(text: CharSequence, from: Int = 0, to: Int = text.length) {
    for (index in from until to) {
        when (val char = text[index]) {
            '&' -> append("&amp;")
            '<' -> append("&lt;")
            '>' -> append("&gt;")
            '"' -> append("&quot;")
            '\'' -> append("&#39;")
            else -> append(char)
        }
    }
}

internal fun StringBuilder.appendReferenceLinks(text: CharSequence) {
    var offset = 0
    for (match in referenceLink.findAll(text)) {
        appendReferenceHtml(text, offset, match.range.first)
        val target = match.groupValues[1].replaceFirstChar { it.uppercaseChar() }
        append("<a href=\"ref://section/").append(target).append("\">")
        appendReferenceHtml(match.value)
        append("</a>")
        offset = match.range.last + 1
    }
    appendReferenceHtml(text, offset)
}
