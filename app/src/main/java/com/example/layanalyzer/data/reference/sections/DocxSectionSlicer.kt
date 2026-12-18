package com.example.layanalyzer.data.reference.sections

import com.example.layanalyzer.data.reference.download.ReferenceZipLimits
import com.example.layanalyzer.data.reference.download.finishSha256
import com.example.layanalyzer.data.reference.download.visitReferenceZip
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import org.xmlpull.v1.XmlPullParserException

internal class DocxSectionSlicer {
    fun slice(
        docx: File,
        staging: File,
        checkActive: () -> Unit,
        onSection: (ReferenceSection, CharSequence) -> Unit
    ) {
        try {
            val contents = DocxPackage.read(docx, checkActive)
            val writer = ReferenceSectionWriter(staging, onSection)
            var foundDocument = false
            visitReferenceZip(docx, DOCX_LIMITS, checkActive) { entry, input ->
                when (entry.name) {
                    "word/document.xml" -> {
                        readDocument(input, contents, writer, checkActive)
                        foundDocument = true
                    }
                    else -> contents.mediaByPath[entry.name]?.let { contents.writeMedia(it, input, staging) }
                }
            }
            if (!foundDocument) throw IOException("Missing DOCX document.xml")
        } catch (failure: XmlPullParserException) {
            throw IOException("Invalid DOCX XML", failure)
        }
    }

    private fun readDocument(input: InputStream, contents: DocxPackage, writer: ReferenceSectionWriter, checkActive: () -> Unit) {
        val xml = DocxXml(input, checkActive)
        xml.root(WORD_NS, "document")
        var hasBody = false
        var hasHeading = false
        xml.scan {
            if (word("body")) {
                if (hasBody) throw IOException("Duplicate DOCX body")
                hasBody = true
                var section = Chapter("front-matter", "Front matter", 0)
                var caption: String? = null
                scan {
                    when {
                        word("p") -> {
                            val paragraph = paragraph()
                            val normalized = normalizeReferenceText(paragraph.text)
                            val heading = readHeading(paragraph.style, normalized)
                            if (heading != null) {
                                section.flush(writer, contents)
                                hasHeading = true
                                section = heading
                                caption = null
                            } else {
                                TABLE_CAPTION.find(normalized)?.let { caption = it.groupValues[1] }
                            }
                            section.paragraph(paragraph, normalized, heading != null)
                        }
                        word("tbl") -> {
                            val parsedTable = table()
                            section.table(parsedTable, caption)
                            caption = null
                        }
                    }
                }
                section.flush(writer, contents)
            }
        }
        xml.finish()
        if (!hasBody || !hasHeading) throw IOException("DOCX has no numbered sections")
    }

    private fun readHeading(style: String?, text: String): Chapter? {
        val level = style?.let { HEADING_STYLE.matchEntire(it)?.groupValues?.get(1)?.toInt() } ?: return null
        val annex = ANNEX.matchEntire(text)
        if (annex != null) {
            val id = annex.groupValues[1].uppercase()
            return Chapter(id, annex.groupValues[2].ifEmpty { "Annex $id" }, level)
        }
        val heading = NUMBERED_HEADING.matchEntire(text) ?: return null
        return Chapter(heading.groupValues[1], heading.groupValues[2], level)
    }

    private fun DocxXml.paragraph(): Paragraph {
        val paragraphDepth = depth
        val text = StringBuilder()
        val inlines = ArrayList<Inline>()
        var style: String? = null
        scan {
            when {
                element(MARKUP_COMPAT_NS, "Fallback") -> skipElement()
                word("pStyle") && depth == paragraphDepth + 2 -> style = attribute("val", WORD_NS)
                word("t") -> appendText(text)
                word("tab") -> text.append(' ')
                word("br") -> text.append('\n')
                word("footnoteReference") -> attribute("id", WORD_NS)?.takeIf(NOTE_ID::matches)?.let {
                    inlines.add(Inline.Note(text.length, it))
                }
                element(DRAWING_NS, "blip") -> inlines.add(Inline.Image(text.length, attribute("embed", OFFICE_REL_NS)))
                element(VML_NS, "imagedata") -> inlines.add(Inline.Image(text.length, attribute("id", OFFICE_REL_NS)))
            }
            if (inlines.size > 2048 || text.length > MAX_DOCX_PARAGRAPH_CHARS) throw IOException("DOCX paragraph exceeds its limit")
        }
        return Paragraph(style, text, inlines)
    }

    private class ParsedTable(val table: Table, val raw: StringBuilder, val text: StringBuilder, val renderedChars: Long)

    private fun DocxXml.table(nesting: Int = 1): ParsedTable {
        if (nesting > 8) throw IOException("DOCX table nesting exceeds its limit")
        val rows = ArrayList<Row>()
        val raw = StringBuilder()
        val text = StringBuilder()
        var cells = 0
        var renderedChars = 0L
        scan {
            if (element(MARKUP_COMPAT_NS, "Fallback")) {
                skipElement()
            } else if (word("tr")) {
                val row = Row()
                scan {
                    when {
                        element(MARKUP_COMPAT_NS, "Fallback") -> skipElement()
                        word("gridBefore") -> row.before = columns(allowZero = true)
                        word("gridAfter") -> row.after = columns(allowZero = true)
                        word("tc") -> {
                            val cell = Cell()
                            scan {
                                when {
                                    element(MARKUP_COMPAT_NS, "Fallback") -> skipElement()
                                    word("gridSpan") -> cell.columns = columns(allowZero = false)
                                    word("vMerge") -> cell.merge = if (attribute("val", WORD_NS) == "restart") Merge.Start else Merge.Continue
                                    word("p") -> {
                                        val paragraph = paragraph()
                                        raw.append(paragraph.text)
                                        text.append(normalizeReferenceText(paragraph.text)).append(' ')
                                        cell.blocks.add(Block.ParagraphBlock(paragraph))
                                        renderedChars += paragraph.text.length.toLong() + paragraph.inlines.size * 96L + 7
                                    }
                                    word("tbl") -> {
                                        val nested = table(nesting + 1)
                                        raw.append(nested.raw)
                                        text.append(nested.text)
                                        cell.blocks.add(Block.TableBlock(nested.table))
                                        renderedChars += nested.renderedChars
                                    }
                                }
                                if (raw.length > MAX_SECTION_CHARS || text.length > MAX_SECTION_CHARS || renderedChars > MAX_SECTION_CHARS) {
                                    throw IOException("DOCX table exceeds its text limit")
                                }
                            }
                            cells++
                            renderedChars += 16L
                            if (cells > 32_768 || row.cells.size >= MAX_COLUMNS || renderedChars > MAX_SECTION_CHARS) {
                                throw IOException("DOCX table exceeds its cell limit")
                            }
                            row.cells.add(cell)
                        }
                    }
                }
                text.append('\n')
                if (rows.size >= 8192) throw IOException("DOCX table exceeds its row limit")
                rows.add(row)
            }
        }
        return ParsedTable(Table(rows), raw, text, renderedChars)
    }

    private fun DocxXml.columns(allowZero: Boolean): Int {
        val value = attribute("val", WORD_NS)?.toIntOrNull() ?: throw IOException("Invalid DOCX table column span")
        if (value !in (if (allowZero) 0 else 1)..MAX_COLUMNS) throw IOException("Invalid DOCX table column span")
        return value
    }

    private class Chapter(val id: String, val title: String, val level: Int) {
        private val blocks = ArrayList<Block>()
        private val text = StringBuilder()
        private val positions = ArrayList<ReferencePosition>()
        private val hash = MessageDigest.getInstance("SHA-256")
        private var renderedChars = 0L
        private val notes = LinkedHashSet<String>()

        fun paragraph(paragraph: Paragraph, normalized: String, heading: Boolean) {
            if (normalized.isEmpty() && paragraph.inlines.isEmpty()) return
            add(Block.ParagraphBlock(paragraph, if (heading) level.coerceIn(1, 6) else null),
                paragraph.text.length.toLong() + paragraph.inlines.size * 96L + 7)
            if (normalized.isNotEmpty()) {
                hashBlock(normalized)
                text.append(normalized).append('\n')
                if (text.length > MAX_SECTION_CHARS) throw IOException("DOCX section exceeds its limit")
            }
        }

        fun table(parsed: ParsedTable, id: String?) {
            add(Block.TableBlock(parsed.table, id), parsed.renderedChars)
            val normalized = normalizeReferenceText(parsed.raw)
            if (normalized.isNotEmpty()) {
                hashBlock(normalized)
                if (id != null) positions.add(ReferencePosition("table", referenceTextHash(normalized), "table-$id", id))
            }
            text.append(parsed.text)
            if (text.length > MAX_SECTION_CHARS) throw IOException("DOCX section exceeds its limit")
        }

        private fun add(block: Block, chars: Long) {
            renderedChars += chars
            if (renderedChars > MAX_SECTION_CHARS || blocks.size >= 65_536) throw IOException("DOCX section exceeds its limit")
            blocks.add(block)
        }

        private fun hashBlock(normalized: String) {
            hash.update(normalized.toByteArray(Charsets.UTF_8))
            hash.update('\n'.code.toByte())
        }

        fun flush(writer: ReferenceSectionWriter, contents: DocxPackage) {
            if (blocks.isEmpty()) return
            val html = StringBuilder()
            blocks.forEach { it.render(html, contents, notes) }
            for (id in notes) {
                val body = contents.footnotes[id] ?: continue
                html.append("<aside id=\"footnote-").append(id).append("\"><sup>").append(id).append("</sup> ")
                html.appendReferenceHtml(body)
                html.append("</aside>\n")
                text.append(body).append('\n')
            }
            positions.add(ReferencePosition("section", hash.finishSha256()))
            writer.write(id, title, level, html, text, positions)
        }
    }

    private sealed interface Block {
        fun render(html: StringBuilder, contents: DocxPackage, notes: MutableSet<String>)

        class ParagraphBlock(val paragraph: Paragraph, val heading: Int? = null) : Block {
            override fun render(html: StringBuilder, contents: DocxPackage, notes: MutableSet<String>) {
                val tag = heading?.let { "h$it" } ?: "p"
                html.append('<').append(tag).append('>')
                paragraph.render(html, contents, notes)
                html.append("</").append(tag).append(">\n")
            }
        }

        class TableBlock(val table: Table, val id: String? = null) : Block {
            override fun render(html: StringBuilder, contents: DocxPackage, notes: MutableSet<String>) = table.render(html, contents, id, notes)
        }
    }

    private sealed class Inline(val offset: Int) {
        class Note(offset: Int, val id: String) : Inline(offset)
        class Image(offset: Int, val id: String?) : Inline(offset)
    }

    private class Paragraph(val style: String?, val text: CharSequence, val inlines: List<Inline>) {
        fun render(html: StringBuilder, contents: DocxPackage, notes: MutableSet<String>) {
            var offset = 0
            for (inline in inlines) {
                html.appendReferenceLinks(text.subSequence(offset, inline.offset))
                when (inline) {
                    is Inline.Note -> if (contents.footnotes.containsKey(inline.id)) {
                        notes.add(inline.id)
                        html.append("<sup><a href=\"#footnote-").append(inline.id).append("\">")
                            .append(inline.id).append("</a></sup>")
                    } else html.append("<sup>[Footnote unavailable]</sup>")
                    is Inline.Image -> {
                        val image = contents.relations[inline.id]
                        when {
                            image?.localName != null -> html.append("<img src=\"../media/").append(image.localName).append("\" alt=\"\">")
                            image?.vector == true -> html.append("<span>[Vector image. View the source document.]</span>")
                            else -> html.append("<span>[Image unavailable]</span>")
                        }
                    }
                }
                offset = inline.offset
            }
            html.appendReferenceLinks(text.subSequence(offset, text.length))
        }
    }

    private enum class Merge { Start, Continue }

    private class Cell {
        var columns: Int? = null
        var merge: Merge? = null
        val blocks = ArrayList<Block>()
    }

    private class Row {
        var before = 0
        var after = 0
        val cells = ArrayList<Cell>()
    }

    private class Table(val rows: List<Row>) {
        private class HtmlCell(val columns: Int, val blocks: MutableList<Block> = ArrayList(), var rows: Int = 1)

        fun render(html: StringBuilder, contents: DocxPackage, id: String?, notes: MutableSet<String>) {
            val grid = ArrayList<List<HtmlCell>>()
            var open = emptyMap<Int, HtmlCell>()
            for (row in rows) {
                val visible = ArrayList<HtmlCell>()
                val next = HashMap<Int, HtmlCell>()
                if (row.before > 0) visible.add(HtmlCell(row.before))
                var column = row.before
                for (cell in row.cells) {
                    val prior = open[column]
                    val columns = cell.columns ?: if (cell.merge == Merge.Continue) prior?.columns ?: 1 else 1
                    if (column + columns > MAX_COLUMNS) throw IOException("DOCX row exceeds its column limit")
                    if (cell.merge == Merge.Continue && prior?.columns == columns) {
                        prior.rows++
                        prior.blocks.addAll(cell.blocks)
                        next[column] = prior
                    } else {
                        val node = HtmlCell(columns, ArrayList(cell.blocks))
                        visible.add(node)
                        if (cell.merge == Merge.Start) next[column] = node
                    }
                    column += columns
                }
                if (row.after > 0) visible.add(HtmlCell(row.after))
                grid.add(visible)
                open = next
            }
            html.append("<div class=\"table-scroll\"><table")
            if (id != null) html.append(" id=\"table-").append(id).append('"')
            html.append('>')
            for (row in grid) {
                html.append("<tr>")
                for (cell in row) {
                    html.append("<td")
                    if (cell.columns > 1) html.append(" colspan=\"").append(cell.columns).append('"')
                    if (cell.rows > 1) html.append(" rowspan=\"").append(cell.rows).append('"')
                    html.append('>')
                    cell.blocks.forEach { it.render(html, contents, notes) }
                    html.append("</td>")
                }
                html.append("</tr>\n")
            }
            html.append("</table></div>\n")
        }
    }

    private companion object {
        const val MAX_SECTION_CHARS = 4 * 1024 * 1024
        const val MAX_COLUMNS = 512
        const val MARKUP_COMPAT_NS = "http://schemas.openxmlformats.org/markup-compatibility/2006"
        val DOCX_LIMITS = ReferenceZipLimits(96L * 1024 * 1024, 192L * 1024 * 1024, 4096)
        val HEADING_STYLE = Regex("(?:Heading|heading|H)([1-9])")
        val NUMBERED_HEADING = Regex("^($REFERENCE_SECTION_PATTERN)\\s+(.+)$")
        val ANNEX = Regex("^Annex\\s+([A-Z])(?:\\s*[:\\-]?\\s*(.*))?$", RegexOption.IGNORE_CASE)
        val TABLE_CAPTION = Regex("^Table\\s+([A-Z0-9]+(?:[.\\-][A-Z0-9]+)*)\\s*(?::|\\s)\\s*.+$")
        val NOTE_ID = Regex("[0-9]{1,10}")
    }
}
