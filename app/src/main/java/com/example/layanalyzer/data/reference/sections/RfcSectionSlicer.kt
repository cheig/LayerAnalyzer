package com.example.layanalyzer.data.reference.sections

import java.io.File
import java.io.IOException
import org.jsoup.Jsoup
import org.jsoup.nodes.Element
import org.jsoup.nodes.Node
import org.jsoup.nodes.TextNode

/** Builds offline sections and evidence without modifying the RFC Editor's original bytes. */
internal class RfcSectionSlicer {
    fun slice(
        body: File,
        format: String,
        staging: File,
        checkActive: () -> Unit,
        onSection: (ReferenceSection, CharSequence) -> Unit
    ) {
        if (body.length() !in 1..MAX_RFC_BYTES) throw IOException("RFC exceeds the local section parser size limit")
        val writer = ReferenceSectionWriter(staging, onSection)
        when (format) {
            "rfc_html" -> html(body, writer, checkActive)
            "rfc_txt" -> text(body, writer, checkActive)
            else -> throw IOException("Unsupported RFC format")
        }
    }

    private fun html(file: File, writer: ReferenceSectionWriter, checkActive: () -> Unit) {
        val html = Jsoup.parse(file, "UTF-8")
        val anchors = html.getElementsByAttribute("id").map { it.id() }.filter(ANCHOR::matches).groupingBy { it }.eachCount()
        val sections = html.getElementsByTag("section").asSequence().filter { ANCHOR.matches(it.id()) }.toList()
        if (sections.isEmpty()) throw IOException("No identifiable sections in RFC HTML")
        val preamble = RfcHtml(anchors, checkActive)
        preamble.render(html.body(), StringBuilder()).let { (rendered, plain) ->
            if (plain.isNotEmpty()) writer.write("front-matter", "Front matter", 0, rendered, plain, emptyList())
        }
        for (element in sections) {
            checkActive()
            val renderer = RfcHtml(anchors, checkActive)
            val (sectionHtml, text) = renderer.render(element, StringBuilder())
            val heading = renderer.heading.orEmpty()
            val parsed = RFC_HTML_HEADING.matchEntire(heading)
            val sectionId = parsed?.groupValues?.get(1) ?: element.id()
            val title = parsed?.groupValues?.get(2) ?: heading.ifEmpty { element.id() }
            writer.write(sectionId, title, sectionId.count { it == '.' } + 1, sectionHtml, text, renderer.positions)
        }
    }

    private fun text(file: File, writer: ReferenceSectionWriter, checkActive: () -> Unit) {
        var id = "front-matter"
        var title = "Front matter"
        var level = 0
        val text = StringBuilder()
        fun flush() {
            if (text.isBlank()) return
            val rendered = StringBuilder("<pre>")
            rendered.appendReferenceLinks(text)
            rendered.append("</pre>")
            val position = ReferencePosition("section", referenceTextHash(normalizeReferenceText(text)))
            writer.write(id, title, level, rendered, text, listOf(position))
        }
        // One line of lookahead separates single-space headings from lists.
        // Keep duplicate body sections so location checks fail closed.
        file.bufferedReader().use { input ->
            var previousBlank = true
            var current = input.readLine()?.removePrefix("\uFEFF")
            var udp: Boolean? = null
            while (current != null) {
                checkActive()
                val next = input.readLine()
                if (udp == null && current.isNotBlank()) udp = UDP_HEADER.containsMatchIn(current.trimStart())
                val match = if (udp == true) {
                    // Only underlined titles start sections. Keep the running Fields header in the body.
                    val heading = current.trimEnd()
                    if (heading in UDP_TITLES && UNDERLINE.matches(next.orEmpty().trimEnd())) {
                        "rfc768-" + heading.lowercase().replace(' ', '-') to heading
                    } else null
                } else findTextHeading(current, previousBlank, next.orEmpty().trim())
                match?.let { (number, heading) ->
                    flush()
                    text.setLength(0)
                    id = number
                    title = heading
                    level = id.count { it == '.' } + 1
                }
                text.append(current).append('\n')
                previousBlank = current.isBlank()
                current = next
            }
        }
        if (level == 0) throw IOException("No identifiable sections in RFC TXT")
        flush()
    }

    private fun findTextHeading(line: String, previousBlank: Boolean, next: String): Pair<String, String>? {
        val match = RFC_TXT_HEADING.matchEntire(line.trimEnd()) ?: return null
        val (id, dot, gap, title) = match.destructured
        if (id.singleOrNull()?.isLetter() == true && dot.isEmpty() && !line.startsWith("Appendix ")) return null
        if (TOC_TRAILER.containsMatchIn(title) ||
            (RFC_TXT_HEADING.matches(next) && TOC_TRAILER.containsMatchIn(next))) return null
        if (gap == " " && (!previousBlank || next.isNotEmpty() || title.last() in ".;:")) return null
        return id to title
    }

    private class RfcHtml(private val anchors: Map<String, Int>, private val checkActive: () -> Unit) {
        private val text = StringBuilder()
        val positions = ArrayList<ReferencePosition>()
        var heading: String? = null
            private set

        fun render(root: Element, output: StringBuilder): Pair<CharSequence, String> {
            renderNode(root, root, output, 0)
            return output to normalizeReferenceText(text)
        }

        private fun renderNode(node: Node, root: Element, output: StringBuilder, depth: Int) {
            checkActive()
            if (depth > 128) throw IOException("RFC HTML nesting exceeds its limit")
            if (node is TextNode) {
                val value = node.wholeText
                text.append(' ').append(value)
                output.appendReferenceHtml(value)
                return
            }
            if (node !is Element) return
            val tag = node.normalName()
            if (tag in OMITTED || (tag == "section" && node !== root)) return
            val renderedTag = if (tag in DISPLAY_TAGS) tag else null
            val id = node.id().takeIf { anchors[it] == 1 }
            if (renderedTag != null) appendStartTag(node, renderedTag, id, output)
            else if (id != null) output.append("<span id=\"").append(id).append("\"></span>")
            val start = text.length
            for (child in node.childNodes()) renderNode(child, root, output, depth + 1)
            val kind = POSITION_TAGS[tag]
            val isHeading = heading == null && tag in HEADINGS
            if (isHeading || (id != null && kind != null)) {
                val normalized = normalizeReferenceText(text.subSequence(start, text.length))
                if (isHeading && normalized.isNotEmpty()) heading = normalized
                if (id != null && kind != null) {
                    val table = if (kind == "table" && id.startsWith("table-")) "Table ${id.removePrefix("table-")}" else null
                    positions.add(ReferencePosition(kind, referenceTextHash(normalized), id, table))
                }
            }
            if (renderedTag != null && renderedTag !in VOID_TAGS) output.append("</").append(renderedTag).append('>')
            if (renderedTag == "table") output.append("</div>")
        }

        private fun appendStartTag(node: Element, tag: String, id: String?, output: StringBuilder) {
            if (tag == "table") output.append("<div class=\"table-scroll\">")
            output.append('<').append(tag)
            if (id != null) output.append(" id=\"").append(id).append('"')
            if (tag == "a") {
                val href = node.attr("href")
                if (href.startsWith('#')) {
                    val target = href.substring(1)
                    if (anchors[target] == 1) output.append(" href=\"ref://anchor/").append(target).append('"')
                }
            }
            if (tag == "td" || tag == "th") {
                for (attribute in listOf("colspan", "rowspan")) {
                    val span = node.attr(attribute).toIntOrNull()
                    if (span != null && span in 1..512) output.append(' ').append(attribute).append("=\"").append(span).append('"')
                }
            }
            output.append('>')
        }
    }

    private companion object {
        const val MAX_RFC_BYTES = 8L * 1024 * 1024
        val UDP_HEADER = Regex("^RFC 768(?:\\s|$)")
        val UNDERLINE = Regex("-{3,}")
        val UDP_TITLES = setOf("Introduction", "Format", "Fields", "User Interface", "IP Interface",
            "Protocol Application", "Protocol Number", "References")
        val ANCHOR = Regex("[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}")
        val RFC_HTML_HEADING = Regex("^($REFERENCE_SECTION_PATTERN)\\.?\\s+(.+)$")
        val RFC_TXT_HEADING = Regex("^(?:Appendix )?((?:[0-9]+|[A-Z])(?:\\.[0-9]+)*)(\\.?)( +)(\\S.*)$")
        val TOC_TRAILER = Regex("\\.\\.|\\s{3,}\\d+$")
        val HEADINGS = setOf("h1", "h2", "h3", "h4", "h5", "h6")
        val VOID_TAGS = setOf("br", "hr")
        val DISPLAY_TAGS = HEADINGS + VOID_TAGS + setOf("a", "abbr", "address", "b", "blockquote", "caption", "cite",
            "code", "dd", "div", "dl", "dt", "em", "figcaption", "figure", "i", "li", "ol", "p", "pre", "samp",
            "section", "small", "span", "strong", "sub", "sup", "table", "tbody", "td", "th", "thead", "tfoot", "tr", "ul", "var")
        val OMITTED = setOf("script", "style", "iframe", "object", "embed", "svg", "math", "form", "template")
        val POSITION_TAGS = mapOf("section" to "section", "figure" to "figure", "table" to "table", "div" to "paragraph",
            "dt" to "paragraph", "p" to "paragraph")
    }
}
