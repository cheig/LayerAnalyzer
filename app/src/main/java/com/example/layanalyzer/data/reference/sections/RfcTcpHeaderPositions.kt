package com.example.layanalyzer.data.reference.sections

import java.io.File
import java.util.Locale
import org.jsoup.Jsoup
import org.jsoup.nodes.Element

/** RFC 9293 §3.1 names each prose definition beside the corresponding fixed-header grid cell. */
internal class RfcTcpHeaderPositions private constructor(
    private val figureCells: Map<String, IntRange>,
    private val definitions: Map<String, Pair<String, IntRange>>
) {
    fun matches(anchor: String, kind: String, bitRange: String): Boolean {
        val range = BITS.matchEntire(bitRange)
        val bit = BIT.matchEntire(bitRange)
        val first = (range ?: bit)?.groupValues?.get(1)?.toIntOrNull() ?: return false
        val last = range?.groupValues?.get(2)?.toIntOrNull() ?: first
        if (first !in 0..159 || last !in first..159 || (kind == "bitfield" && bit == null)) return false
        val expected = first..last
        val name = bit?.groupValues?.get(2)?.lowercase(Locale.ROOT)
        if (kind == "figure" && anchor == "figure-1") {
            return if (name == null) figureCells.values.count { it == expected } == 1 else figureCells[name] == expected
        }
        if (kind !in setOf("paragraph", "bitfield")) return false
        val definition = definitions[anchor] ?: return false
        return definition.second == expected && (name == null || definition.first == name)
    }

    companion object {
        private val BITS = Regex("bits ([0-9]{1,3})\\.\\.([0-9]{1,3})")
        private val BIT = Regex("bit ([0-9]{1,3}) \\(([A-Z]{2,8})\\)")
        private val WIDTH = Regex("([0-9]{1,2}) bits?")
        private val RULER = (0..31).joinToString(" ") { (it % 10).toString() }
        private val BORDER = "+-".repeat(32) + "+"

        fun read(section: File): RfcTcpHeaderPositions {
            if (section.length() !in 1..(512L * 1024)) return empty()
            val html = Jsoup.parse(section, "UTF-8")
            val figure = html.getElementsByTag("figure").asSequence().singleOrNull { it.id() == "figure-1" } ?: return empty()
            val artwork = figure.getElementsByTag("pre").asSequence().singleOrNull()?.wholeText() ?: return empty()
            val cells = parseFixedHeader(artwork) ?: return empty()
            val paragraphs = html.getElementsByTag("p").asSequence().filter { it.id().isNotBlank() }.groupBy { it.id() }
            val definitions = paragraphs.mapNotNull { (anchor, occurrences) ->
                val paragraph = occurrences.singleOrNull() ?: return@mapNotNull null
                val definition = paragraph.parents().firstOrNull { it.normalName() == "dd" } ?: return@mapNotNull null
                val term = definition.previousElementSibling()?.takeIf { it.normalName() == "dt" } ?: return@mapNotNull null
                val name = term.text().removeSuffix(":").substringBefore(" (").lowercase(Locale.ROOT)
                val range = cells[name] ?: return@mapNotNull null
                val width = printedWidth(definition) ?: return@mapNotNull null
                if (width != range.last - range.first + 1) return@mapNotNull null
                anchor to (name to range)
            }.toMap()
            return RfcTcpHeaderPositions(cells, definitions)
        }

        private fun printedWidth(definition: Element): Int? {
            val first = definition.children().firstOrNull { it.normalName() == "p" } ?: return null
            return WIDTH.matchEntire(first.text().removeSuffix("¶").trim())?.groupValues?.get(1)?.toIntOrNull()
        }

        private fun parseFixedHeader(artwork: String): Map<String, IntRange>? {
            val lines = artwork.lineSequence().map(String::trim).toList()
            val ruler = lines.indexOf(RULER)
            if (ruler < 0 || lines.lastIndexOf(RULER) != ruler) return null
            var next = ruler + 1
            val cells = LinkedHashMap<String, IntRange>()
            repeat(5) { row ->
                if (lines.getOrNull(next++) != BORDER) return null
                val group = ArrayList<String>(3)
                while (lines.getOrNull(next) != BORDER) {
                    val line = lines.getOrNull(next++) ?: return null
                    if (line.length != 65 || !line.startsWith('|') || !line.endsWith('|') || group.size == 3) return null
                    group.add(line)
                }
                val firstLine = group.firstOrNull() ?: return null
                val columns = columns(firstLine)
                if (columns.any { it % 2 != 0 } || group.any { columns(it) != columns }) return null
                for ((left, right) in columns.zipWithNext()) {
                    val from = row * 32 + left / 2
                    val to = row * 32 + right / 2 - 1
                    val parts = group.map { it.substring(left + 1, right).trim() }.filter(String::isNotEmpty)
                    val name = parts.joinToString(if (from == to) "" else " ").lowercase(Locale.ROOT)
                    if (name.isEmpty() || cells.put(name, from..to) != null) return null
                }
            }
            return cells
        }

        private fun columns(line: String) = line.indices.filter { line[it] == '|' }
        private fun empty() = RfcTcpHeaderPositions(emptyMap(), emptyMap())
    }
}
