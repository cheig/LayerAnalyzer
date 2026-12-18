package com.example.layanalyzer.ai.reference

import com.example.layanalyzer.data.reference.ReferenceSearchQuery
import com.example.layanalyzer.data.reference.ReferenceSearchRepository
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.runtime.EditionLocation
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.sections.normalizeReferenceText
import com.example.layanalyzer.data.reference.storage.REFERENCE_READER_KEY
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.data.reference.storage.ReferenceReadingLease
import com.example.layanalyzer.model.FieldReferenceContext
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.jsoup.Jsoup
import org.jsoup.nodes.Element
import org.jsoup.nodes.Entities

internal enum class LearningSourceScope { LocalExcerpts, NoDocument, BodyMissing, RightsRestricted, NoRelevantExcerpt }

internal data class LearningMaterials(val scope: LearningSourceScope, val sources: List<LearningSource> = emptyList())

/** Checks the table address for retrieval without asserting the field's wire position. */
internal suspend fun ReferenceDocumentStore.learningTableLocation(candidates: List<EditionLocation>): EditionLocation? {
    val address = candidates.filter { it.kind == "table" }.distinct().singleOrNull()?.copy(bitRange = null)
        ?: return null
    return address.takeIf { locations(it)?.singleOrNull() == it }
}

internal class ProtocolLearningRetrieval(private val store: ReferenceDocumentStore) {
    private val search = ReferenceSearchRepository(store)

    suspend fun retrieve(
        document: ReferenceDocumentArtifact?,
        preferred: EditionLocation?,
        field: FieldReferenceContext?,
        question: String,
        maxBytes: Int
    ): LearningMaterials = withContext(Dispatchers.IO) {
        if (document == null) return@withContext LearningMaterials(LearningSourceScope.NoDocument)
        val index = document.identity
        if (store.readerMode(index) == null) return@withContext LearningMaterials(LearningSourceScope.BodyMissing)
        if (!document.aiContextAllowed) return@withContext LearningMaterials(LearningSourceScope.RightsRestricted)
        if (maxBytes <= 0) return@withContext LearningMaterials(LearningSourceScope.NoRelevantExcerpt)

        val terms = listOfNotNull(field?.fieldAbbreviation, field?.fieldName, field?.parentIeLabels?.lastOrNull(),
            field?.messageTypeField, question).joinToString(" ").take(512)
        val results = search.search(ReferenceSearchQuery(terms, listOf(index), fieldName = field?.fieldName,
            ieName = field?.parentIeLabels?.lastOrNull(), parentMessage = field?.semanticParentPath?.lastOrNull(),
            limit = SEARCH_LIMIT))
        val sources = mutableListOf<LearningSource>()
        var scope = LearningSourceScope.BodyMissing
        var remaining = maxBytes
        store.withReader(index) { lease ->
            if (lease == null || lease.identity != index) return@withReader
            scope = LearningSourceScope.NoRelevantExcerpt
            if (lease.mode != ReferenceOpenMode.Sections) return@withReader
            val keys = linkedMapOf<String, String?>()
            preferred?.takeIf { it.index == index }?.let { target ->
                lease.uniqueSection(target.sectionId)?.let { section -> keys[section.fileKey] = target.anchor }
            }
            results.results.filter { it.identity == index }.forEach { result ->
                if (result.chunkId !in keys) keys[result.chunkId] = null
            }
            val pending = ArrayDeque(keys.map { (key, anchor) -> LearningSlice(key, anchor, followLinks = true) })
            val visited = mutableSetOf<String>()
            val plainText = lease.format == "rfc_txt"
            var related = 0
            while (pending.isNotEmpty()) {
                currentCoroutineContext().ensureActive()
                if (sources.size >= SOURCE_LIMIT || remaining <= 0) break
                val next = pending.removeFirst()
                if (!visited.add(next.key)) continue
                val section = lease.section(next.key) ?: continue
                val slice = lease.read(section.fileKey, MAX_SECTION_BYTES) ?: continue
                val metadataBytes = utf8Size(section.title) + utf8Size(section.id) + 96
                val passage = selectLearningExcerpt(slice, plainText, next.anchor, results.terms,
                    minOf(remaining - metadataBytes, MAX_EXCERPT_BYTES)) ?: continue
                val citation = DocumentCitation(
                    "S${sources.size + 1}", index, section.fileKey, section.id, section.title, passage.anchor,
                    if (plainText) section.textSha256 else section.htmlSha256, learningSha256(passage.text)
                )
                remaining -= utf8Size(passage.text) + metadataBytes
                sources += LearningSource(citation, passage.text)
                if (next.followLinks && related < RELATED_LIMIT) {
                    val linked = passage.links.mapNotNull(lease::linkedSlice)
                        .distinctBy(LearningSlice::key).filterNot { it.key in visited }.take(RELATED_LIMIT - related)
                    linked.asReversed().forEach(pending::addFirst)
                    related += linked.size
                }
            }
        }
        LearningMaterials(if (sources.isNotEmpty()) LearningSourceScope.LocalExcerpts else scope, sources.toList())
    }

    private companion object {
        const val SEARCH_LIMIT = 8
        const val SOURCE_LIMIT = 6
        const val RELATED_LIMIT = 2
        const val MAX_SECTION_BYTES = 1024L * 1024
        const val MAX_EXCERPT_BYTES = 8 * 1024
    }
}

private data class LearningSlice(val key: String, val anchor: String?, val followLinks: Boolean)

private fun ReferenceReadingLease.linkedSlice(href: String): LearningSlice? {
    val sectionId: String
    val anchor: String?
    when {
        href.startsWith("ref://anchor/") -> {
            anchor = href.removePrefix("ref://anchor/")
            sectionId = anchorSections[anchor] ?: return null
        }
        href.startsWith("ref://section/") -> {
            val address = href.removePrefix("ref://section/")
            sectionId = address.substringBefore('#')
            anchor = address.substringAfter('#', "").ifEmpty { null }
        }
        else -> return null
    }
    if (!REFERENCE_READER_KEY.matches(sectionId) || anchor != null && !REFERENCE_READER_KEY.matches(anchor)) return null
    return uniqueSection(sectionId)?.let { LearningSlice(it.fileKey, anchor, followLinks = false) }
}

internal data class LearningExcerpt(val text: String, val anchor: String? = null, val links: List<String> = emptyList())

private val PARAGRAPH_BREAK = Regex("\\R[\\t ]*\\R")
private val SECTION_BLOCKS = "p, pre, li, dt, table, blockquote"
private val NESTED_BLOCKS = setOf("table", "pre", "li", "blockquote")
private val FOOTNOTE_LINK = Regex("#footnote-[0-9]{1,10}")
private val COMMON_QUERY_WORDS = setOf("the", "and", "what", "does", "with", "for", "from", "this", "explain", "how")

internal fun selectLearningExcerpt(
    slice: String, plainText: Boolean, preferredAnchor: String?, terms: List<String>, maxBytes: Int
): LearningExcerpt? {
    if (maxBytes <= 0) return null
    val keywords = terms.map { it.lowercase(Locale.ROOT) }.filter { it.length > 1 && it !in COMMON_QUERY_WORDS }.toSet()
    fun score(value: String): Int {
        val normalized = normalizeReferenceText(value).lowercase(Locale.ROOT)
        return keywords.count(normalized::contains)
    }
    if (plainText) {
        return PARAGRAPH_BREAK.splitToSequence(slice).map(String::trim)
            .filter { it.isNotEmpty() && utf8Size(it) <= maxBytes }
            .maxByOrNull(::score)?.let { LearningExcerpt(it) }
    }

    val body = Jsoup.parseBodyFragment(slice).body()
    val anchor = preferredAnchor?.let { id -> body.getElementsByAttributeValue("id", id).singleOrNull { it.id() == id } }
    val anchorBlock = anchor?.closest(SECTION_BLOCKS) ?: anchor?.selectFirst(SECTION_BLOCKS)
    val blocks = body.select(SECTION_BLOCKS).asSequence().filter { block ->
        block.parents().none { it.normalName() in NESTED_BLOCKS }
    }.toList()
    val ranked = blocks.sortedByDescending { score(it.text()) }
    val exactBlock = anchorBlock?.takeIf { it in blocks }
    for (block in (listOfNotNull(exactBlock) + ranked).distinct()) {
        val targetAnchor = if (block === exactBlock) preferredAnchor else block.id().takeIf {
            REFERENCE_READER_KEY.matches(it) && body.getElementsByAttributeValue("id", it).size == 1
        }
        fun excerpt(text: String, selected: List<Element>): LearningExcerpt? {
            if (text.isBlank() || utf8Size(text) > maxBytes) return null
            val links = selected.flatMap { it.select("a[href]").map { link -> link.attr("href") } }.distinct()
            val notes = links.filter(FOOTNOTE_LINK::matches).map { link ->
                val note = body.getElementsByAttributeValue("id", link.drop(1))
                    .singleOrNull()?.takeIf { it.normalName() == "aside" } ?: return null
                "Footnote ${note.text()}"
            }
            val content = (listOf(text) + notes).joinToString("\n")
            return content.takeIf { utf8Size(it) <= maxBytes }?.let {
                LearningExcerpt(it, targetAnchor, links.filter { link -> link.startsWith("ref://") })
            }
        }
        val passage = when (block.normalName()) {
            "table" -> tableExcerpt(block, ::score, ::excerpt)
            "pre" -> excerpt(block.wholeText().trim(), listOf(block))
            else -> excerpt(block.text(), listOf(block))
        }
        if (passage != null) return passage
    }
    return null
}

private fun tableExcerpt(
    table: Element, score: (String) -> Int, excerpt: (String, List<Element>) -> LearningExcerpt?
): LearningExcerpt? {
    val rows = table.select("tr").asSequence().filter { it.closest("table") === table }.toList()
    if (rows.isEmpty()) return null
    val caption = table.children().firstOrNull { it.normalName() == "caption" }
        ?: table.parent()?.previousElementSibling()?.takeIf { it.text().startsWith("Table ", ignoreCase = true) }
    val rendered = rows.map(::renderTableRow)
    fun select(indices: List<Int>): LearningExcerpt? {
        val text = buildString {
            caption?.text()?.takeIf(String::isNotBlank)?.let { append(it).append('\n') }
            append("<table>\n")
            indices.forEach { append(rendered[it]).append('\n') }
            append("</table>")
        }
        return excerpt(text, listOfNotNull(caption) + indices.map(rows::get))
    }
    select(rows.indices.toList())?.let { return it }

    // Older DOCX slices use td for header rows. Keep such tables whole, including merged cells.
    val headers = rows.takeWhile { row ->
        row.parent()?.normalName() == "thead" || row.children().all { it.normalName() == "th" }
    }
    if (headers.isEmpty() || rendered.any { " rowspan=" in it }) return null
    val headerRows = headers.indices.toList()
    val preferred = (headers.size until rows.size).sortedByDescending { score(rows[it].text()) }
    return preferred.firstNotNullOfOrNull { select(headerRows + it) }
}

private fun renderTableRow(row: Element): String = buildString {
    append("<tr>")
    for (cell in row.children()) {
        val name = cell.normalName()
        if (name != "th" && name != "td") continue
        append('<').append(name)
        for (attribute in listOf("colspan", "rowspan")) {
            val span = cell.attr(attribute).toIntOrNull()?.takeIf { it in 2..512 } ?: continue
            append(' ').append(attribute).append("=\"").append(span).append('"')
        }
        append('>').append(Entities.escape(cell.text())).append("</").append(name).append('>')
    }
    append("</tr>")
}

internal fun utf8Size(text: String) = text.toByteArray(Charsets.UTF_8).size
