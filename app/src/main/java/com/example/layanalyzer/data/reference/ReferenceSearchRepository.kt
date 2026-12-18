package com.example.layanalyzer.data.reference

import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import java.text.Normalizer
import java.util.Locale

internal data class ReferenceSearchQuery(
    val text: String,
    val indexes: List<ReferenceIndexIdentity>,
    val preferred: ReferenceIndexIdentity? = indexes.firstOrNull(),
    val fieldName: String? = null,
    val ieName: String? = null,
    val parentMessage: String? = null,
    val offset: Int = 0,
    val limit: Int = 20
)

internal data class ReferenceSearchResult(
    val identity: ReferenceIndexIdentity,
    val sectionId: String,
    val chunkId: String,
    val sectionTitle: String,
    val matchedTerms: List<String>,
    val snippet: String
)

internal data class ReferenceSearchPage(
    val results: List<ReferenceSearchResult>,
    val hasMore: Boolean,
    val availableIndexes: Set<ReferenceIndexIdentity>,
    val terms: List<String>
)

/** Queries only explicitly selected immutable indexes. Values never enter FTS or SQL as syntax. */
internal class ReferenceSearchRepository(private val store: ReferenceDocumentStore) {
    suspend fun search(query: ReferenceSearchQuery): ReferenceSearchPage {
        require(query.offset in 0..1_048_576 && query.limit in 1..100 && query.text.length <= 512)
        return store.searchSnapshot(query.indexes) { db, available ->
            val input = normalize(query.text.trim())
            val aliases = if (input.isEmpty()) emptyList() else db.rawQuery(
                "SELECT term FROM term_aliases WHERE instr(?, alias) > 0 ORDER BY length(alias) DESC, term LIMIT 32",
                arrayOf(input)
            ).use { rows -> buildList { while (rows.moveToNext()) add(rows.getString(0)) } }
            val terms = tokens((listOf(input) + aliases).joinToString(" ")).distinct().take(24)
            if (terms.isEmpty() || available.isEmpty()) {
                return@searchSnapshot ReferenceSearchPage(emptyList(), false, available.map { it.first }.toSet(), terms)
            }
            val fts = terms.joinToString(" OR ") { "\"${it.replace("\"", "\"\"")}\"" }
            val args = mutableListOf<String>()
            fun rankPhrase(value: String?, column: String): String {
                val phrase = normalize(value.orEmpty()).trim()
                args.add(phrase)
                args.add(phrase)
                return "CASE WHEN ? <> '' AND instr($column, ?) > 0 THEN 1 ELSE 0 END"
            }
            val field = normalize(query.fieldName ?: query.text).trim()
            repeat(4) { args.add(field) }
            // A definition label such as "Window:" is stronger than a mention in running text.
            val fieldRank = """CASE WHEN ? = '' THEN 0
                WHEN lower(s.title) = ? THEN 3
                WHEN instr(' ' || lower(f.text), ' ' || ? || ':') > 0 THEN 2
                WHEN instr(lower(f.text), ?) > 0 THEN 1 ELSE 0 END"""
            val ieRank = rankPhrase(query.ieName, "lower(f.text)")
            val titleRank = terms.joinToString(" + ") {
                args.add(it)
                "CASE WHEN instr(lower(s.title), ?) > 0 THEN 1 ELSE 0 END"
            }
            val bodyRank = terms.joinToString(" + ") {
                args.add(it)
                "CASE WHEN instr(lower(f.text), ?) > 0 THEN 1 ELSE 0 END"
            }
            val parentRank = rankPhrase(query.parentMessage, "lower(f.text)")
            args.add(fts)
            args.addAll(available.map { it.second.toString() })
            val preferredId = available.firstOrNull { it.first == query.preferred }?.second ?: -1
            args.add(preferredId.toString())
            args.add((query.limit + 1).toString())
            args.add(query.offset.toString())
            val placeholders = available.joinToString(",") { "?" }
            val sql = """SELECT a.edition_id, a.artifact_sha256, a.index_revision,
                s.section_id, s.file_key, s.title, snippet(document_fts, char(1), char(2), ' … ', 0, 48),
                ($fieldRank) AS field_rank, ($ieRank) AS ie_rank,
                ($titleRank) AS title_rank, ($bodyRank) AS body_rank, ($parentRank) AS parent_rank
                FROM document_fts f JOIN document_sections s ON f.rowid = s.id
                JOIN document_artifacts a ON a.id = s.artifact_id
                WHERE document_fts MATCH ? AND a.id IN ($placeholders)
                ORDER BY CASE WHEN a.id = ? THEN 0 ELSE 1 END, field_rank DESC, ie_rank DESC,
                    title_rank DESC, body_rank DESC, parent_rank DESC, a.edition_id, a.index_revision DESC,
                    a.artifact_sha256, s.ordinal, s.id LIMIT ? OFFSET ?"""
            val found = db.rawQuery(sql, args.toTypedArray()).use { rows ->
                buildList {
                    while (rows.moveToNext()) {
                        val snippet = rows.getString(6).take(4096)
                        val matches = HIGHLIGHT.findAll(snippet).map { it.groupValues[1] }.distinct().toList()
                        add(ReferenceSearchResult(ReferenceIndexIdentity(rows.getString(0), rows.getString(1), rows.getLong(2)),
                            rows.getString(3), rows.getString(4), rows.getString(5), matches, snippet))
                    }
                }
            }
            ReferenceSearchPage(found.take(query.limit), found.size > query.limit, available.map { it.first }.toSet(), terms)
        }
    }

    private fun normalize(value: String) = Normalizer.normalize(value, Normalizer.Form.NFKC).lowercase(Locale.ROOT)
    private fun tokens(value: String) = WORD.findAll(normalize(value)).map { it.value }.toList()

    private companion object {
        val WORD = Regex("[\\p{L}\\p{N}]+")
        val HIGHLIGHT = Regex("\u0001([^\u0002]+)\u0002")
    }
}
