package com.example.layanalyzer.ai.reference

import com.example.layanalyzer.ai.markdown.ReportMarkdown
import com.example.layanalyzer.ai.privacy.AgentPrivacyPolicy
import com.example.layanalyzer.data.reference.download.finishSha256
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.sections.normalizeReferenceText
import java.security.MessageDigest
import org.commonmark.node.AbstractVisitor
import org.commonmark.node.Code
import org.commonmark.node.FencedCodeBlock
import org.commonmark.node.IndentedCodeBlock

internal data class DocumentCitation(
    val sourceId: String,
    val index: ReferenceIndexIdentity,
    val fileKey: String,
    val sectionId: String,
    val title: String,
    val anchor: String?,
    val sliceSha256: String,
    val excerptSha256: String
)

internal data class LearningSource(val citation: DocumentCitation, val text: String)

internal enum class LearningCitationWarning { UnknownSource, SnapshotMismatch, UnverifiedQuotation }

internal data class ValidatedLearningAnswer(
    val markdown: String,
    val citations: List<DocumentCitation>,
    val warnings: Set<LearningCitationWarning>
)

internal val LEARNING_REFERENCE_MARKER = Regex("\\[ref:([^\\]\\r\\n]{0,80})\\]", RegexOption.IGNORE_CASE)
private val SOURCE_ID = Regex("S[1-9][0-9]{0,2}")
private val INLINE_QUOTE = Regex(
    """(?:"([^"\r\n]+)"|“([^”\r\n]+)”|「([^」\r\n]+)」|『([^』\r\n]+)』)[^"“”「」『』.;!?。\r\n]{0,40}$"""
)
private val OUTER_QUOTES = listOf('"' to '"', '“' to '”', '「' to '」', '『' to '』')
private val CODE_OPEN_FENCE = Regex("^\\s{0,3}(`{3,}|~{3,})[^`~]*$")
private const val ACCEPTED_TOKEN_PREFIX = "\uE000REF:"
private const val ACCEPTED_TOKEN_SUFFIX = "\uE001"
private val ACCEPTED_TOKEN = Regex("${ACCEPTED_TOKEN_PREFIX}(S[1-9][0-9]{0,2})${ACCEPTED_TOKEN_SUFFIX}")

internal fun learningSha256(text: String): String =
    MessageDigest.getInstance("SHA-256").apply { update(text.toByteArray(Charsets.UTF_8)) }.finishSha256()

/** Validates just the sources captured for this request, before any marker becomes interactive. */
internal fun validateLearningAnswer(
    markdown: String,
    expectedIndex: ReferenceIndexIdentity?,
    sources: List<LearningSource>
): ValidatedLearningAnswer {
    return validateCitationText(markdown, sources) { it.index == expectedIndex }
}

/** Agent sources come from the host ledger and may span several verified editions. */
internal fun validateCitationText(
    markdown: String, sources: List<LearningSource>, validIndex: (DocumentCitation) -> Boolean
): ValidatedLearningAnswer {
    val byId = sources.groupBy { it.citation.sourceId }
    val accepted = linkedMapOf<String, DocumentCitation>()
    val warnings = linkedSetOf<LearningCitationWarning>()
    val sanitizedInput = markdown.replace("\uE000", "").replace("\uE001", "")
    val prose = stripMarkersFromCode(sanitizedInput)
    val safeMarkdown = AgentPrivacyPolicy.sanitizeReportText(prose)
    val outputLines = mutableListOf<String>()
    var previousWasQuote = false
    for (line in safeMarkdown.lineSequence()) {
        val blockQuote = line.trimStart().takeIf { it.startsWith(">") }
            ?.replaceFirst(Regex("^\\s*(?:>\\s*)+"), "")
            ?.let { LEARNING_REFERENCE_MARKER.replace(it, "").trim() }
            ?.let(::stripOuterQuotes)
        var verifiedQuote = false
        val result = LEARNING_REFERENCE_MARKER.replace(line) { match ->
            val id = match.groupValues[1]
            val matching = byId[id]
            val source = matching?.singleOrNull()
            val before = LEARNING_REFERENCE_MARKER.replace(line.substring(0, match.range.first), "")
            val quote = blockQuote ?: INLINE_QUOTE.find(before)?.let {
                it.groupValues.drop(1).firstOrNull(String::isNotEmpty)
            }
            val failure = when {
                matching == null || !SOURCE_ID.matches(id) -> LearningCitationWarning.UnknownSource
                source == null || !validIndex(source.citation) ||
                    learningSha256(source.text) != source.citation.excerptSha256 ->
                    LearningCitationWarning.SnapshotMismatch
                quote != null && !matchesQuotation(quote, source.text) -> LearningCitationWarning.UnverifiedQuotation
                else -> null
            }
            if (failure == null && source != null) {
                if (quote != null) verifiedQuote = true
                accepted[id] = source.citation
                "$ACCEPTED_TOKEN_PREFIX$id$ACCEPTED_TOKEN_SUFFIX"
            } else {
                if (failure != null) warnings += failure
                ""
            }
        }
        if (blockQuote != null && !verifiedQuote) {
            warnings += LearningCitationWarning.UnverifiedQuotation
            previousWasQuote = false
            continue
        }
        val isQuoteLine = blockQuote != null
        if (previousWasQuote && !isQuoteLine && result.isNotBlank()) {
            // 阻断 CommonMark 懒惰续行：防止非 > 行被渲染进前一个块引用内
            outputLines += ""
        }
        outputLines += result
        if (result.isNotBlank()) {
            previousWasQuote = isQuoteLine
        } else {
            previousWasQuote = false
        }
    }
    var cleaned = outputLines.joinToString("\n")
    while (LEARNING_REFERENCE_MARKER.containsMatchIn(cleaned)) {
        warnings += LearningCitationWarning.UnknownSource
        cleaned = LEARNING_REFERENCE_MARKER.replace(cleaned, "")
    }
    val restored = ACCEPTED_TOKEN.replace(cleaned) { "[ref:${it.groupValues[1]}]" }.trim()
    val survivingIds = LEARNING_REFERENCE_MARKER.findAll(restored).map { it.groupValues[1] }.toSet()
    val survivingCitations = accepted.values.filter { it.sourceId in survivingIds }
    return ValidatedLearningAnswer(restored, survivingCitations, warnings)
}

private fun stripMarkersFromCode(markdown: String): String {
    val ast = ReportMarkdown.parse(markdown)
    val indentedCodeLines = hashSetOf<String>()
    var hasCode = false
    ast.accept(object : AbstractVisitor() {
        override fun visit(code: Code) {
            if (LEARNING_REFERENCE_MARKER.containsMatchIn(code.literal)) hasCode = true
        }
        override fun visit(fencedCodeBlock: FencedCodeBlock) {
            if (LEARNING_REFERENCE_MARKER.containsMatchIn(fencedCodeBlock.literal)) hasCode = true
        }
        override fun visit(indentedCodeBlock: IndentedCodeBlock) {
            if (LEARNING_REFERENCE_MARKER.containsMatchIn(indentedCodeBlock.literal)) {
                hasCode = true
                indentedCodeBlock.literal.lineSequence().forEach { indentedCodeLines += it.trim() }
            }
        }
    })
    if (!hasCode) return markdown
    val lines = markdown.lines()
    val out = ArrayList<String>(lines.size)
    var fenceChar: Char? = null
    var fenceLength = 0
    for (line in lines) {
        if (fenceChar != null) {
            val close = Regex("^\\s{0,3}${Regex.escape(fenceChar.toString())}{$fenceLength,}\\s*$")
            if (close.matches(line)) fenceChar = null
            out += LEARNING_REFERENCE_MARKER.replace(line, "")
            continue
        }
        val open = CODE_OPEN_FENCE.matchEntire(line)
        if (open != null) {
            val token = open.groupValues[1]
            fenceChar = token.first()
            fenceLength = token.length
            out += LEARNING_REFERENCE_MARKER.replace(line, "")
            continue
        }
        val stripped = if ((line.startsWith("    ") || line.startsWith("\t")) && line.trim() in indentedCodeLines) {
            LEARNING_REFERENCE_MARKER.replace(line, "")
        } else {
            stripMarkersFromInlineCode(line)
        }
        out += stripped
    }
    return out.joinToString("\n")
}

private fun stripMarkersFromInlineCode(line: String): String {
    if (!line.contains('`') || !LEARNING_REFERENCE_MARKER.containsMatchIn(line)) return line
    val out = StringBuilder(line.length)
    var i = 0
    while (i < line.length) {
        if (line[i] != '`') {
            out.append(line[i++])
            continue
        }
        var ticks = 0
        while (i + ticks < line.length && line[i + ticks] == '`') ticks++
        val open = line.substring(i, i + ticks)
        var search = i + ticks
        var closeAt = -1
        while (search < line.length) {
            val next = line.indexOf('`', search)
            if (next < 0) break
            var run = 0
            while (next + run < line.length && line[next + run] == '`') run++
            if (run == ticks) {
                closeAt = next
                break
            }
            search = next + run
        }
        if (closeAt < 0) {
            out.append(open)
            i += ticks
        } else {
            out.append(open)
            out.append(LEARNING_REFERENCE_MARKER.replace(line.substring(i + ticks, closeAt), ""))
            out.append(open)
            i = closeAt + ticks
        }
    }
    return out.toString()
}

private fun stripOuterQuotes(value: String): String {
    var current = value.trim()
    while (current.length >= 2) {
        if (OUTER_QUOTES.none { (open, close) -> current.first() == open && current.last() == close }) break
        current = current.substring(1, current.length - 1).trim()
    }
    return current
}

private fun matchesQuotation(quote: String, text: String): Boolean {
    val normalized = normalizeReferenceText(quote)
    return normalized.isNotBlank() && normalizeReferenceText(text).contains(normalized)
}
