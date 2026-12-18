package com.example.layanalyzer.ai.reference

import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolLearningCitationsTest {
    private val index = ReferenceIndexIdentity("edition-one", "a".repeat(64), 2)
    private val passage = "The window defines the available receive capacity."
    private val source = LearningSource(
        DocumentCitation("S1", index, "chapter-3", "3", "Window", null, "b".repeat(64), learningSha256(passage)),
        passage
    )

    @Test
    fun validatesCurrentPassageAndRejectsFabricatedIdsAndModelLinks() {
        val result = validateLearningAnswer(
            "Window [ref:S1]. [ref:S99] [Click](https://example.invalid) `[ref:S1]`", index, listOf(source)
        )
        assertEquals(listOf(source.citation), result.citations)
        assertEquals(listOf("S1"), LEARNING_REFERENCE_MARKER.findAll(result.markdown).map { it.groupValues[1] }.toList())
        assertEquals(setOf(LearningCitationWarning.UnknownSource), result.warnings)
        assertFalse("https://" in result.markdown)
        val noSources = validateLearningAnswer("Window [ref:S1]", index, emptyList())
        assertTrue(noSources.citations.isEmpty())
        assertFalse("[ref:" in noSources.markdown)
    }

    @Test
    fun rejectsMixedEditionsArtifactsRevisionsAndMutatedOrDuplicateSources() {
        for (other in listOf(index.copy(editionId = "other"), index.copy(artifactSha256 = "c".repeat(64)),
            index.copy(indexRevision = 3))) {
            assertSnapshotRejected(other, listOf(source))
        }
        assertSnapshotRejected(index, listOf(source.copy(text = "tampered")))
        assertSnapshotRejected(index, listOf(source, source))
    }

    @Test
    fun directlyQuotedTextRequiresLocalMatchingText() {
        val response = validateLearningAnswer(
            "> The window defines the available receive capacity. [ref:S1]\n" +
                "> This invented quote is not in the source. [ref:S1]\n" +
                "“The window is a checksum.” — [ref:S1] [ref:S1]\n" +
                "> This has no attribution.\n```\n[ref:S1]\n```",
            index, listOf(source)
        )
        assertEquals(listOf(source.citation), response.citations)
        assertEquals(1, LEARNING_REFERENCE_MARKER.findAll(response.markdown).count())
        assertTrue("> $passage" in response.markdown)
        assertFalse("invented quote" in response.markdown)
        assertFalse("no attribution" in response.markdown)
        assertEquals(setOf(LearningCitationWarning.UnverifiedQuotation), response.warnings)
    }

    @Test
    fun selectedTableRowKeepsItsFootnoteAndInternalLinkWithinBudget() {
        val html = """
            <table><thead><tr><th>Code</th><th>Meaning</th></tr></thead><tbody>
            <tr><td>11</td><td>Retry <sup><a href="#footnote-1">1</a></sup>
            <a href="ref://section/2">See section 2</a></td></tr>
            <tr><td>12</td><td>${"unrelated".repeat(100)}
            <a href="#footnote-2">2</a></td></tr></tbody></table>
            <aside id="footnote-1"><sup>1</sup> Use only on the first attempt.</aside>
            <aside id="footnote-2"><sup>2</sup> Applies to the excluded row.</aside>
        """.trimIndent()
        val result = requireNotNull(selectLearningExcerpt(html, false, null, listOf("retry"), 220))
        assertTrue("Code</th>" in result.text)
        assertTrue("Use only on the first attempt." in result.text)
        assertFalse("excluded row" in result.text)
        assertEquals(listOf("ref://section/2"), result.links)
        assertNull(selectLearningExcerpt(html, false, null, listOf("retry"), 135))
    }

    @Test
    fun tableExcerptRetainsColumnHeadersAndSelectedRowWithinBudget() {
        val html = """<table id="state-table"><caption>State table</caption>
            <thead><tr><th colspan="2">Codes</th></tr><tr><th>Code</th><th>Meaning</th></tr></thead>
            <tbody><tr><td>11</td><td>Idle</td></tr>
            <tr><td>12</td><td>Congested</td></tr>
            <tr><td>13</td><td>${"unrelated".repeat(100)}</td></tr></tbody></table>"""
        val result = requireNotNull(selectLearningExcerpt(html, false, null, listOf("congested"), 200))
        assertEquals("state-table", result.anchor)
        assertTrue("<th colspan=\"2\">Codes</th>" in result.text)
        assertTrue("<th>Code</th><th>Meaning</th>" in result.text)
        assertTrue("<td>12</td><td>Congested</td>" in result.text)
        assertFalse("unrelated" in result.text)
        assertTrue(utf8Size(result.text) <= 200)
    }

    @Test
    fun legacyMergedTablesAreKeptWholeAndExactAnchorsWinOverWordHits() {
        val table = """<table><tr><td rowspan="2">Name</td><td>Flags</td></tr><tr><td>ACK</td></tr></table>"""
        val full = requireNotNull(selectLearningExcerpt(table, false, null, listOf("ACK"), 250))
        assertTrue("rowspan=\"2\"" in full.text)
        assertTrue("Flags" in full.text)
        assertNull(selectLearningExcerpt(table, false, null, listOf("ACK"), 25))
        val html = """<p>Window flags sample</p><p id="verified">The exact clause.</p>"""
        assertEquals(LearningExcerpt("The exact clause.", "verified"),
            selectLearningExcerpt(html, false, "verified", listOf("window", "flags"), 100))
        assertEquals(LearningExcerpt("Future flags."), selectLearningExcerpt(
            "First text.\r\n\r\nFuture flags.", true, null, listOf("flags"), 100))
    }

    @Test
    fun rejectsNestedMarkerReassemblyLazyContinuationAndCodeToggleTricks() {
        val nested = validateLearningAnswer(
            "> The window defines the available receive capacity. [ref:S1]\n" +
                "Fabricated requirement appended without quote prefix.\n" +
                "\"Fabricated inline\" [re[ref:X]f:S1] [re[ref:X]f:S99]\n" +
                "```tcp.window``` [ref:S1]",
            index,
            listOf(source)
        )
        val markers = LEARNING_REFERENCE_MARKER.findAll(nested.markdown).map { it.groupValues[1] }.toList()
        assertEquals(listOf("S1", "S1"), markers)
        assertEquals(setOf(LearningCitationWarning.UnknownSource), nested.warnings)
        assertTrue(nested.markdown.contains("> $passage [ref:S1]\n\nFabricated requirement"))
        assertFalse("[ref:S99]" in nested.markdown)

        val chineseAndQuoted = validateLearningAnswer(
            "> \"$passage\" [ref:S1]\n「The window defines the available receive capacity.」(RFC 9293) [ref:S1]\n" +
                "「Fabricated Chinese quote.」(RFC 9293) [ref:S1]",
            index,
            listOf(source)
        )
        assertEquals(2, LEARNING_REFERENCE_MARKER.findAll(chineseAndQuoted.markdown).count())
        assertTrue(LearningCitationWarning.UnverifiedQuotation in chineseAndQuoted.warnings)

        val figureHtml = """<figure id="figure-1"><pre>TCP Header Format</pre></figure><p>Other window text</p>"""
        assertEquals(
            LearningExcerpt("TCP Header Format", "figure-1"),
            selectLearningExcerpt(figureHtml, false, "figure-1", listOf("window"), 200)
        )
    }

    private fun assertSnapshotRejected(expected: ReferenceIndexIdentity, sources: List<LearningSource>) {
        val result = validateLearningAnswer("Window [ref:S1]", expected, sources)
        assertEquals(setOf(LearningCitationWarning.SnapshotMismatch), result.warnings)
        assertTrue(result.citations.isEmpty())
        assertFalse("[ref:" in result.markdown)
    }
}
