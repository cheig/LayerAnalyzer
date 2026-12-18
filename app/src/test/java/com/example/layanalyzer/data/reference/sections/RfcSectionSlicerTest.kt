package com.example.layanalyzer.data.reference.sections

import com.example.layanalyzer.data.reference.OptionalExternalReferenceTest
import com.example.layanalyzer.data.reference.ReferenceJson
import com.example.layanalyzer.data.reference.arrayValue
import com.example.layanalyzer.data.reference.objectValue
import com.example.layanalyzer.data.reference.download.finishSha256
import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder

class RfcSectionSlicerTest {
    @get:Rule val directory = TemporaryFolder()

    @Test
    fun buildsNavigableHtmlFromOwnSectionAndAnchorTextWithoutActiveContent() {
        val source = directory.newFile("source.html").apply { writeText("""
            <!doctype html><html><body><p>Copyright and attribution</p>
            <section id="section-2"><h2>2. <a href="#section-2">Heading</a></h2>
            <p id="section-2-1">Full <b>width</b> Ａ &amp; value. <a href="#child">Go</a></p>
            <script>alert('unsafe')</script><img src="https://test.invalid/pixel" onerror="attack()">
            <table id="table-1"><tr><td colspan="2" onclick="attack()">Table value</td></tr></table>
            <section id="child"><h3>2.1 Inner</h3><p id="dup">Child text only</p><span id="dup">Repeat</span>
            <a href="https://test.invalid/">External link</a></section>
            </section></body></html>
        """.trimIndent()) }
        val sections = slices(source, "rfc_html")
        assertEquals(listOf("front-matter", "2", "2.1"), sections.map { it.sectionId })
        assertEquals("Heading", sections[1].title)
        assertEquals(referenceTextHash("Full width A & value. Go"),
            sections[1].positions.single { it.anchor == "section-2-1" }.normalizedTextHash)
        assertEquals("Table 1", sections[1].positions.single { it.anchor == "table-1" }.tableId)
        assertTrue(sections.last().positions.none { it.anchor == "dup" })
        val output = File(directory.root, "sections/2.html").readText()
        assertTrue(output.contains("href=\"ref://anchor/child\""))
        assertTrue(output.contains("colspan=\"2\""))
        for (hidden in listOf("alert(", "attack()", "https://test.invalid", "Child text only")) assertFalse(output.contains(hidden))
        assertTrue(File(directory.root, "sections/front-matter.txt").readText().contains("Copyright and attribution"))
    }

    @Test
    fun textUsesBodyHeadingsAndKeepsNewlinesAndAttribution() {
        val source = directory.newFile("source.txt").apply { writeText("""
            Fictional RFC and copyright
            1.  Topics
            2.  More topics ........ 23
            1.  Topics
            Keep  column  gaps
            See section 1.1 and & values.
            1.1.  Details
            A  B
            Appendix A.  Examples
            Reconstructed text
        """.trimIndent()) }
        val sections = slices(source, "rfc_txt")
        assertEquals(listOf("front-matter", "1", "1.1", "A"), sections.map { it.sectionId })
        assertTrue(File(directory.root, "sections/1.txt").readText().startsWith("1.  Topics\nKeep  column  gaps\n"))
        assertTrue(File(directory.root, "sections/1.html").readText().contains("<a href=\"ref://section/1.1\">section 1.1</a> and &amp;"))
        assertTrue(File(directory.root, "sections/front-matter.txt").readText().startsWith("Fictional RFC and copyright"))
    }

    @Category(OptionalExternalReferenceTest::class)
    @Test
    fun pinnedRfcReproducesReviewedAnchorHashesInLocalHtml() {
        val sources = System.getenv("LAYANALYZER_S5_RFC_DIR")
        assumeTrue("Points to two locally acquired RFC Editor files", !sources.isNullOrBlank())
        val html = File(sources, "rfc9293.html")
        val txt = File(sources, "rfc9293.txt")
        assertEquals("0be501b21b790ae4fa1db0cfe3d3ee935a94f69dc8e0ef7e32a04250eaa30f13", hash(html))
        assertEquals("6d9ac8be4b0286f8c3d337addf442b2eb6a9b14e1366594ea7fbc273f93dc2d9", hash(txt))
        val sections = slices(html, "rfc_html")
        val root = generateSequence(File(".").canonicalFile) { it.parentFile }
            .first { File(it, "tools/protocol_reference/source_lock.json").isFile }
        val mappings = File(root, "tools/protocol_reference/curated_mappings/tcp.json")
        val bindings = ReferenceJson.decode(mappings.readBytes()).objectValue()["mappings"].arrayValue(100)
            .flatMap { it.objectValue()["targets"].arrayValue(10) }.map { it.objectValue() }
        val targets = bindings.map { it["location"].objectValue() }
        assertEquals(28, targets.size)
        for (target in targets) {
            val id = target["sectionId"]
            val anchor = target["htmlAnchor"]
            val section = sections.single { it.sectionId == id }
            val position = section.positions.single { it.anchor == anchor }
            assertEquals("section $id", target["sectionTitle"], section.title)
            assertEquals("anchor $anchor", target["normalizedTextHash"], position.normalizedTextHash)
            assertTrue(File(directory.root, "sections/${section.htmlName}").readText().contains("id=\"$anchor\""))
        }
        val header = RfcTcpHeaderPositions.read(File(directory.root, "sections/3.1.html"))
        val primaryHeader = bindings.filter { it["isPrimary"] == true }.map { it["location"].objectValue() }
            .filter { it["sectionId"] == "3.1" && it["tableId"] == null }
        assertEquals(12, primaryHeader.size)
        for (target in primaryHeader) {
            assertTrue(target["locationId"] as String,
                header.matches(target["htmlAnchor"] as String, target["targetKind"] as String, target["bitRange"] as String))
        }
        assertFalse(header.matches("section-3.1-6.16.2", "paragraph", "bits 144..159"))
        assertFalse(header.matches("section-3.1-6.14.2.14.2", "bitfield", "bit 110 (ACK)"))
        assertFalse(header.matches("figure-1", "figure", "bits 0..127"))
        assertFalse(header.matches("figure-1", "figure", "option byte 0"))
        assertTrue(slices(txt, "rfc_txt").any { it.sectionId == "3.1" })
    }

    @Test
    fun sharedTextBoundariesAndDuplicateHeadings() {
        val path = "tools/protocol_reference/fixtures/rfc_text.json"
        val fixture = generateSequence(File(".").canonicalFile) { it.parentFile }
            .map { File(it, path) }.first { it.isFile }
        for (sample in ReferenceJson.decode(fixture.readBytes()).arrayValue(20)) {
            val case = sample.objectValue()
            val text = case["text"] as String
            val actual = slices(directory.newFile().apply { writeText(text) }, "rfc_txt")
                .filterNot { it.sectionId == "front-matter" }
            val expected = case["sections"].arrayValue(100).map { it.objectValue() }
            assertEquals(expected.size, actual.size)
            for ((section, target) in actual.zip(expected)) {
                assertEquals(target["sectionId"], section.sectionId)
                assertEquals(target["title"], section.title)
                assertEquals(target["normalizedTextHash"], section.positions.single().normalizedTextHash)
                val body = text.substring((target["characterOffset"] as Number).toInt(), (target["characterEnd"] as Number).toInt())
                assertEquals(body, File(directory.root, "sections/" + section.textName).readText())
            }
        }
    }

    private fun hash(file: File) = MessageDigest.getInstance("SHA-256").apply { update(file.readBytes()) }.finishSha256()

    private fun slices(source: File, format: String): List<ReferenceSection> = buildList {
        RfcSectionSlicer().slice(source, format, directory.root, {}) { section, _ -> add(section) }
    }
}
