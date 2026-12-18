package com.example.layanalyzer

import android.util.Base64
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.reference.sections.DocxSectionSlicer
import com.example.layanalyzer.data.reference.sections.ReferenceSection
import com.example.layanalyzer.data.reference.sections.referenceTextHash
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolReferenceDocxTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun slicesNumberedHeadingsAnnexReferencesMediaAndFootnotes() = withFixture { work ->
        val source = File(work, "fixture.docx")
        val body = """
            ${paragraph("Heading1", "1 Test chapter")}
            <w:p><w:r><w:t>See sub</w:t></w:r><w:r><w:t>clause 1.2a &amp; Annex A.</w:t><w:footnoteReference w:id="2"/></w:r></w:p>
            <w:p><w:r><w:drawing><a:blip r:embed="png"/><a:blip r:embed="wmf"/><a:blip r:embed="missing"/></w:drawing></w:r></w:p>
            ${paragraph("H2", "1.2a Text &lt;script&gt;")}
            ${paragraph("Heading3", "1.2a.1 Child")}
            ${paragraph("heading1", "Annex A: Examples")}
            ${paragraph("H2", "A.1 Annex item")}
            ${paragraph("H2", "1.2a Duplicate printed identifier")}
        """.trimIndent()
        archive(source, body,
            "word/_rels/document.xml.rels" to relations().toByteArray(),
            "word/footnotes.xml" to """<w:footnotes xmlns:w="$WORD"><w:footnote w:id="2"><w:p><w:r><w:t>Fixture footnote.</w:t></w:r></w:p></w:footnote></w:footnotes>""".toByteArray(),
            "word/media/picture.png" to png(),
            "word/media/vector.wmf" to byteArrayOf(1),
            "word/media/unused.png" to png()
        )
        val slices = ArrayList<ReferenceSection>()
        val output = File(work, "output")
        DocxSectionSlicer().slice(source, output, {}) { section, _ -> slices.add(section) }
        assertEquals(listOf("1", "1.2a", "1.2a.1", "A", "A.1", "1.2a"), slices.map { it.sectionId })
        assertEquals(listOf(1, 2, 3, 1, 2, 2), slices.map { it.level })
        assertEquals("Examples", slices[3].title)
        assertNotEquals(slices[1].id, slices.last().id)
        val chapter = File(output, "sections/1.html").readText()
        assertTrue(chapter.contains("href=\"ref://section/1.2a\""))
        assertTrue(chapter.contains("href=\"#footnote-2\""))
        assertTrue(chapter.contains("Fixture footnote."))
        assertTrue(chapter.contains("../media/image-1.png"))
        assertTrue(chapter.contains("[Vector image.") && chapter.contains("[Image unavailable]"))
        assertEquals(listOf("image-1.png"), File(output, "media").list()?.toList())
        assertTrue(File(output, "sections/1.2a.html").readText().contains("&lt;script&gt;"))
        assertTrue(File(output, "sections/1.txt").readText().contains("Fixture footnote."))
        assertEquals(referenceTextHash("1 Test chapter\nSee subclause 1.2a & Annex A.\n"), slices.first().positions.single().normalizedTextHash)
    }

    @Test
    fun webViewRendersColspanRowspanAndIndependentCells() = withFixture { work ->
        val source = File(work, "fixture.docx")
        val body = """
            ${paragraph("Heading1", "1 Example")}
            ${paragraph("Caption", "Table 1-1: Example grid")}
            <w:tbl>
              <w:tr>${cell("L", 2, "restart")}${cell("R1", 1, null)}</w:tr>
              <w:tr>${cell("", 2, "")}${cell("R2", 1, null)}</w:tr>
              <w:tr>${cell("R3", 3, null)}</w:tr>
            </w:tbl>
            ${paragraph("Caption", "Table 1.1-2: Numbered grid")}
            <w:tbl><w:tr>${cell("Value", 1, null)}</w:tr></w:tbl>
        """.trimIndent()
        archive(source, body)
        val output = File(work, "output")
        val sections = ArrayList<ReferenceSection>()
        DocxSectionSlicer().slice(source, output, {}) { section, _ -> sections.add(section) }
        val tables = sections.single().positions.filter { it.kind == "table" }
        assertEquals(listOf("1-1", "1.1-2"), tables.map { it.tableId })
        assertEquals(referenceTextHash("LR1R2R3"), tables.first().normalizedTextHash)
        assertEquals(referenceTextHash("Value"), tables.last().normalizedTextHash)
        val html = File(output, "sections/1.html").readText()
        val values = runBlocking { inspectTable(html) }
        assertEquals("[3,2,2,1,3,\"R2\"]", values)
    }

    @Test
    fun rejectsMalformedDocxXmlDoctypeAndUnsafeEntries() = withFixture { work ->
        val source = File(work, "fixture.docx")
        val output = File(work, "output")
        for (document in listOf("<broken>", "<!DOCTYPE w:document>" + xml(paragraph("Heading1", "1 Example")),
            xml(paragraph("Normal", "Missing headings")))) {
            writeZip(source, "word/document.xml" to document.toByteArray())
            assertTrue(runCatching { DocxSectionSlicer().slice(source, output, {}) { _, _ -> } }.exceptionOrNull() is IOException)
        }
        archive(source, paragraph("Heading1", "1 Example"), "../outside.png" to png())
        assertTrue(runCatching { DocxSectionSlicer().slice(source, output, {}) { _, _ -> } }.exceptionOrNull() is IOException)
        assertFalse(File(work, "outside.png").exists())
    }

    @Test
    fun ignoresNestedTextBoxStyleAndAlternateContentFallback() = withFixture { work ->
        val source = File(work, "nested.docx")
        val output = File(work, "output")
        val body = """
            <w:p>
              <w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
              <w:r><w:t>1 Outer heading</w:t></w:r>
              <w:r><w:drawing><w:txbxContent><w:p><w:pPr><w:pStyle w:val="Normal"/></w:pPr><w:r><w:t>box</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r>
            </w:p>
            <w:p>
              <w:pPr><w:pStyle w:val="Normal"/></w:pPr>
              <mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">
                <mc:Choice Requires="wps"><w:r><w:t>Primary text.</w:t></w:r></mc:Choice>
                <mc:Fallback><w:r><w:t>Fallback duplicate.</w:t></w:r></mc:Fallback>
              </mc:AlternateContent>
            </w:p>
        """.trimIndent()
        archive(source, body)
        val slices = ArrayList<ReferenceSection>()
        DocxSectionSlicer().slice(source, output, {}) { section, _ -> slices.add(section) }
        assertEquals(listOf("1"), slices.map { it.sectionId })
        val text = File(output, "sections/1.txt").readText()
        assertTrue("Primary text." in text)
        assertFalse("Fallback duplicate." in text)
    }

    private fun withFixture(block: (File) -> Unit) {
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "docx-test-").toFile()
        try { block(work) } finally { work.deleteRecursively() }
    }

    private suspend fun inspectTable(html: String): String = withContext(Dispatchers.Main) {
        val values = CompletableDeferred<String>()
        val web = WebView(context)
        try {
            web.settings.apply {
                javaScriptEnabled = true
                blockNetworkLoads = true
                allowFileAccess = false
                allowContentAccess = false
            }
            web.webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView, url: String) {
                    view.evaluateJavascript("""(() => {const t=document.querySelector('.table-scroll table');
                        return [t.rows.length,t.rows[0].cells[0].colSpan,t.rows[0].cells[0].rowSpan,
                        t.rows[1].cells.length,t.rows[2].cells[0].colSpan,t.rows[1].cells[0].textContent.trim()]})()"""
                    ) { values.complete(it) }
                }
            }
            web.loadDataWithBaseURL("https://appassets.androidplatform.net/fixture/", html, "text/html", "UTF-8", null)
            withTimeout(15_000) { values.await() }
        } finally {
            web.destroy()
        }
    }

    private fun cell(value: String, span: Int, merge: String?): String {
        val vertical = when (merge) {
            null -> ""
            "" -> "<w:vMerge/>"
            else -> "<w:vMerge w:val=\"$merge\"/>"
        }
        return "<w:tc><w:tcPr><w:gridSpan w:val=\"$span\"/>$vertical</w:tcPr>${paragraph("Normal", value)}</w:tc>"
    }

    private fun paragraph(style: String, text: String) =
        "<w:p><w:pPr><w:pStyle w:val=\"$style\"/></w:pPr><w:r><w:t>$text</w:t></w:r></w:p>"

    private fun relations() = """<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
      <Relationship Id="png" Target="media/picture.png" Type="$REL/image"/>
      <Relationship Id="wmf" Target="media/vector.wmf" Type="$REL/image"/>
      <Relationship Id="missing" Target="media/absent.png" Type="$REL/image"/>
    </Relationships>"""

    private fun png() = Base64.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a3yoAAAAASUVORK5CYII=", Base64.DEFAULT)

    private fun xml(body: String) = """<w:document xmlns:w="$WORD" xmlns:r="$REL" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><w:body>$body</w:body></w:document>"""

    private fun archive(path: File, body: String, vararg entries: Pair<String, ByteArray>) =
        writeZip(path, "word/document.xml" to xml(body).toByteArray(), *entries)

    private fun writeZip(path: File, vararg entries: Pair<String, ByteArray>) {
        ZipOutputStream(path.outputStream().buffered()).use { zip ->
            for ((name, contents) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(contents)
                zip.closeEntry()
            }
        }
    }

    private companion object {
        const val WORD = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        const val REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    }
}
