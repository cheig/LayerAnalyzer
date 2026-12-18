package com.example.layanalyzer

import android.graphics.pdf.PdfDocument
import android.net.Uri
import android.webkit.WebResourceRequest
import androidx.activity.ComponentActivity
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.example.layanalyzer.data.reference.download.finishSha256
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.ui.components.OfflineReferenceWebClient
import com.example.layanalyzer.ui.components.PdfReferencePage
import com.example.layanalyzer.ui.components.ProtocolDocumentScreen
import com.example.layanalyzer.ui.components.ProtocolReferenceSearchScreen
import com.example.layanalyzer.ui.components.ReferenceReaderRequest
import com.example.layanalyzer.ui.components.ReferenceSectionLink
import com.example.layanalyzer.ui.components.offlineReferenceHtml
import com.example.layanalyzer.ui.components.offlineReferenceWebView
import com.example.layanalyzer.ui.components.renderReferencePdfPage
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolDocumentReaderTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun offlineHtmlOpensTheRequestedAnchorAndRestoresNavigation() {
        val context = compose.activity
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "reference-reader-").toFile()
        val body = File(work, "source.html").apply {
            writeText("""<!doctype html><html><body>
                <section id="section-1"><h2>1 First clause</h2><p id="start">Open this paragraph.</p>
                <a href="#destination">Other clause</a></section>
                <section id="section-2"><h2>2 Second clause</h2><p id="destination">Next clause text.</p></section>
                </body></html>""")
        }
        val document = fixtureReferenceDocument(body, "rfc_html")
        val store = ReferenceDocumentStore(context.applicationContext, File(work, "store"))
        val visible = AtomicInteger()
        try {
            runBlocking { store.install(document, body) {} }
            val restoration = StateRestorationTester(compose)
            restoration.setContent {
                MaterialTheme(colorScheme = darkColorScheme()) {
                    ProtocolDocumentScreen(store, ReferenceReaderRequest(document, "1", anchor = "start"),
                        onClose = {}, onVisible = { visible.incrementAndGet() })
                }
            }
            compose.waitUntil(15_000) { visible.get() >= 1 }
            compose.onNodeWithText("1 First clause").assertIsDisplayed()
            compose.onNodeWithText(context.getString(R.string.reference_add_bookmark)).performClick()
            compose.waitUntil(10_000) { runBlocking { store.bookmarks().singleOrNull()?.position?.anchor == "start" } }
            compose.onNodeWithText(context.getString(R.string.reference_larger_text)).performClick()
            compose.onNodeWithText(context.getString(R.string.reference_next_section)).performClick()
            compose.waitUntil(15_000) { visible.get() >= 2 }
            compose.onNodeWithText("2 Second clause").assertIsDisplayed()
            restoration.emulateSavedInstanceStateRestore()
            compose.waitUntil(15_000) { visible.get() >= 3 }
            compose.onNodeWithText("2 Second clause").assertIsDisplayed()
            compose.runOnUiThread { context.onBackPressedDispatcher.onBackPressed() }
            compose.waitUntil(15_000) { visible.get() >= 4 }
            compose.onNodeWithText("1 First clause").assertIsDisplayed()
        } finally {
            store.close()
            work.deleteRecursively()
        }
    }

    @Test
    fun textReaderKeepsSpacesAndDoesNotReplaceAMissingHistoricalVersion() = runBlocking {
        val context = compose.activity
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "reference-txt-").toFile()
        try {
            val text = "1.  Header\n\n  +---+       +---+\n  | A |       | B |\n"
            val body = File(work, "source.txt").apply { writeText(text) }
            val document = fixtureReferenceDocument(body, "rfc_txt")
            ReferenceDocumentStore(context, File(work, "store")).use { store ->
                store.install(document, body) {}
                store.withReader(document.identity) { reader ->
                    assertEquals("rfc_txt", reader!!.format)
                    assertEquals(text, reader.read("1"))
                }
                store.withReader(document.identity.copy(indexRevision = 2)) { assertNull(it) }
            }
        } finally { work.deleteRecursively() }
    }

    @Test
    fun searchShowsAMatchedSnippetAndOpensTheSameInstalledChunk() {
        val context = compose.activity
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "reference-search-ui-").toFile()
        val document = fixtureReferenceDocument(File(work, "source.html").apply {
            writeText("""<html><body><section id="section-1"><h2>1 Window</h2><p>window capacity</p></section></body></html>""")
        }, "rfc_html")
        val store = ReferenceDocumentStore(context, File(work, "store"))
        val opened = AtomicReference<ReferenceReaderRequest?>()
        try {
            runBlocking { store.install(document, File(work, "source.html")) {} }
            compose.setContent {
                MaterialTheme {
                    ProtocolReferenceSearchScreen(store, null, ReferenceReaderRequest(document), "窗口",
                        onClose = {}, onOpen = { opened.set(it) })
                }
            }
            compose.waitUntil(10_000) { compose.onAllNodes(androidx.compose.ui.test.hasText("1 Window"))
                .fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithText("1 Window").performClick()
            assertEquals(document.identity, opened.get()?.identity)
            assertEquals("1", opened.get()?.fileKey)
        } finally {
            store.close()
            work.deleteRecursively()
        }
    }

    @Test
    fun webViewPermitsOnlyTheRequestedPageLocalMediaAndSectionLinks() {
        val rendered = offlineReferenceHtml(
            """<html><head></head><body><a href="ref://anchor/para-2">Other clause</a></body></html>""",
            mapOf("para-2" to "2"), "#000000", "#ffffff", "#7788ff", dark = true
        )
        val page = rendered.toString(Charsets.UTF_8)
        assertTrue(page.contains("ref://section/2#para-2"))
        assertTrue(page.contains("color-scheme:dark"))
        assertTrue(page.contains("overflow-x:auto"))
        val links = mutableListOf<ReferenceSectionLink>()
        val client = OfflineReferenceWebClient("1", rendered, { null }, links::add) {}
        val allowed = Uri.parse(client.url("first"))
        assertEquals(page, client.response(allowed, "GET", true).data.bufferedReader().use { it.readText() })
        for (url in listOf("https://www.rfc-editor.org", "file:///data/private", "content://anything/x",
            "https://appassets.androidplatform.net/reader/sections/2.html",
            "https://appassets.androidplatform.net/reader/sections/%31.html",
            "https://appassets.androidplatform.net/reader/media/../source.txt")) {
            assertEquals(403, client.response(Uri.parse(url), "GET", true).statusCode)
            assertEquals(403, client.response(Uri.parse(url), "GET", false).statusCode)
        }
        assertEquals(403, client.response(allowed, "POST", true).statusCode)
        compose.runOnUiThread {
            val view = offlineReferenceWebView(compose.activity, client)
            try {
                assertFalse(view.settings.javaScriptEnabled)
                assertFalse(view.settings.allowFileAccess)
                assertFalse(view.settings.allowContentAccess)
                assertTrue(view.settings.blockNetworkLoads)
                assertTrue(client.shouldOverrideUrlLoading(view, Request("https://www.rfc-editor.org")))
                assertTrue(client.shouldOverrideUrlLoading(view, Request("ref://section/2#para-2")))
                assertFalse(client.shouldOverrideUrlLoading(view, Request("https://appassets.androidplatform.net/reader/sections/1.html#footnote-2")))
                assertTrue(client.shouldOverrideUrlLoading(view, Request("https://appassets.androidplatform.net/reader/sections/2.html#footnote-2")))
                assertTrue(client.shouldOverrideUrlLoading(view, Request("ref://section/3", mainFrame = false)))
                assertEquals(listOf(ReferenceSectionLink("2", "para-2")), links)
                assertNull(ReferenceSectionLink.parse(Uri.parse("ref://section/%2e%2e")))
            } finally { view.destroy() }
        }
    }

    @Test
    fun searchClearsInheritedSliceSha256WhenOpeningResultWithoutCatalog() {
        val context = compose.activity
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "reference-search-slice-").toFile()
        val document = fixtureReferenceDocument(File(work, "source.html").apply {
            writeText("""<html><body><section id="section-1"><h2>1 Window</h2><p>window capacity</p></section></body></html>""")
        }, "rfc_html")
        val store = ReferenceDocumentStore(context, File(work, "store"))
        val opened = AtomicReference<ReferenceReaderRequest?>()
        try {
            runBlocking { store.install(document, File(work, "source.html")) {} }
            compose.setContent {
                MaterialTheme {
                    ProtocolReferenceSearchScreen(
                        store,
                        null,
                        ReferenceReaderRequest(document).copy(expectedSliceSha256 = "a".repeat(64)),
                        "window",
                        onClose = {},
                        onOpen = { opened.set(it) }
                    )
                }
            }
            compose.waitUntil(10_000) {
                compose.onAllNodes(androidx.compose.ui.test.hasText("1 Window")).fetchSemanticsNodes().isNotEmpty()
            }
            compose.onNodeWithText("1 Window").performClick()
            assertNull(opened.get()?.expectedSliceSha256)
            assertEquals("1", opened.get()?.fileKey)
        } finally {
            store.close()
            work.deleteRecursively()
        }
    }

    @Test
    fun pdfOpensOnlyAnExistingPhysicalPage() {
        val file = File.createTempFile("reference-pdf-", ".pdf", compose.activity.cacheDir)
        try {
            val pdf = PdfDocument()
            try {
                for (number in 1..2) {
                    val page = pdf.startPage(PdfDocument.PageInfo.Builder(400, 300, number).create())
                    page.canvas.drawColor(android.graphics.Color.WHITE)
                    pdf.finishPage(page)
                }
                file.outputStream().use(pdf::writeTo)
            } finally { pdf.close() }
            val page = renderReferencePdfPage(file, 1) as PdfReferencePage.Ready
            assertEquals(2, page.pageCount)
            assertEquals(800, page.bitmap.width)
            page.bitmap.recycle()
            assertEquals(PdfReferencePage.Unavailable, renderReferencePdfPage(file, 2))
        } finally { file.delete() }
    }

    private class Request(url: String, private val mainFrame: Boolean = true) : WebResourceRequest {
        private val address = Uri.parse(url)
        override fun getUrl() = address
        override fun isForMainFrame() = mainFrame
        override fun isRedirect() = false
        override fun hasGesture() = true
        override fun getMethod() = "GET"
        override fun getRequestHeaders() = emptyMap<String, String>()
    }
}

internal fun fixtureReferenceDocument(file: File, format: String, edition: String = "fixture-edition", revision: Long = 1) :
    ReferenceDocumentArtifact {
    val hash = MessageDigest.getInstance("SHA-256").apply { update(file.readBytes()) }.finishSha256()
    val size = file.length().toInt()
    val resource = ReferenceResource("https://www.rfc-editor.org/example", "none", size, hash, size, hash)
    return ReferenceDocumentArtifact(ReferenceIndexIdentity(edition, hash, revision), "Fixture", "1", null,
        format, "structure_only", "document_available", resource, resource)
}
