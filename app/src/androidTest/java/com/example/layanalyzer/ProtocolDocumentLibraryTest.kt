package com.example.layanalyzer

import android.content.Intent
import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.reference.storage.ReferenceBookmarkPosition
import com.example.layanalyzer.data.reference.runtime.ReferencePreferences
import com.example.layanalyzer.data.reference.runtime.parseReferenceCatalogBaseUrl
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentPart
import com.example.layanalyzer.ui.components.ProtocolDocumentLibraryActivity
import com.example.layanalyzer.ui.components.referenceOriginalIntent
import com.example.layanalyzer.ui.components.readerRequest
import java.io.File
import java.nio.file.Files
import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolDocumentLibraryTest {
    @get:Rule val compose = createEmptyComposeRule()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun libraryFiltersDocumentsAndKeepsTheBookmarkAfterIndependentDeletion() {
        val app = context.applicationContext as LayerAnalyzerApplication
        val store = app.protocolReferenceDocuments
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "reference-library-").toFile()
        val body = File(work, "source.html").apply {
            writeText("""<html><body><section id="section-1"><h2>1 Original</h2><p id="saved">Owned sample.</p></section></body></html>""")
        }
        val fixture = fixtureReferenceDocument(body, "rfc_html")
        val document = fixture.copy(identity = fixture.identity.copy(editionId = "fixture-s6-library"),
            title = "S6 Library Fixture", version = "12.0")
        try {
            runBlocking {
                store.install(document, body) {}
                store.saveBookmark(document.identity, document.title, document.version,
                    ReferenceBookmarkPosition("1", "1", "Original", "saved"))
                val source = checkNotNull(store.openSource(document.identity))
                val open = referenceOriginalIntent(app, source)
                assertEquals(Intent.ACTION_VIEW, open.action)
                assertEquals("content", open.data?.scheme)
                assertEquals("text/html", open.type)
                assertEquals(Intent.FLAG_GRANT_READ_URI_PERMISSION, open.flags)
                val uri = checkNotNull(open.data)
                val provider = app.packageManager.resolveContentProvider(uri.authority!!, 0)
                assertNotNull(provider)
                assertFalse(provider!!.exported)
                assertEquals(body.readText(), app.contentResolver.openInputStream(uri)!!.bufferedReader().use { it.readText() })
                val usage = store.storageUsage()
                assertTrue(usage.sourceBytes >= body.length())
                assertTrue(usage.sectionBytes > 0)
                assertTrue(usage.databaseBytes > 0)
            }
            val intent = Intent(context, ProtocolDocumentLibraryActivity::class.java)
            ActivityScenario.launch<ProtocolDocumentLibraryActivity>(intent).use {
                val filter = context.getString(R.string.reference_library_filter)
                awaitText(filter)
                compose.onNodeWithText(filter).performTextInput("S6 Library Fixture")
                Espresso.closeSoftKeyboard()
                awaitText("S6 Library Fixture 12.0")
                compose.onNodeWithText("S6 Library Fixture 12.0").performScrollTo().assertIsDisplayed()
                val description = "S6 Library Fixture 12.0 · HTML"
                val actions = context.getString(R.string.reference_library_actions, description)
                compose.onNodeWithContentDescription(actions).performScrollTo().performClick()
                click(R.string.reference_remove_original)
                awaitText(description)
                click(R.string.delete)
                compose.waitUntil(10_000) { runBlocking { store.openSource(document.identity) == null } }
                compose.onNodeWithContentDescription(actions).performClick()
                val openOriginal = context.getString(R.string.reference_open_original)
                compose.waitUntil(10_000) { compose.onAllNodesWithText(openOriginal).fetchSemanticsNodes().isEmpty() }
                compose.onNodeWithText(context.getString(R.string.reference_read_offline)).assertIsDisplayed()
                click(R.string.reference_remove_sections)
                awaitText(description)
                click(R.string.delete)
                compose.waitUntil(10_000) { runBlocking { store.readerMode(document.identity) == null } }
                click(R.string.reference_bookmarks)
                val bookmark = "S6 Library Fixture · 12.0 · 1 Original"
                awaitText(bookmark)
                val request = runBlocking { store.bookmarks().single { it.identity == document.identity }.readerRequest() }
                assertEquals(document.identity, request.identity)
                assertEquals("saved", request.anchor)
                compose.onNodeWithText(bookmark).performClick()
                awaitText(context.getString(R.string.reference_body_missing))
                awaitText(context.getString(R.string.reference_saved_identity, document.identity.editionId,
                    document.identity.indexRevision, document.identity.artifactSha256))
            }
        } finally {
            runBlocking {
                store.bookmarks().filter { it.identity == document.identity }.forEach { store.removeBookmark(it.id) }
                store.remove(document.identity, ReferenceDocumentPart.Source)
                store.remove(document.identity, ReferenceDocumentPart.Sections)
            }
            work.deleteRecursively()
        }
    }

    @Test
    fun persistsIndependentPinsAndMirrorSettingsAndCanRestoreDefaults() = runBlocking {
        val name = "reference-prefs-${UUID.randomUUID()}"
        fun open() = ReferencePreferences(context.getSharedPreferences(name, Context.MODE_PRIVATE))
        try {
            val mirror = checkNotNull(parseReferenceCatalogBaseUrl(" https://mirror.example.invalid/references/ "))
            open().setMirror(mirror)
            open().setPreferredEdition("tcp", "ietf-rfc-9293-en")
            open().setPreferredEdition("nas-5gs", "3gpp-release-17-fixture")
            val reopened = open()
            assertEquals(mirror, reopened.mirror)
            assertEquals(mapOf("tcp" to "ietf-rfc-9293-en", "nas-5gs" to "3gpp-release-17-fixture"), reopened.preferredEditions())
            reopened.setPreferredEdition("tcp", null)
            reopened.setMirror(null)
            assertNull(open().mirror)
            assertEquals("3gpp-release-17-fixture", open().preferredEdition("nas-5gs"))
            assertNull(open().preferredEdition("tcp"))
            for (url in listOf("http://example.invalid", "https://user:pass@example.invalid",
                "https://example.invalid/?key=x", "https://example.invalid/#fragment", "https://example.invalid:8443")) {
                assertNull(parseReferenceCatalogBaseUrl(url))
            }
        } finally {
            context.deleteSharedPreferences(name)
        }
    }

    private fun click(resource: Int) {
        val label = context.getString(resource)
        awaitText(label)
        compose.onNodeWithText(label).performClick()
    }

    private fun awaitText(text: String) = compose.waitUntil(10_000) {
        compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
    }
}
