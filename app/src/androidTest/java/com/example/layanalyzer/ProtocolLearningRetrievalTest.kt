package com.example.layanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.ai.reference.LearningSourceScope
import com.example.layanalyzer.ai.reference.ProtocolLearningRetrieval
import com.example.layanalyzer.ai.reference.validateLearningAnswer
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentPart
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolLearningRetrievalTest {
    @Test
    fun readsOnlyTheSelectedInstalledIndexAndHonorsRemovalAndSourceRights() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "reference-learning-").toFile()
        try {
            val body = File(work, "source.html").apply {
                writeText("""<html><body><section id="one"><h2>1 Window</h2>
                    <p>The receive window constrains the number of unacknowledged bytes.</p>
                    </section></body></html>""")
            }
            val document = fixtureReferenceDocument(body, "rfc_html").copy(aiContextAllowed = true)
            val other = document.copy(identity = document.identity.copy(editionId = "other", indexRevision = 2))
            ReferenceDocumentStore(context, File(work, "store")).use { store ->
                val retrieval = ProtocolLearningRetrieval(store)
                store.install(other, body) {}
                val missing = retrieval.retrieve(document, null, field, "What limits the window?", 2000)
                assertEquals(LearningSourceScope.BodyMissing, missing.scope)
                store.install(document, body) {}
                val materials = retrieval.retrieve(document, null, field, "What limits the window?", 2000)
                assertEquals(LearningSourceScope.LocalExcerpts, materials.scope)
                val source = materials.sources.single()
                assertEquals(document.identity, source.citation.index)
                assertEquals("1", source.citation.sectionId)
                assertTrue(source.text.contains("unacknowledged bytes"))
                store.withReader(document.identity) { lease ->
                    assertEquals(lease?.section(source.citation.fileKey)?.htmlSha256, source.citation.sliceSha256)
                }
                val validated = validateLearningAnswer("Window [ref:S1] [ref:S99]", document.identity, materials.sources)
                assertEquals(listOf(source.citation), validated.citations)
                assertFalse("[ref:S99]" in validated.markdown)
                assertEquals(LearningSourceScope.RightsRestricted,
                    retrieval.retrieve(document.copy(aiContextAllowed = false), null, field, "window", 2000).scope)
                store.remove(document.identity, ReferenceDocumentPart.Sections)
                assertEquals(LearningSourceScope.BodyMissing,
                    retrieval.retrieve(document, null, field, "window", 2000).scope)
            }
        } finally {
            work.deleteRecursively()
        }
    }

    @Test
    fun includesLinkedClauseFromTheSameIndexWithoutFollowingAnotherHop() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "learning-linked-section-").toFile()
        try {
            val body = File(work, "source.html").apply {
                writeText("""
                    <html><body>
                    <section id="section-1"><h2>1 Window</h2>
                    <p>Window capacity has <a href="#exception">an exception</a>.</p></section>
                    <section id="section-2"><h2>2 Exceptions</h2>
                    <p id="exception">The exception is administrative. <a href="#section-3">See terminology</a>.</p></section>
                    <section id="section-3"><h2>3 Terminology</h2>
                    <p>Other terms.</p></section>
                    </body></html>
                """.trimIndent())
            }
            val document = fixtureReferenceDocument(body, "rfc_html").copy(aiContextAllowed = true)
            ReferenceDocumentStore(context, File(work, "store")).use { store ->
                store.install(document, body) {}
                val result = ProtocolLearningRetrieval(store).retrieve(document, null, field, "window capacity", 2000)
                assertEquals(listOf("1", "2"), result.sources.map { it.citation.sectionId })
                val related = result.sources.last()
                assertEquals(document.identity, related.citation.index)
                assertEquals("exception", related.citation.anchor)
                assertTrue("administrative" in related.text)
            }
        } finally {
            work.deleteRecursively()
        }
    }

    private val field = FieldReferenceContext("tcp.window_size_value", "Window", "FT_UINT16", false,
        "tcp", listOf("tcp", "tcp.window_size_value"), listOf("tcp"), emptyList(), "0.1",
        FieldReferenceSource.Frame(1, 1, 1), NativeReferenceIdentity(null, null))
}
