package com.example.layanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.reference.ReferenceSearchQuery
import com.example.layanalyzer.data.reference.ReferenceSearchRepository
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolReferenceSearchTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun searchesFixedQueriesAliasesSymbolsAndRanksTheRequestedVersionFirst() = withWork { work ->
        val body = html(work)
        val document = fixtureReferenceDocument(body, "rfc_html")
        val other = document.copy(identity = document.identity.copy(editionId = "another-edition", indexRevision = 2))
        ReferenceDocumentStore(context, File(work, "store")).use { store ->
            store.install(document, body) {}
            store.install(other, body) {}
            val search = ReferenceSearchRepository(store)
            // Self-owned fixed evaluation input. The six expected terms and sections are the denominator.
            val queries = listOf("window" to "1", "窗口" to "1", "tcp.srcport" to "2",
                "源端口" to "2", "Café" to "3", "S-NSSAI" to "4")
            var hits = 0
            for ((query, expected) in queries) {
                val page = search.search(ReferenceSearchQuery(query, listOf(document.identity, other.identity),
                    fieldName = query))
                assertTrue(page.results.isNotEmpty())
                assertEquals(document.identity, page.results.first().identity)
                if (page.results.take(5).any { it.sectionId == expected && it.identity == document.identity }) hits++
                assertTrue(page.results.first().matchedTerms.isNotEmpty())
            }
            assertEquals(6, hits)
            assertEquals("1", search.search(ReferenceSearchQuery("window", listOf(document.identity))).results.first().sectionId)
            val english = search.search(ReferenceSearchQuery("window", listOf(document.identity)))
            assertTrue(english.results.first().snippet.contains('\u0001'))
            assertEquals(emptyList<Any>(), search.search(ReferenceSearchQuery("  ", listOf(document.identity))).results)
            assertTrue(search.search(ReferenceSearchQuery("window", listOf(document.identity.copy(indexRevision = 999))))
                .availableIndexes.isEmpty())
        }
    }

    @Test
    fun paginatesWithoutRepeatsAndTreatsFtsSyntaxAsText() = withWork { work ->
        val body = html(work)
        val document = fixtureReferenceDocument(body, "rfc_html")
        ReferenceDocumentStore(context, File(work, "store")).use { store ->
            store.install(document, body) {}
            val repository = ReferenceSearchRepository(store)
            val query = ReferenceSearchQuery("pagination", listOf(document.identity), limit = 7)
            val results = mutableListOf<String>()
            var offset = 0
            do {
                val page = repository.search(query.copy(offset = offset))
                results.addAll(page.results.map { it.chunkId })
                offset += query.limit
            } while (page.hasMore)
            assertEquals(45, results.size)
            assertEquals(45, results.distinct().size)
            for (text in listOf("\" OR * NEAR ( - : '", "tcp.srcport [0:2]", "window') OR 1=1 --", "NOT")) {
                val page = repository.search(query.copy(text = text))
                assertTrue(page.results.all { it.identity == document.identity })
            }
            assertFalse(repository.search(query).results.isEmpty())
        }
    }

    @Test
    fun repeatedPrintedSectionIdsKeepDistinctChunks() = withWork { work ->
        val body = File(work, "source.html").apply {
            writeText("""<!doctype html><html><body>
                <section id="one"><h2>1 Duplicate</h2><p>needle first occurrence</p></section>
                <section id="two"><h2>1 Duplicate</h2><p>needle second occurrence</p></section>
                </body></html>""")
        }
        val document = fixtureReferenceDocument(body, "rfc_html")
        ReferenceDocumentStore(context, File(work, "store")).use { store ->
            store.install(document, body) {}
            val page = ReferenceSearchRepository(store).search(ReferenceSearchQuery("needle", listOf(document.identity)))
            assertEquals(listOf("1", "1"), page.results.map { it.sectionId })
            assertEquals(2, page.results.map { it.chunkId }.distinct().size)
            store.withReader(document.identity) { reader ->
                assertEquals(null, reader!!.uniqueSection("1"))
                assertTrue(page.results.all { reader.read(it.chunkId) != null })
            }
        }
    }

    private fun html(work: File) = File(work, "source.html").apply {
        val extra = (10..54).joinToString("") { number ->
            """<section id="section-$number"><h2>$number Pagination</h2><p>pagination sample $number</p></section>"""
        }
        writeText("""<!doctype html><html><body>
            <section id="section-1"><h2>1 Window</h2><p>TCP window defines the available capacity.</p></section>
            <section id="section-2"><h2>2 Source port</h2><p>tcp.srcport source port number</p></section>
            <section id="section-3"><h2>3 Café</h2><p>Café unicode example</p></section>
            <section id="section-4"><h2>4 S-NSSAI</h2><p>S-NSSAI slice example</p></section>
            <section id="section-5"><h2>5 Appendix</h2><p>A reference to window.</p></section>
            $extra</body></html>""")
    }

    private fun withWork(block: suspend (File) -> Unit) = runBlocking {
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "reference-search-").toFile()
        try { block(work) } finally { work.deleteRecursively() }
    }
}
