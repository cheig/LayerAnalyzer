package com.example.layanalyzer

import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.ai.client.AiModelCapabilities
import com.example.layanalyzer.ai.reference.LEARNING_REFERENCE_MARKER
import com.example.layanalyzer.ai.reference.LearningCitationWarning
import com.example.layanalyzer.ai.reference.LearningSourceScope
import com.example.layanalyzer.ai.reference.LearningTurnInput
import com.example.layanalyzer.ai.reference.LearningTurnResult
import com.example.layanalyzer.ai.reference.ProtocolLearningClient
import com.example.layanalyzer.ai.reference.ProtocolLearningRequest
import com.example.layanalyzer.ai.reference.ProtocolLearningResponse
import com.example.layanalyzer.ai.reference.ProtocolLearningRetrieval
import com.example.layanalyzer.ai.reference.ProtocolLearningService
import com.example.layanalyzer.ai.reference.learningTableLocation
import com.example.layanalyzer.data.reference.ReferenceJson
import com.example.layanalyzer.data.reference.arrayValue
import com.example.layanalyzer.data.reference.objectValue
import com.example.layanalyzer.data.reference.runtime.EditionLocation
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.model.AgentPrivacyMode
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import com.example.layanalyzer.ui.components.readerRequest
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.jsoup.Jsoup
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolLearningRfcTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext

    @Test
    fun opensEveryVerifiedCitationInTheFrozenTcpIndexes() = runBlocking {
        assumeTrue(InstrumentationRegistry.getArguments().getString("s7Accept") == "true")
        assertTrue(context.packageName.endsWith(".s7check") || context.packageName.endsWith(".s8check"))
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "learning-frozen-rfc-").toFile()
        try {
            ReferenceDocumentStore(context, File(work, "store")).use { store ->
                val html = frozenRfc9293.first().copy(aiContextAllowed = true)
                val text = frozenRfc9293.last().copy(aiContextAllowed = true)
                // The store verifies each source against its frozen hash before indexing.
                for (document in listOf(html, text)) {
                    val extension = document.format.removePrefix("rfc_")
                    val source = File(work, "source.$extension")
                    instrumentation.context.assets.open("protocol-reference-s7/rfc9293.$extension").use { input ->
                        source.outputStream().use { input.copyTo(it) }
                    }
                    store.install(document, source) {}
                }
                val client = CitationFixture()
                val service = ProtocolLearningService(ProtocolLearningRetrieval(store)::retrieve)
                val scenarios = listOf(
                    "tcp.window_size_value" to "What does the receive window in the TCP header mean?",
                    "tcp.option_kind" to "Explain Kind, Length, and Meaning for the Mandatory Option Set.",
                    "tcp.flags.ack" to "What does the ACK control bit mean?"
                )
                for ((abbreviation, question) in scenarios) {
                    val document = if (abbreviation == "tcp.flags.ack") text else html
                    val reviewed = if (document == html) reviewedLocation(abbreviation) else null
                    val exact = reviewed?.takeIf { store.locations(it)?.singleOrNull() == it }
                    val table = if (exact == null) store.learningTableLocation(listOfNotNull(reviewed)) else null
                    val preferred = exact ?: table
                    if (abbreviation != "tcp.flags.ack") assertNotNull("Local address for $abbreviation", preferred)
                    val field = FieldReferenceContext(abbreviation, abbreviation.substringAfterLast('.'), null, false,
                        "tcp", listOf("tcp", abbreviation), listOf("tcp"), emptyList(), "0.1",
                        FieldReferenceSource.Frame(1, 1, 1), NativeReferenceIdentity.current())
                    val result = service.answer(client, LearningTurnInput(abbreviation, field, document, preferred,
                        listOfNotNull(preferred?.sectionTitle), question, "en", AgentPrivacyMode.RedactedMetadata,
                        15_000, "fixture")) {}
                    val turn = (result as LearningTurnResult.Success).turn
                    assertEquals(LearningSourceScope.LocalExcerpts, turn.sourceScope)
                    assertTrue(turn.sources.isNotEmpty())
                    assertEquals(turn.sources, turn.answer.citations)
                    assertEquals(turn.sources.map { it.sourceId },
                        LEARNING_REFERENCE_MARKER.findAll(turn.answer.markdown).map { it.groupValues[1] }.toList())
                    assertEquals(setOf(LearningCitationWarning.UnknownSource, LearningCitationWarning.UnverifiedQuotation),
                        turn.answer.warnings)
                    if (preferred != null) assertEquals(preferred.anchor, turn.sources.first().anchor)
                    if (abbreviation == "tcp.option_kind") {
                        assertEquals("Table with its column headers", "3.1", client.tableSection)
                        assertTrue(turn.sources.any { it.sectionId == "3.1" && it.anchor == "table-1" })
                    }

                    val edition = requireNotNull(turn.edition)
                    store.withReader(edition.index) { reader ->
                        val lease = requireNotNull(reader)
                        for (citation in turn.answer.citations) {
                            val request = requireNotNull(edition.readerRequest(citation))
                            assertEquals(document.identity, request.identity)
                            val section = requireNotNull(lease.section(requireNotNull(request.fileKey)))
                            assertEquals(request.sectionId, section.id)
                            val sha = if (document == text) section.textSha256 else section.htmlSha256
                            assertEquals(request.expectedSliceSha256, sha)
                            val body = requireNotNull(lease.read(section.fileKey))
                            request.anchor?.let { assertNotNull(Jsoup.parse(body).getElementById(it)) }
                        }
                    }
                    instrumentation.sendStatus(2, Bundle().apply {
                        val retrieval = when {
                            exact != null -> "verified_position"
                            table != null -> "table_address"
                            else -> "section_search"
                        }
                        putString("s7_citation_case", listOf(abbreviation, document.format,
                            turn.answer.citations.size, turn.answer.warnings.size, retrieval).joinToString("|"))
                    })
                }
            }
        } finally {
            work.deleteRecursively()
        }
    }

    private fun reviewedLocation(abbreviation: String): EditionLocation {
        val shard = instrumentation.context.assets.open("protocol-reference-s7/tcp.json").use {
            ReferenceJson.decode(it.readBytes()).objectValue()
        }
        val field = shard["mappings"].arrayValue(256).map { it.objectValue() }.single {
            it["selector"].objectValue()["fieldAbbreviation"] == abbreviation
        }
        assertEquals("verified", field["status"])
        val primary = field["targets"].arrayValue(32).map { it.objectValue() }.single { it["isPrimary"] == true }
        return EditionLocation.from(primary["location"].objectValue())
    }

    private class CitationFixture : ProtocolLearningClient {
        override val id = "citation-acceptance-fixture"
        override val capabilities = AiModelCapabilities.OPENAI_COMPATIBLE_DEFAULT
        var tableSection: String? = null
            private set

        override suspend fun answer(
            request: ProtocolLearningRequest, onDelta: suspend (String) -> Unit
        ): ProtocolLearningResponse {
            val sources = JSONObject(request.input).getJSONArray("referenceExcerpts")
            tableSection = null
            val markdown = buildString {
                for (index in 0 until sources.length()) {
                    val source = sources.getJSONObject(index)
                    if ("<th>Kind</th>" in source.getString("excerpt")) tableSection = source.getString("section")
                    appendLine("Fixture reference [ref:${source.getString("id")}].")
                }
                appendLine("Unknown reference [ref:S99].")
                appendLine("“A deliberately invented fixture quotation.” — [ref:S1]")
            }
            onDelta(markdown)
            return ProtocolLearningResponse.Markdown(markdown)
        }

        override fun cancel(requestId: String) = Unit
    }
}
