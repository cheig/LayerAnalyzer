package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.text.TextLayoutResult
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.example.layanalyzer.ai.agent.AgentSettings
import com.example.layanalyzer.ai.agent.MutableAgentSettingsStore
import com.example.layanalyzer.ai.client.AiModelCapabilities
import com.example.layanalyzer.ai.reference.ProtocolLearningClient
import com.example.layanalyzer.ai.reference.ProtocolLearningHistory
import com.example.layanalyzer.ai.reference.ProtocolLearningRequest
import com.example.layanalyzer.ai.reference.ProtocolLearningResponse
import com.example.layanalyzer.ai.reference.ProtocolLearningRetrieval
import com.example.layanalyzer.ai.reference.ProtocolLearningService
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentPart
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.data.reference.storage.ReferenceRemoval
import com.example.layanalyzer.model.AgentPrivacyMode
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import com.example.layanalyzer.ui.components.ProtocolDocumentScreen
import com.example.layanalyzer.ui.components.ProtocolLearningScreen
import com.example.layanalyzer.ui.components.ReferenceReaderRequest
import com.example.layanalyzer.viewmodel.LearningQuestion
import com.example.layanalyzer.viewmodel.LearningScreenError
import com.example.layanalyzer.viewmodel.LearningTarget
import com.example.layanalyzer.viewmodel.ProtocolLearningViewModel
import java.io.File
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolLearningScreenTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun switchesVersionDuringStreamingAndOpensTheSavedSliceFromTheInlineLink() {
        val context = compose.activity
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "learning-ui-").toFile()
        ReferenceDocumentStore(context, File(work, "docs")).use { store ->
            try {
                val oldBody = body(work, "one")
                val newBody = body(work, "two")
                val old = fixtureReferenceDocument(oldBody, "rfc_html").copy(aiContextAllowed = true)
                val second = fixtureReferenceDocument(newBody, "rfc_html")
                val newer = second.copy(
                    identity = second.identity.copy(editionId = "fixture-2", indexRevision = 2),
                    version = "2", aiContextAllowed = true
                )
                runBlocking {
                    store.install(old, oldBody) {}
                    store.install(newer, newBody) {}
                }
                val settings = TestSettings()
                val client = TestClient()
                val saved = ProtocolLearningHistory(File(work, "history"))
                val factory = viewModelFactory {
                    initializer {
                        ProtocolLearningViewModel(field, null, settings,
                            ProtocolLearningService(ProtocolLearningRetrieval(store)::retrieve), saved,
                            { client },
                            { selected ->
                                val doc = if (selected == newer.identity) newer else old
                                LearningTarget(listOf(old, newer), doc, mode = store.readerMode(doc.identity))
                            },
                            { error("Fixture already installed") })
                    }
                }
                lateinit var model: ProtocolLearningViewModel
                compose.runOnUiThread { model = ViewModelProvider(context, factory)[ProtocolLearningViewModel::class.java] }
                val clicked = AtomicReference<ReferenceReaderRequest?>()
                compose.setContent {
                    MaterialTheme {
                        ProtocolLearningScreen(model, onClose = {}, onOpenReference = clicked::set)
                    }
                }
                compose.waitUntil(10_000) { !model.state.value.loading }
                compose.onNodeWithTag("learning_ask").performClick()
                compose.waitUntil(10_000) { model.state.value.progress?.markdown == "Partial before switching." }
                compose.onNodeWithTag("learning_preview").assertIsDisplayed()
                val changeVersion = context.getString(R.string.reference_learning_version)
                compose.onNodeWithText(changeVersion).performClick()
                compose.onNodeWithText("2 · rfc_html · 2").performClick()
                compose.waitUntil(10_000) { !model.state.value.loading && model.state.value.target.document == newer }
                assertEquals(1, client.cancelled.size)
                assertTrue(model.state.value.history.turns.isEmpty())
                compose.onNodeWithTag("learning_ask").performClick()
                compose.waitUntil(10_000) { model.state.value.history.turns.size == 1 && model.state.value.activeQuestion == null }
                val savedTurn = model.state.value.history.turns.single().turn
                assertEquals(newer.identity, savedTurn.edition?.index)
                assertFalse("[ref:S99]" in savedTurn.answer.markdown)
                assertEquals(LearningScreenError.Cancelled, verifyPrivacyChangeStopsRequest(model, settings, client))

                // Capture a real Compose link hit after switching back to the older reference.
                compose.runOnUiThread { model.select(old.identity) }
                compose.waitUntil(10_000) { !model.state.value.loading && model.state.value.target.document == old }
                val answer = compose.onNodeWithText("[S1]", substring = true, useUnmergedTree = true)
                val layouts = mutableListOf<TextLayoutResult>()
                answer.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
                val layout = layouts.single()
                val character = layout.layoutInput.text.text.indexOf("[S1]") + 1
                answer.performTouchInput { click(layout.getBoundingBox(character).center) }
                compose.waitUntil(5_000) { clicked.get() != null }
                assertEquals(newer.identity, clicked.get()?.identity)
                assertEquals(savedTurn.answer.citations.single().sliceSha256, clicked.get()?.expectedSliceSha256)

                compose.activityRule.scenario.recreate()
                compose.activityRule.scenario.onActivity { rotated ->
                    assertSame(model, ViewModelProvider(rotated, factory)[ProtocolLearningViewModel::class.java])
                    assertEquals(1, model.state.value.history.turns.size)
                }
            } finally {
                work.deleteRecursively()
            }
        }
    }

    @Test
    fun readerShowsMissingBodyAndRejectsADifferentSliceAtTheSameIdentity() {
        val context = compose.activity
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "learning-reader-").toFile()
        ReferenceDocumentStore(context, File(work, "docs")).use { store ->
            try {
                val body = body(work, "one")
                val document = fixtureReferenceDocument(body, "rfc_html")
                runBlocking { store.install(document, body) {} }
                val original = runBlocking {
                    var request: ReferenceReaderRequest? = null
                    store.withReader(document.identity) { reader ->
                        val section = requireNotNull(reader?.uniqueSection("1"))
                        request = ReferenceReaderRequest(document.identity, document.title, document.version, "1",
                            section.title, section.fileKey, expectedSliceSha256 = section.htmlSha256)
                    }
                    requireNotNull(request)
                }
                val request = MutableStateFlow<ReferenceReaderRequest?>(original)
                val visible = MutableStateFlow(false)
                compose.setContent {
                    MaterialTheme {
                        val current by request.collectAsState()
                        current?.let {
                            key(it) {
                                Box(Modifier.fillMaxSize()) {
                                    ProtocolDocumentScreen(store, it, onClose = {}, onVisible = { visible.value = true })
                                }
                            }
                        }
                    }
                }
                awaitLabel("1 Window")
                compose.waitUntil(8_000) { visible.value }
                request.value = original.copy(expectedSliceSha256 = "f".repeat(64))
                val mismatch = context.getString(R.string.reference_position_unverified)
                awaitLabel(mismatch)
                request.value = null
                compose.waitForIdle()
                compose.waitUntil(8_000) {
                    runBlocking { store.remove(document.identity, ReferenceDocumentPart.Sections) } != ReferenceRemoval.InUse
                }
                request.value = original
                awaitLabel(context.getString(R.string.reference_body_missing))
                val identity = original.identity
                awaitLabel(context.getString(R.string.reference_saved_identity,
                    identity.editionId, identity.indexRevision, identity.artifactSha256))
            } finally {
                work.deleteRecursively()
            }
        }
    }

    private fun awaitLabel(label: String) {
        compose.waitUntil(8_000) { compose.onAllNodes(hasText(label)).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText(label).assertIsDisplayed()
    }

    private fun verifyPrivacyChangeStopsRequest(
        model: ProtocolLearningViewModel, settings: TestSettings, client: TestClient
    ): LearningScreenError? {
        compose.runOnUiThread { model.ask(LearningQuestion("Follow up on receive window", false, "en")) }
        compose.waitUntil(10_000) { model.state.value.progress?.markdown == "Partial before switching." }
        settings.update(settings.settings.copy(privacyMode = AgentPrivacyMode.UnredactedMetadata))
        compose.waitUntil(10_000) {
            model.state.value.settings.privacyMode == AgentPrivacyMode.UnredactedMetadata &&
                model.state.value.activeQuestion == null
        }
        assertEquals(2, client.cancelled.size)
        return model.state.value.error
    }

    private fun body(work: File, version: String) = File(File(work, version).apply { mkdirs() }, "source.html").apply {
        writeText("""<html><body><section id="window"><h2>1 Window</h2>
            <p>The receive window defines capacity in fixture $version.</p></section></body></html>""")
    }

    private val field = FieldReferenceContext("tcp.window_size_value", "Window", "FT_UINT16", false,
        "tcp", listOf("tcp", "tcp.window_size_value"), listOf("tcp"), emptyList(), "0.1",
        FieldReferenceSource.Frame(1, 1, 1), NativeReferenceIdentity(null, null))

    private class TestSettings : MutableAgentSettingsStore {
        override val settingsFlow = MutableStateFlow(AgentSettings())
        override val settings get() = settingsFlow.value
        override fun update(settings: AgentSettings) { settingsFlow.value = settings }
    }

    private class TestClient : ProtocolLearningClient {
        override val id = "fixture"
        override val capabilities = AiModelCapabilities.OPENAI_COMPATIBLE_DEFAULT
        val cancelled = mutableListOf<String>()
        private var attempts = 0
        override suspend fun answer(request: ProtocolLearningRequest, onDelta: suspend (String) -> Unit): ProtocolLearningResponse {
            if (++attempts != 2) {
                onDelta("Partial before switching.")
                awaitCancellation()
            }
            return ProtocolLearningResponse.Markdown("Receive window [ref:S1]. [ref:S99]")
        }
        override fun cancel(requestId: String) { cancelled += requestId }
    }
}
