package com.example.layanalyzer.viewmodel

import com.example.layanalyzer.data.reference.download.ReferenceDownloadRequest
import com.example.layanalyzer.data.reference.download.ReferenceDownloadState
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.runtime.EditionSelectionReason
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolution
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceEditionSelection
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ProtocolReferenceSelectionTest {
    @Test
    fun slowerSelectionCannotReplaceNewerSelection() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val unblock = CompletableDeferred<Unit>()
        val model = ProtocolReferenceViewModel(this) { field ->
            if (field.occurrencePath == "0.0") withContext(NonCancellable) {
                started.complete(Unit)
                unblock.await()
            }
            field.copy(fieldBlurb = field.occurrencePath)
        }
        try {
            model.open(field("0.0"), ProtocolReferenceAction.ViewSpecification) { true }
            withTimeout(2_000) { started.await() }
            model.open(field("0.1"), ProtocolReferenceAction.ExplainField) { true }
            val ready = withTimeout(2_000) { model.selection.first { it?.loading == false } }
            assertEquals("0.1", ready?.field?.fieldBlurb)
            assertEquals(ProtocolReferenceAction.ExplainField, ready?.action)
            unblock.complete(Unit)
            yield()
            assertEquals(ready, model.selection.value)
        } finally {
            unblock.complete(Unit)
            model.dismiss()
        }
    }

    @Test
    fun changedPduOrFrameDiscardsTheInFlightResult() = runBlocking {
        var active = true
        val unblock = CompletableDeferred<Unit>()
        val model = ProtocolReferenceViewModel(this) { field ->
            unblock.await()
            field
        }
        model.open(field("0.0"), ProtocolReferenceAction.ViewSpecification) { active }
        active = false
        unblock.complete(Unit)
        withTimeout(2_000) { model.selection.first { it == null } }
        model.open(field("0.1"), ProtocolReferenceAction.ExplainField) { active }
        assertNull(model.selection.value)
    }

    @Test
    fun installationUpdatesOnlyTheSelectedIndexAndRequeriesItsEvidence() = runBlocking {
        val status = MutableStateFlow(ReferenceDownloadState(ReferenceInstallPhase.Downloading, 2, 10))
        val requested = CompletableDeferred<ReferenceIndexIdentity>()
        val closed = CompletableDeferred<Unit>()
        val document = document()
        var resolutions = 0
        val model = ProtocolReferenceViewModel(this, resolve = { search(document, "resolution ${++resolutions}") },
            requestDownload = { selected ->
                requested.complete(selected.identity)
                ReferenceDownloadRequest(status) { closed.complete(Unit) }
            }, load = { it })
        try {
            model.open(field("0.0"), ProtocolReferenceAction.ViewSpecification) { true }
            withTimeout(2_000) { model.selection.first { it?.loading == false } }
            model.downloadReference()
            assertEquals(document.identity, withTimeout(2_000) { requested.await() })
            val downloading = withTimeout(2_000) { model.selection.first { it?.download?.phase == ReferenceInstallPhase.Downloading } }
            assertEquals(2L, downloading?.download?.writtenBytes)
            status.value = ReferenceDownloadState(ReferenceInstallPhase.Ready, mode = ReferenceOpenMode.Sections)
            val installed = withTimeout(2_000) {
                model.selection.first { (it?.resolution as? FieldReferenceResolution.SearchRequired)?.terms == listOf("resolution 2") }
            }
            assertEquals(ReferenceInstallPhase.Ready, installed?.download?.phase)
            withTimeout(2_000) { closed.await() }
        } finally {
            model.dismiss()
        }
    }

    @Test
    fun changingFieldClosesOnlyItsDownloadObserverAndDropsLateProgress() = runBlocking {
        val status = MutableStateFlow(ReferenceDownloadState(ReferenceInstallPhase.Downloading, 2, 10))
        val closed = CompletableDeferred<Unit>()
        val document = document()
        val model = ProtocolReferenceViewModel(this, resolve = { search(document, it.occurrencePath) },
            requestDownload = { ReferenceDownloadRequest(status) { closed.complete(Unit) } }, load = { it })
        try {
            model.open(field("0.0"), ProtocolReferenceAction.ViewSpecification) { true }
            withTimeout(2_000) { model.selection.first { it?.loading == false } }
            model.downloadReference()
            withTimeout(2_000) { model.selection.first { it?.download?.phase == ReferenceInstallPhase.Downloading } }
            model.open(field("0.1"), ProtocolReferenceAction.ViewSpecification) { true }
            withTimeout(2_000) { closed.await() }
            status.value = ReferenceDownloadState(ReferenceInstallPhase.Ready, mode = ReferenceOpenMode.Sections)
            val next = withTimeout(2_000) { model.selection.first { it?.loading == false } }
            assertEquals("0.1", next?.field?.occurrencePath)
            assertNull(next?.download)
        } finally {
            model.dismiss()
        }
    }

    @Test
    fun downloadClearsSelectionWhenOccurrenceBecomesStale(): Unit = runBlocking {
        val status = MutableStateFlow(ReferenceDownloadState(ReferenceInstallPhase.Downloading, 1, 10))
        val closed = CompletableDeferred<Unit>()
        val document = document()
        var current = true
        val model = ProtocolReferenceViewModel(this, resolve = { search(document, "term") },
            requestDownload = { ReferenceDownloadRequest(status) { closed.complete(Unit) } }, load = { it })
        try {
            model.open(field("0.0"), ProtocolReferenceAction.ViewSpecification) { current }
            withTimeout(2_000) { model.selection.first { it?.loading == false } }
            model.downloadReference()
            withTimeout(2_000) { model.selection.first { it?.download?.phase == ReferenceInstallPhase.Downloading } }
            current = false
            status.value = ReferenceDownloadState(ReferenceInstallPhase.Downloading, 2, 10)
            withTimeout(2_000) { closed.await() }
            withTimeout(2_000) { model.selection.first { it == null } }
        } finally {
            model.dismiss()
        }
    }

    private fun search(document: ReferenceDocumentArtifact, term: String) = FieldReferenceResolution.SearchRequired(
        ReferenceEditionSelection(document, EditionSelectionReason.CompatibleDefault), listOf(term)
    )

    private fun document(): ReferenceDocumentArtifact {
        val sha = "0".repeat(64)
        val blob = ReferenceResource("https://www.rfc-editor.org/example", "none", 10, sha, 10, sha)
        return ReferenceDocumentArtifact(ReferenceIndexIdentity("fixture", sha, 1), "Fixture", "1", null,
            "rfc_txt", "structure_only", "index_available", blob, blob)
    }

    private fun field(path: String) = FieldReferenceContext(
        fieldAbbreviation = "tcp.seq",
        fieldName = "Sequence Number",
        fieldType = "FT_UINT32",
        generated = false,
        protocolFamily = "tcp",
        protocolPath = listOf("tcp", "tcp.seq"),
        semanticParentPath = listOf("tcp"),
        parentIeLabels = emptyList(),
        occurrencePath = path,
        sourceReference = FieldReferenceSource.Frame(1, 2, 3),
        nativeIdentity = NativeReferenceIdentity("5.0.0", "fixture-build")
    )
}
