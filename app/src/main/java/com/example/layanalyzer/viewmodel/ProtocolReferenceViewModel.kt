package com.example.layanalyzer.viewmodel

import com.example.layanalyzer.NativeEngine
import com.example.layanalyzer.ai.reference.LearningPacketObservation
import com.example.layanalyzer.data.reference.download.ReferenceDownloadRequest
import com.example.layanalyzer.data.reference.download.ReferenceDownloadState
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolution
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.ReferenceReadiness
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.NativeReferenceIdentity
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject

internal enum class ProtocolReferenceAction { ViewSpecification, ExplainField }

internal data class ProtocolReferenceSelection(
    val field: FieldReferenceContext,
    val action: ProtocolReferenceAction,
    val loading: Boolean,
    val resolution: FieldReferenceResolution? = null,
    val download: ReferenceDownloadState? = null,
    val packet: LearningPacketObservation? = null
) {
    val document: ReferenceDocumentArtifact? get() = when (val result = resolution) {
        is FieldReferenceResolution.Exact -> result.reference.document
        is FieldReferenceResolution.Candidates -> result.references.firstOrNull { it.readiness != ReferenceReadiness.BodyMissing }?.document
            ?: result.references.firstOrNull { it.document.downloadAvailable }?.document ?: result.edition.document
        is FieldReferenceResolution.SearchRequired -> result.edition.document
        else -> null
    }
}

/** Selection state is scoped to one detail surface and owned by the UI dispatcher. */
internal class ProtocolReferenceViewModel(
    private val scope: CoroutineScope,
    private val resolve: suspend (FieldReferenceContext) -> FieldReferenceResolution? = { null },
    private val localMode: suspend (ReferenceIndexIdentity) -> ReferenceOpenMode? = { null },
    private val requestDownload: ((ReferenceDocumentArtifact) -> ReferenceDownloadRequest)? = null,
    private val load: suspend (FieldReferenceContext) -> FieldReferenceContext = ::loadFieldMetadata
) {
    private val mutableSelection = MutableStateFlow<ProtocolReferenceSelection?>(null)
    val selection = mutableSelection.asStateFlow()
    private var request: Job? = null
    private var serial = 0L
    private var stillSelected: () -> Boolean = { false }

    fun open(
        field: FieldReferenceContext, action: ProtocolReferenceAction,
        packet: LearningPacketObservation? = null, isCurrent: () -> Boolean
    ) {
        if (!isCurrent()) return
        request?.cancel()
        val id = ++serial
        stillSelected = isCurrent
        mutableSelection.value = ProtocolReferenceSelection(field, action, loading = true)
        request = scope.launch {
            val enriched = load(field)
            if (id != serial) return@launch
            if (!isCurrent()) {
                mutableSelection.value = null
                return@launch
            }
            val selected = ProtocolReferenceSelection(enriched, action, loading = false,
                resolution = if (action == ProtocolReferenceAction.ViewSpecification) resolve(enriched) else null,
                packet = packet)
            val download = if (action == ProtocolReferenceAction.ViewSpecification) installedState(selected.document) else null
            if (id == serial) {
                mutableSelection.value = if (isCurrent()) selected.copy(download = download) else null
            }
        }
    }

    fun chooseDocument(editionId: String) {
        val current = mutableSelection.value ?: return
        val choices = current.resolution as? FieldReferenceResolution.ChooseDocument ?: return
        if (choices.documents.none { it.identity.editionId == editionId }) return
        open(current.field.copy(referenceEditionId = editionId), current.action, current.packet, stillSelected)
    }

    fun downloadReference() {
        val current = mutableSelection.value ?: return
        val download = requestDownload ?: return
        val document = current.document ?: return
        if (current.action != ProtocolReferenceAction.ViewSpecification || !stillSelected() || !document.downloadAvailable ||
            current.download?.terminal == false || current.download?.phase == ReferenceInstallPhase.Ready
        ) return
        val id = ++serial
        request?.cancel()
        mutableSelection.value = current.copy(download = ReferenceDownloadState(ReferenceInstallPhase.Queued))
        request = scope.launch {
            val outcome = download(document).use { ticket ->
                ticket.state.first { progress ->
                    if (id != serial || !stillSelected()) true
                    else {
                        mutableSelection.value = current.copy(download = progress)
                        progress.terminal
                    }
                }
            }
            if (id == serial && !stillSelected()) {
                mutableSelection.value = null
                return@launch
            }
            if (id == serial && outcome.phase == ReferenceInstallPhase.Ready) {
                val refreshed = current.copy(resolution = resolve(current.field))
                val state = if (refreshed.document?.identity == document.identity) outcome else installedState(refreshed.document)
                if (id == serial) {
                    mutableSelection.value = if (stillSelected()) refreshed.copy(download = state) else null
                }
            }
        }
    }

    fun cancelDownload() {
        val current = mutableSelection.value ?: return
        if (current.download?.terminal != false) return
        serial++
        request?.cancel()
        request = null
        mutableSelection.value = current.copy(download = ReferenceDownloadState(ReferenceInstallPhase.Cancelled))
    }

    private suspend fun installedState(document: ReferenceDocumentArtifact?): ReferenceDownloadState? {
        val index = document?.identity ?: return null
        val found = try { localMode(index) } catch (_: IOException) { null }
        return found?.let { ReferenceDownloadState(ReferenceInstallPhase.Ready, mode = it) }
    }

    fun dismiss() {
        serial++
        request?.cancel()
        request = null
        stillSelected = { false }
        mutableSelection.value = null
    }
}

private suspend fun loadFieldMetadata(field: FieldReferenceContext): FieldReferenceContext = withContext(Dispatchers.IO) {
    if (field.nativeIdentity.version == null || NativeReferenceIdentity.current() != field.nativeIdentity) return@withContext field
    val json = NativeEngine.getFieldMeta(field.fieldAbbreviation) ?: return@withContext field
    val data = try { JSONObject(json) } catch (_: JSONException) { return@withContext field }
    fun string(key: String) = (data.opt(key) as? String)?.takeIf { it.isNotBlank() }
    val type = string("type")
    val name = string("name")
    if (string("abbrev") != field.fieldAbbreviation || (field.fieldType != null && type != field.fieldType) ||
        (field.fieldName != null && name != field.fieldName)) return@withContext field
    field.copy(fieldName = field.fieldName ?: name, fieldType = field.fieldType ?: type, fieldBlurb = string("blurb"))
}
