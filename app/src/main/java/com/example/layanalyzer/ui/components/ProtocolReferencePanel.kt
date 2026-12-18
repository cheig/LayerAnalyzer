package com.example.layanalyzer.ui.components

import android.text.format.Formatter
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.layanalyzer.LayerAnalyzerApplication
import com.example.layanalyzer.R
import com.example.layanalyzer.data.reference.download.ReferenceDownloadState
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.runtime.EditionSelectionReason
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolution
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolver
import com.example.layanalyzer.data.reference.runtime.ReferenceEditionSelection
import com.example.layanalyzer.data.reference.runtime.ReferenceReadiness
import com.example.layanalyzer.viewmodel.ProtocolReferenceAction
import com.example.layanalyzer.viewmodel.ProtocolReferenceSelection
import com.example.layanalyzer.viewmodel.ProtocolReferenceViewModel

internal class ProtocolReferenceHostViewModel : ViewModel() {
    private val models = mutableMapOf<String, HostedReferenceModel>()

    fun acquire(
        hostKey: String,
        owner: List<Any?>,
        create: (kotlinx.coroutines.CoroutineScope) -> ProtocolReferenceViewModel
    ): ProtocolReferenceViewModel {
        val existing = models[hostKey]
        if (existing != null) {
            if (existing.owner != owner) {
                existing.model.dismiss()
                existing.owner = owner
            }
            return existing.model
        }
        return create(viewModelScope).also { models[hostKey] = HostedReferenceModel(owner, it) }
    }

    override fun onCleared() {
        models.values.forEach { it.model.dismiss() }
        models.clear()
    }

    private class HostedReferenceModel(var owner: List<Any?>, val model: ProtocolReferenceViewModel)
}

@Composable
internal fun rememberProtocolReferenceViewModel(hostKey: String, vararg owner: Any?): ProtocolReferenceViewModel? {
    val application = LocalContext.current.applicationContext as? LayerAnalyzerApplication ?: return null
    val catalog = application.protocolReferenceCatalog ?: return null
    val documents = application.protocolReferenceDocuments
    val resolver = remember(catalog, documents) { FieldReferenceResolver(documents) }
    fun create(scope: kotlinx.coroutines.CoroutineScope) = ProtocolReferenceViewModel(
        scope,
        resolve = { resolver.resolve(it, catalog, application.protocolReferencePreferences::preferredEdition) },
        localMode = documents::readerMode,
        requestDownload = application.protocolReferenceDownloads::request
    )
    val storeOwner = LocalViewModelStoreOwner.current
    if (storeOwner != null) {
        val host = viewModel(viewModelStoreOwner = storeOwner, key = "protocol-reference-panel-host") {
            ProtocolReferenceHostViewModel()
        }
        val ownerValues = remember(*owner) { owner.toList() }
        return remember(host, hostKey, ownerValues) { host.acquire(hostKey, ownerValues, ::create) }
    }
    val scope = rememberCoroutineScope()
    val model = remember(*owner) { create(scope) }
    DisposableEffect(model) { onDispose { model.dismiss() } }
    return model
}

@Composable
internal fun ProtocolReferencePanel(viewModel: ProtocolReferenceViewModel) {
    val selection by viewModel.selection.collectAsState()
    val current = selection ?: return
    val context = LocalContext.current
    if (current.action == ProtocolReferenceAction.ExplainField && !current.loading) {
        LaunchedEffect(current) {
            ProtocolLearningActivity.open(context, current.field, current.packet)
            viewModel.dismiss()
        }
        return
    }
    val frame = current.field.sourceReference as? com.example.layanalyzer.model.FieldReferenceSource.Frame
    val link = listOfNotNull(frame?.let { "#" + it.frame }, current.field.fieldAbbreviation).joinToString(" ")
    val exact = current.resolution as? FieldReferenceResolution.Exact
    if (exact != null && current.action == ProtocolReferenceAction.ViewSpecification) {
        LaunchedEffect(current.field, exact) {
            val reference = exact.reference
            ProtocolDocumentActivity.open(context, ReferenceReaderRequest(reference.document,
                reference.location.sectionId, reference.location.sectionTitle, anchor = reference.location.anchor,
                pageIndex = reference.location.pageIndex?.takeIf { it in 0..Int.MAX_VALUE.toLong() }?.toInt()).copy(fieldLink = link))
            viewModel.dismiss()
        }
        return
    }
    val field = current.field
    AlertDialog(
        onDismissRequest = viewModel::dismiss,
        title = { Text(stringResource(when (current.action) {
            ProtocolReferenceAction.ViewSpecification -> R.string.reference_view_specification
            ProtocolReferenceAction.ExplainField -> R.string.reference_explain_field
        })) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                field.fieldName?.let { Text(it, style = MaterialTheme.typography.titleMedium) }
                Text(field.fieldAbbreviation, style = MaterialTheme.typography.bodySmall)
                field.messageType?.let {
                    val label = when (field.messageTypeField) {
                        "sctp.chunk_type" -> R.string.reference_chunk_type
                        "s1ap.procedureCode", "ngap.procedureCode" -> R.string.reference_procedure_code
                        "rtcp.pt" -> R.string.reference_rtcp_packet_type
                        "tls.selected_version" -> R.string.reference_tls_selected_version
                        "http2.type" -> R.string.reference_http2_frame_type
                        "quic.version" -> R.string.reference_quic_version
                        "quic.header_form" -> R.string.reference_quic_header_form
                        else -> R.string.reference_message_type
                    }
                    Text(stringResource(label, it), style = MaterialTheme.typography.bodySmall)
                }
                field.iei?.let {
                    Text(stringResource(R.string.reference_iei, it), style = MaterialTheme.typography.bodySmall)
                }
                if (current.loading) CircularProgressIndicator(Modifier.size(24.dp))
                else {
                    field.fieldBlurb?.let { Text(it) }
                    current.resolution?.let { result ->
                        val open = if (current.action == ProtocolReferenceAction.ViewSpecification) { request: ReferenceReaderRequest ->
                            ProtocolDocumentActivity.open(context, request.copy(fieldLink = link))
                        } else null
                        ReferenceResult(result, open, viewModel::chooseDocument)
                        if (open != null && result is FieldReferenceResolution.NoReference) {
                            val protocol = field.protocolFamily ?: field.fieldAbbreviation.substringBefore('.')
                            if (protocol != "gtp" || field.isGtpUserPlane) OfficialReferenceLinks(protocol)
                        }
                    }
                    if (current.action == ProtocolReferenceAction.ViewSpecification) ReferenceDownload(current, viewModel)
                    if (current.action == ProtocolReferenceAction.ViewSpecification) {
                        current.document?.let { document ->
                            val result = current.resolution
                            val terms = ((if (result is FieldReferenceResolution.SearchRequired) result.terms
                                else listOfNotNull(field.fieldName, field.fieldAbbreviation)) + field.parentIeLabels +
                                field.semanticParentPath.filter { it != field.protocolFamily }).distinct()
                            TextButton(onClick = {
                                ProtocolReferenceSearchActivity.open(context, ReferenceReaderRequest(document),
                                    terms.joinToString(" "), field.fieldName,
                                    field.parentIeLabels.lastOrNull(), field.semanticParentPath.lastOrNull())
                            }) { Text(stringResource(R.string.search)) }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = viewModel::dismiss) { Text(stringResource(R.string.close)) } }
    )
}

@Composable
internal fun referenceDownloadLabel(state: ReferenceDownloadState): String {
    val context = LocalContext.current
    return when (state.phase) {
        ReferenceInstallPhase.Queued -> stringResource(R.string.reference_download_queued)
        ReferenceInstallPhase.Downloading -> stringResource(R.string.reference_downloading,
            Formatter.formatShortFileSize(context, state.writtenBytes), Formatter.formatShortFileSize(context, state.totalBytes))
        ReferenceInstallPhase.Verifying -> stringResource(R.string.reference_verifying)
        ReferenceInstallPhase.Slicing -> stringResource(R.string.reference_slicing)
        ReferenceInstallPhase.Installing -> stringResource(R.string.reference_installing)
        ReferenceInstallPhase.Ready -> stringResource(if (state.mode == ReferenceOpenMode.ExternalOnly)
            R.string.reference_external_only else R.string.reference_installed_offline)
        ReferenceInstallPhase.Failed -> stringResource(if (state.sourceUnavailable) R.string.reference_source_unavailable
            else R.string.reference_install_failed)
        ReferenceInstallPhase.Cancelled -> stringResource(R.string.reference_download_cancelled)
    }
}

@Composable
private fun ReferenceDownload(selection: ProtocolReferenceSelection, viewModel: ProtocolReferenceViewModel) {
    val document = selection.document ?: return
    val state = selection.download
    val context = LocalContext.current
    if (state != null) Text(referenceDownloadLabel(state), style = MaterialTheme.typography.bodySmall)
    if (state?.terminal == false) {
        TextButton(onClick = viewModel::cancelDownload) { Text(stringResource(R.string.cancel)) }
    } else if (document.downloadAvailable && state?.phase != ReferenceInstallPhase.Ready) {
        val size = Formatter.formatShortFileSize(context, document.download.downloadBytes.toLong())
        TextButton(onClick = viewModel::downloadReference) { Text(stringResource(R.string.reference_download_document, size)) }
    }
}

@Composable
private fun ReferenceResult(
    result: FieldReferenceResolution, open: ((ReferenceReaderRequest) -> Unit)?, choose: (String) -> Unit
) {
    when (result) {
        is FieldReferenceResolution.ChooseDocument -> {
            Text(stringResource(R.string.reference_choose_specification))
            LazyColumn(Modifier.heightIn(max = 240.dp)) {
                items(result.documents) { document ->
                    TextButton(onClick = { choose(document.identity.editionId) }) {
                        Text(listOfNotNull(document.number, document.title).joinToString(" · "))
                    }
                }
            }
        }
        is FieldReferenceResolution.Exact -> {
            ReferenceEdition(result.edition)
            Text(stringResource(R.string.reference_located, referenceHeading(
                result.reference.location.sectionId, result.reference.location.sectionTitle, marked = true)))
        }
        is FieldReferenceResolution.Candidates -> {
            ReferenceEdition(result.edition)
            Text(stringResource(R.string.reference_candidates))
            LazyColumn(Modifier.heightIn(max = 240.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(result.references) { reference ->
                    Column {
                        Text(referenceHeading(reference.location.sectionId, reference.location.sectionTitle))
                        Text("${reference.document.title} ${reference.document.version}", style = MaterialTheme.typography.bodySmall)
                        if (reference.readiness != ReferenceReadiness.Ready) Text(stringResource(
                            if (reference.readiness == ReferenceReadiness.BodyMissing) R.string.reference_body_missing
                            else R.string.reference_position_unverified), style = MaterialTheme.typography.bodySmall)
                        if (reference.readiness != ReferenceReadiness.BodyMissing && open != null) {
                            val location = reference.location
                            TextButton(onClick = { open(ReferenceReaderRequest(reference.document, location.sectionId,
                                location.sectionTitle, anchor = location.anchor.takeIf { reference.readiness == ReferenceReadiness.Ready },
                                pageIndex = location.pageIndex?.takeIf { it in 0..Int.MAX_VALUE.toLong() }?.toInt())) }) {
                                Text(stringResource(R.string.reference_open_clause))
                            }
                        }
                    }
                }
            }
        }
        is FieldReferenceResolution.SearchRequired -> {
            ReferenceEdition(result.edition)
            Text(stringResource(R.string.reference_search_required, result.terms.joinToString(", ")))
        }
        is FieldReferenceResolution.VersionUnavailable -> Text(stringResource(R.string.reference_version_unavailable))
        is FieldReferenceResolution.NoReference -> Text(stringResource(when (result.reason) {
            FieldReferenceResolution.NoReference.Reason.CatalogUnavailable -> R.string.reference_catalog_unavailable
            FieldReferenceResolution.NoReference.Reason.UnsupportedProtocol -> R.string.reference_no_reference
            FieldReferenceResolution.NoReference.Reason.ImplementationOnly -> R.string.reference_implementation_only
        }))
    }
}

@Composable
private fun ReferenceEdition(selection: ReferenceEditionSelection) {
    val reason = stringResource(when (selection.reason) {
        EditionSelectionReason.Pinned -> R.string.reference_edition_pinned
        EditionSelectionReason.ObservedRelease -> R.string.reference_edition_observed
        EditionSelectionReason.CompatibleDefault -> R.string.reference_edition_default
    })
    Text(stringResource(R.string.reference_edition, selection.document.title, selection.document.version, reason))
}

// Official source links only. A signed shard and a local index are required for field resolution.
internal val officialReferencePages = mapOf(
    "udp" to listOf("RFC 768" to "https://www.rfc-editor.org/info/rfc768"),
    "ip" to listOf("RFC 791" to "https://www.rfc-editor.org/info/rfc791"),
    "ipv6" to listOf("RFC 8200" to "https://www.rfc-editor.org/info/rfc8200"),
    "sctp" to listOf("RFC 9260" to "https://www.rfc-editor.org/info/rfc9260"),
    "tls" to listOf(
        "RFC 8446" to "https://www.rfc-editor.org/info/rfc8446",
    ),
    "http2" to listOf(
        "RFC 9113" to "https://www.rfc-editor.org/info/rfc9113",
    ),
    "http" to listOf(
        "RFC 9110" to "https://www.rfc-editor.org/info/rfc9110",
    ),
    "dns" to listOf(
        "RFC 1035" to "https://www.rfc-editor.org/info/rfc1035",
        "RFC 6891" to "https://www.rfc-editor.org/info/rfc6891",
    ),
    "sip" to listOf(
        "RFC 3261" to "https://www.rfc-editor.org/info/rfc3261",
    ),
    "rtp" to listOf(
        "RFC 3550" to "https://www.rfc-editor.org/info/rfc3550",
    ),
    "rtcp" to listOf(
        "RFC 3550" to "https://www.rfc-editor.org/info/rfc3550",
    ),
    "sdp" to listOf(
        "RFC 8866" to "https://www.rfc-editor.org/info/rfc8866",
    ),
    "nas-eps" to listOf("TS 24.301" to "https://www.3gpp.org/ftp/Specs/archive/24_series/24.301/"),
    "s1ap" to listOf("TS 36.413" to "https://www.3gpp.org/ftp/Specs/archive/36_series/36.413/"),
    "gtp" to listOf("TS 29.281" to "https://www.3gpp.org/ftp/Specs/archive/29_series/29.281/"),
    "lte-rrc" to listOf(
        "TS 36.331" to "https://www.3gpp.org/ftp/Specs/archive/36_series/36.331/",
    ),
    "nr-rrc" to listOf(
        "TS 38.331" to "https://www.3gpp.org/ftp/Specs/archive/38_series/38.331/",
    ),
    "ngap" to listOf(
        "TS 38.413" to "https://www.3gpp.org/ftp/Specs/archive/38_series/38.413/",
    ),
    "gtpv2" to listOf(
        "TS 29.274" to "https://www.3gpp.org/ftp/Specs/archive/29_series/29.274/",
    ),
    "pfcp" to listOf(
        "TS 29.244" to "https://www.3gpp.org/ftp/Specs/archive/29_series/29.244/",
    ),
    "quic" to listOf(
        "RFC 9000" to "https://www.rfc-editor.org/info/rfc9000",
    ),
)

@Composable
private fun OfficialReferenceLinks(protocol: String) {
    val handler = androidx.compose.ui.platform.LocalUriHandler.current
    val context = LocalContext.current
    officialReferencePages[protocol].orEmpty().forEach { (title, page) ->
        TextButton(onClick = {
            try {
                handler.openUri(page)
            } catch (_: IllegalArgumentException) {
                android.widget.Toast.makeText(context, page, android.widget.Toast.LENGTH_LONG).show()
            }
        }) { Text(stringResource(R.string.reference_official_source, title)) }
    }
}
