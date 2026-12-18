package com.example.layanalyzer.ui.components

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.triStateToggleable
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.core.BytesFormatter
import com.example.layanalyzer.data.ProtocolTreeJson
import com.example.layanalyzer.model.PacketBytesFormat
import com.example.layanalyzer.model.ProtocolNode
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import com.example.layanalyzer.model.ProtocolFieldOccurrence
import com.example.layanalyzer.viewmodel.ProtocolReferenceAction
import com.example.layanalyzer.ai.reference.LearningPacketObservation
import com.example.layanalyzer.model.PacketDataSourceKind
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
@OptIn(ExperimentalMaterial3Api::class)
internal fun CellularLiveMessagesPanel(state: CellularLiveState, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val filterStore = remember(context) { cellularMessageFilterStore(context) }
    var query by rememberSaveable(state.captureId) { mutableStateOf("") }
    var filterKeys by remember(state.captureId, filterStore) { mutableStateOf(filterStore.load()) }
    var filterDialog by rememberSaveable(state.captureId) { mutableStateOf(false) }
    var showSearch by rememberSaveable(state.captureId) { mutableStateOf(false) }
    var showStats by rememberSaveable(state.captureId) { mutableStateOf(false) }
    var follow by rememberSaveable(state.captureId) { mutableStateOf(true) }
    var selected by remember(state.captureId) { mutableStateOf<CellularLiveMessage?>(null) }
    val listState = rememberLazyListState()
    val classified = remember(state.messages) { state.messages.map { it to CellularMessageFilter.classify(it) } }
    val classifications = remember(classified) { classified.map { it.second } }
    val filter = remember(filterKeys) { CellularMessageFilter(filterKeys) }
    val unknownCount = remember(classifications) { classifications.count { it.unknown } }
    val messages = remember(classified, query, filter) {
        val text = query.trim()
        classified.filter { (message, classification) ->
            filter.matches(classification) &&
                (text.isEmpty() || sequenceOf(message.info, message.protocol, message.channel.orEmpty(),
                    classification.rat, classification.layer, classification.messageName, classification.messageKey.orEmpty(),
                    classification.direction.orEmpty(), classification.group, message.source?.name.orEmpty(),
                    message.recordId.toString(), message.subrecordIndex.toString()).any { it.contains(text, true) })
        }.map { it.first }
    }
    LaunchedEffect(state.captureId, messages.lastOrNull()?.recordId, messages.lastOrNull()?.subrecordIndex,
        messages.size, follow, query, filterKeys) {
        if (follow && messages.isNotEmpty()) listState.scrollToItem(messages.lastIndex)
    }
    Column(modifier) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.cell_live_counts, state.totalRecords, messages.size), Modifier.weight(1f),
                style = MaterialTheme.typography.bodySmall)
            IconButton(onClick = { showStats = true }, modifier = Modifier.testTag("cell_live_stats")) {
                Icon(Icons.Default.Info, stringResource(R.string.cell_live_stats))
            }
            IconToggleButton(checked = showSearch || query.isNotEmpty(), onCheckedChange = { showSearch = !showSearch },
                modifier = Modifier.testTag("cell_live_search_toggle")) {
                Icon(Icons.Default.Search, stringResource(R.string.cell_live_search))
            }
            IconButton(onClick = { filterDialog = true }, modifier = Modifier.testTag("cell_live_type_filter")) {
                Icon(Icons.Default.Tune, stringResource(R.string.cell_live_message_types), tint =
                    if (filterKeys.isEmpty()) LocalContentColor.current else MaterialTheme.colorScheme.primary)
            }
            IconToggleButton(checked = follow, onCheckedChange = { follow = it },
                modifier = Modifier.testTag("cell_live_follow")) {
                Icon(Icons.Default.KeyboardArrowDown, stringResource(R.string.cell_live_follow), tint =
                    if (follow) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (showSearch) {
            OutlinedTextField(value = query, onValueChange = { query = it }, singleLine = true,
                label = { Text(stringResource(R.string.cell_live_search)) }, modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
                trailingIcon = { TextButton(onClick = { query = ""; showSearch = false }) { Text(stringResource(R.string.clear_filter)) } })
        }
        if (state.messages.isEmpty()) {
            Text(stringResource(if (state.accepting) R.string.cell_live_waiting else R.string.cell_live_empty),
                style = MaterialTheme.typography.bodyMedium)
        } else if (messages.isEmpty()) {
            Text(stringResource(R.string.cell_history_empty), style = MaterialTheme.typography.bodyMedium)
        }
        LazyColumn(Modifier.fillMaxWidth().weight(1f).testTag("cell_live_messages"), state = listState,
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            items(messages, key = { "${it.recordId}:${it.subrecordIndex}" }) { message ->
                val classification = remember(message) { CellularMessageFilter.classify(message) }
                val rowTag = if (message.subrecordIndex == 0) "cell_live_record_${message.recordId}"
                    else "cell_live_record_${message.recordId}_${message.subrecordIndex}"
                OutlinedCard(onClick = { selected = message }, modifier = Modifier.fillMaxWidth().testTag(rowTag)) {
                    Column(Modifier.padding(horizontal = 10.dp, vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        val familyName = message.item?.let(::cellularLiveFamily) ?: message.source?.name ?: context.getString(R.string.cell_live_unknown_source)
                        Text("#${message.recordId}.${message.subrecordIndex} · ${cellularLiveTime(message.timestampMicros)} · $familyName",
                            style = MaterialTheme.typography.labelMedium)
                        val details = listOfNotNull(classification.direction?.let(::cellularFilterDirectionLabel),
                            classification.channel, classification.messageName.takeUnless { classification.unknown })
                            .joinToString(" · ")
                        if (details.isNotEmpty()) Text(details, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        val status = liveStatus(message)
                        if (message.info.isNotBlank() || classification.unknown) {
                            Text(message.info.ifBlank { stringResource(R.string.cell_live_unknown_message) }, maxLines = 2,
                                overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyMedium)
                        }
                        if (status.tone != StatusTone.Normal || message.info.isBlank()) CellularStatusLine(status)
                    }
                }
            }
        }
    }
    if (showStats) AlertDialog(
        onDismissRequest = { showStats = false }, title = { Text(stringResource(R.string.cell_live_stats)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(stringResource(R.string.cell_live_classification_counts, classifications.size - unknownCount, unknownCount))
                Text(stringResource(R.string.cell_live_preview_counts, state.pendingPreviews, state.deferredRecords, state.deferredPreviews))
                Text(stringResource(R.string.cell_live_context_breaks, state.contextBreaks))
                Text(stringResource(R.string.cell_live_retained, state.evictedRecords))
            }
        }, confirmButton = { TextButton(onClick = { showStats = false }) { Text(stringResource(R.string.close)) } }
    )
    if (filterDialog) {
        CellularMessageFilterDialog(classifications, filter, onChanged = {
            filterKeys = it
            filterStore.save(it)
        }, onDismiss = { filterDialog = false })
    }
    selected?.let { CellularLiveMessageDialog(it) { selected = null } }
}

@Composable
internal fun CellularMessageFilterDialog(
    classifications: List<CellularLiveClassification>, filter: CellularMessageFilter,
    onChanged: (Set<String>) -> Unit, onDismiss: () -> Unit
) {
    var query by rememberSaveable { mutableStateOf("") }
    val nodes = remember(classifications, query) { CellularMessageFilter.tree(classifications, query) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.cell_live_type_filters)) },
        text = {
            Column(Modifier.fillMaxWidth().heightIn(max = 560.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(query, { query = it }, singleLine = true,
                    label = { Text(stringResource(R.string.cell_live_search_types)) },
                    modifier = Modifier.fillMaxWidth().testTag("cell_live_search_types"))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { onChanged(CellularMessageFilter.selectAll().keys) }) {
                        Text(stringResource(R.string.cell_live_filter_select_all))
                    }
                    TextButton(onClick = { onChanged(CellularMessageFilter.selectNone().keys) }) {
                        Text(stringResource(R.string.cell_live_filter_select_none))
                    }
                }
                Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).testTag("cell_live_type_tree")) {
                    nodes.forEach { CellularMessageFilterTreeRow(it, filter, 0, query.isNotBlank(), onChanged) }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cell_live_filter_done)) } }
    )
}

@Composable
private fun CellularMessageFilterTreeRow(
    node: CellularMessageFilterNode,
    filter: CellularMessageFilter,
    depth: Int,
    searching: Boolean,
    onSelectionChanged: (Set<String>) -> Unit
) {
    var expanded by rememberSaveable(node.key) { mutableStateOf(depth == 0) }
    val selection = when (filter.state(node)) {
        CellularMessageSelectionState.None -> ToggleableState.Off
        CellularMessageSelectionState.Partial -> ToggleableState.Indeterminate
        CellularMessageSelectionState.All -> ToggleableState.On
    }
    Row(Modifier.fillMaxWidth().heightIn(min = 44.dp).triStateToggleable(
        state = selection, role = Role.Checkbox,
        onClick = { onSelectionChanged(filter.toggle(node).keys) }
    ).testTag("cell_live_type_${node.key}").padding(start = (depth * 12).dp),
        verticalAlignment = Alignment.CenterVertically) {
        if (node.children.isNotEmpty()) {
            TextButton(onClick = { expanded = !expanded }, modifier = Modifier.width(44.dp)) {
                Text(if (expanded || searching) "−" else "+")
            }
        } else Spacer(Modifier.width(44.dp))
        TriStateCheckbox(state = selection, onClick = null)
        Text(node.label, Modifier.weight(1f).padding(start = 8.dp))
    }
    if (expanded || searching) node.children.forEach { child ->
        CellularMessageFilterTreeRow(child, filter, depth + 1, searching, onSelectionChanged)
    }
}

private fun cellularFilterDirectionLabel(value: String) = if (value == "uplink") "UL" else "DL"

private enum class CellularLiveDetailTab { Fields, Text, Bytes }

@Composable
internal fun CellularLiveMessageDialog(message: CellularLiveMessage, onClose: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val parsed = remember(message) { prepareCellularLiveMessage(message) }
    var pduIndex by remember(message) { mutableIntStateOf(parsed.first.entry?.pdus?.indexOfFirst { it.encapsulation != null }
        ?.coerceAtLeast(0) ?: 0) }
    val prepared = remember(parsed, pduIndex) {
        if ((parsed.first.entry?.pdus?.size ?: 0) <= 1) parsed else prepareCellularLiveMessage(parsed.first, pduIndex)
    }
    val entry = prepared.first.entry
    val sipPdu = entry?.pdus?.firstOrNull { it.encapsulation?.dissector == "sip" }
    val sipBytes = remember(message, sipPdu) { sipPdu?.bytes(message.record) }
    val tabs = remember(sipBytes) { buildList {
        add(CellularLiveDetailTab.Fields)
        if (sipBytes != null) add(CellularLiveDetailTab.Text)
        add(CellularLiveDetailTab.Bytes)
    } }
    var tab by remember(message) { mutableIntStateOf(0) }
    var attempt by remember(message) { mutableIntStateOf(0) }
    var decoded by remember(message, pduIndex, attempt) { mutableStateOf<Pair<ProtocolNode, NativeReferenceIdentity>?>(null) }
    var selectedField by remember(message, pduIndex, attempt) { mutableStateOf<ProtocolNode?>(null) }
    var loading by remember(message, pduIndex, attempt) { mutableStateOf(prepared.second != null) }
    var error by remember(message, pduIndex, attempt) { mutableStateOf<CellularLiveError?>(null) }
    val referenceModel = rememberProtocolReferenceViewModel("cellular-live", message.recordId, message.subrecordIndex,
        message.windowGeneration, pduIndex, attempt)
    LaunchedEffect(message, pduIndex, attempt) {
        val frame = prepared.second ?: return@LaunchedEffect
        loading = true
        error = null
        val decoder = CellularLiveDecoderClient(context)
        try {
            val reply = decoder.detailsWithIdentity(frame)
            val root = withContext(Dispatchers.Default) {
                val tree = JSONObject(reply.tree)
                check(tree.optBoolean("success"))
                val packet = ProtocolTreeJson.parse(tree)
                packet.copy(label = context.getString(R.string.cell_live_detail_record, message.recordId),
                    children = packet.children.filterNot { it.filter in setOf("frame", "exported_pdu") })
            }
            currentCoroutineContext().ensureActive()
            decoded = root to reply.nativeIdentity
        } catch (failure: Exception) {
            currentCoroutineContext().ensureActive()
            error = (failure as? CellularLiveDecoderException)?.reason ?: CellularLiveError.DecoderUnavailable
        } finally {
            decoder.close()
            loading = false
        }
    }
    val detail = decoded
    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding(), color = MaterialTheme.colorScheme.surface) {
            Column(Modifier.fillMaxSize().padding(16.dp).testTag("cell_live_detail"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.cell_live_detail_record, message.recordId), Modifier.weight(1f),
                        style = MaterialTheme.typography.titleLarge)
                    TextButton(onClick = onClose) { Text(stringResource(R.string.close)) }
                }
                val familyName = message.item?.let(::cellularLiveFamily) ?: prepared.first.source?.name
                    ?: stringResource(R.string.cell_live_unknown_source)
                val classification = remember(prepared) { CellularMessageFilter.classify(prepared.first) }
                val code = "0x%04X".format(message.record.code)
                val rowTitle = listOfNotNull(cellularLiveTime(message.timestampMicros), familyName,
                    classification.messageName.takeIf { it.isNotEmpty() }, code).joinToString(" · ")
                Text(rowTitle, style = MaterialTheme.typography.bodySmall)
                if (entry != null) Text(stringResource(R.string.cell_live_entry_range, message.subrecordIndex,
                    stringResource(when (entry.completeness) {
                        CellularCompleteness.Complete -> R.string.cell_history_complete
                        CellularCompleteness.Partial -> R.string.cell_status_partial
                        CellularCompleteness.HeaderOnly -> R.string.cell_status_header_only
                        CellularCompleteness.Protected -> R.string.cell_status_protected
                        CellularCompleteness.Unknown -> R.string.cell_history_unknown
                    }), entry.range.offset, entry.range.capturedLength, entry.range.declaredLength),
                    style = MaterialTheme.typography.bodySmall)
                message.boundary?.let {
                    Text(stringResource(when (it) {
                        CellularLiveBoundary.RecordGap -> R.string.cell_live_context_gap
                        CellularLiveBoundary.WindowLimit -> R.string.cell_live_context_rotated
                    }), style = MaterialTheme.typography.bodySmall)
                }
                if (message.assemblyEnd != null) {
                    CellularStatusLine(CellularStatus(R.string.cell_status_fragment, StatusTone.Abnormal))
                }
                if (entry != null || prepared.first.status != null || message.assemblyEnd != null) CellularDiagnostics {
                    buildList {
                        prepared.first.status?.let { add("status=${it.wire}") }
                        entry?.let { add("completeness=${it.completeness.wire}") }
                        message.assemblyEnd?.let { add("assemblyEnd=$it") }
                    }.joinToString("\n")
                }
                TabRow(selectedTabIndex = tab) {
                    tabs.forEachIndexed { index, value -> Tab(selected = tab == index, onClick = { tab = index }, text = {
                        Text(stringResource(when (value) {
                            CellularLiveDetailTab.Fields -> R.string.cell_live_fields
                            CellularLiveDetailTab.Text -> R.string.cell_live_text
                            CellularLiveDetailTab.Bytes -> R.string.cell_live_bytes
                        }))
                    }) }
                }
                val pdus = entry?.pdus.orEmpty()
                if (pdus.size > 1 && tabs[tab] != CellularLiveDetailTab.Text) {
                    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        pdus.indices.forEach { index ->
                            FilterChip(selected = index == pduIndex, onClick = { pduIndex = index },
                                label = { Text("PDU ${index + 1}") })
                        }
                    }
                }
                when (tabs[tab]) {
                    CellularLiveDetailTab.Fields -> {
                        when {
                            loading -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                CircularProgressIndicator(Modifier.size(24.dp))
                                Text(stringResource(R.string.cell_live_decoding))
                            }
                            detail != null -> {
                                val (root, identity) = detail
                                val source = FieldReferenceSource.Cellular(message.recordId, message.subrecordIndex,
                                    message.windowGeneration, pduIndex, attempt)
                                fun action(action: ProtocolReferenceAction): ((ProtocolFieldOccurrence) -> Unit)? =
                                    referenceModel?.let { model ->
                                        { occurrence ->
                                            FieldReferenceContext.from(occurrence, source, identity)?.let { field ->
                                                val node = occurrence.lineage.last()
                                                val packet = if (action == ProtocolReferenceAction.ExplainField) {
                                                    val kind = PacketDataSourceKind.RawFrame.takeIf { node.dataSourceId == "raw" }
                                                    LearningPacketObservation.from(field, node, kind, java.util.UUID.randomUUID().toString())
                                                } else null
                                                model.open(field, action, packet) {
                                                    decoded?.first === root && pduIndex == source.pduIndex &&
                                                        attempt == source.decodeAttempt
                                                }
                                            }
                                        }
                                    }
                                ProtocolTreeView(root = root, modifier = Modifier.weight(1f).testTag("cell_live_tree"),
                                    selectedNode = selectedField, defaultExpansionDepth = 2,
                                    onFieldSelected = { selectedField = it }, onApplyFieldAsFilter = {}, showAnalysisActions = false,
                                    onOpenFieldReference = action(ProtocolReferenceAction.ViewSpecification),
                                    onExplainField = action(ProtocolReferenceAction.ExplainField))
                                selectedField?.let { node -> SelectionContainer {
                                    Text(node.label, Modifier.fillMaxWidth().heightIn(max = 120.dp).verticalScroll(rememberScrollState()),
                                        style = MaterialTheme.typography.bodySmall)
                                } }
                            }
                            else -> {
                                val current = prepared.first.copy(error = error ?: prepared.first.error)
                                val status = liveStatus(current)
                                CellularStatusLine(stringResource(cellularLiveStatusLabel(current)), status.tone)
                                val fields = remember(entry) { entry?.detailFields(message.record.receivedBoottimeNanos).orEmpty() }
                                if (fields.isNotEmpty()) SelectionContainer(Modifier.weight(1f)) {
                                    LazyColumn(Modifier.fillMaxSize()) {
                                        items(fields) { field ->
                                            val value = listOfNotNull(field.value.toString().take(4096), field.unit).joinToString(" ")
                                            Text("${field.name}: $value", style = MaterialTheme.typography.bodySmall)
                                        }
                                    }
                                }
                                if (error == CellularLiveError.DecoderUnavailable || error == CellularLiveError.DecoderTimeout) {
                                    TextButton(onClick = { attempt++ }) { Text(stringResource(R.string.cell_live_retry)) }
                                }
                            }
                        }
                    }
                    CellularLiveDetailTab.Text -> SelectionContainer(Modifier.weight(1f)) {
                        Text(remember(sipBytes) { sipBytes!!.toString(Charsets.UTF_8) },
                            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).testTag("cell_live_sip_text"),
                            style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                    }
                    CellularLiveDetailTab.Bytes -> {
                        val pdu = remember(pdus, pduIndex) { pdus.getOrNull(pduIndex)?.bytes(message.record) }
                        CellularLiveBytes(message.record.callbackBytes, pdu, Modifier.weight(1f))
                    }
                }
            }
        }
    }
    if (referenceModel != null) ProtocolReferencePanel(referenceModel)
}

@Composable
private fun CellularLiveBytes(raw: ByteArray, pdu: ByteArray?, modifier: Modifier) {
    var usePdu by remember(raw, pdu) { mutableStateOf(pdu != null) }
    val bytes = if (usePdu && pdu != null) pdu else raw
    var offset by remember(bytes) { mutableIntStateOf(0) }
    val end = minOf(bytes.size, offset + 1024)
    val hex = remember(bytes, offset) {
        BytesFormatter.format(bytes.copyOfRange(offset, end), PacketBytesFormat.HEX_DUMP)
            .lineSequence().mapIndexed { index, line -> "%08x".format(offset + index * 16) + line.drop(8) }.joinToString("\n")
    }
    Column(modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (pdu != null) FilterChip(selected = usePdu, onClick = { usePdu = true }, label = { Text(stringResource(R.string.cell_live_pdu)) })
            FilterChip(selected = !usePdu, onClick = { usePdu = false }, label = { Text(stringResource(R.string.cell_live_raw)) })
        }
        Text(stringResource(R.string.cell_raw_hex, offset, end, bytes.size), style = MaterialTheme.typography.bodySmall)
        Row {
            TextButton(enabled = offset > 0, onClick = { offset = (offset - 1024).coerceAtLeast(0) }) {
                Text(stringResource(R.string.cell_live_previous_bytes))
            }
            TextButton(enabled = end < bytes.size, onClick = { offset = end }) { Text(stringResource(R.string.cell_raw_more_bytes)) }
        }
        SelectionContainer(Modifier.weight(1f)) {
            Text(hex, Modifier.fillMaxSize().verticalScroll(rememberScrollState()).horizontalScroll(rememberScrollState()).testTag("cell_live_hex"),
                style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
        }
    }
}

internal fun cellularLiveFamily(item: CellularFullItem): String = when (item) {
    CellularFullItem.Lte -> "LTE RRC"
    CellularFullItem.Eps -> "EPS NAS"
    CellularFullItem.Nr -> "NR RRC"
    CellularFullItem.FiveGs -> "5GS NAS"
    CellularFullItem.Ims -> "IMS SIP"
}

private val cellularLiveTimeFormat = DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault())
private fun cellularLiveTime(micros: Long?): String = micros?.let {
    cellularLiveTimeFormat.format(Instant.ofEpochSecond(it / 1_000_000, it % 1_000_000 * 1000))
} ?: "—"

private fun cellularLiveStatusLabel(message: CellularLiveMessage): Int = when {
    message.error == CellularLiveError.DetailLimit -> R.string.cell_live_detail_limit
    message.error == CellularLiveError.InvalidTime -> R.string.cell_live_invalid_time
    message.error == CellularLiveError.DecoderUnavailable -> R.string.cell_live_decoder_unavailable
    message.error == CellularLiveError.DecoderTimeout -> R.string.cell_live_decoder_timeout
    message.status != null -> when (message.status) {
        RawRecordStatus.NoParser -> R.string.cell_live_no_parser
        RawRecordStatus.UnsupportedVersion -> R.string.cell_live_unsupported_version
        RawRecordStatus.UnsupportedChannel -> R.string.cell_live_unsupported_channel
        RawRecordStatus.MalformedRecord -> R.string.cell_live_malformed
        RawRecordStatus.TruncatedBySource -> R.string.cell_live_truncated
        RawRecordStatus.FragmentIncomplete -> R.string.cell_live_fragment
        RawRecordStatus.ReassemblyConflict -> R.string.cell_live_reassembly_conflict
        RawRecordStatus.ResourceLimit -> R.string.cell_live_resource_limit
        RawRecordStatus.MissingContext -> R.string.cell_live_missing_context
        RawRecordStatus.Converted -> R.string.cell_live_decoded
    }
    message.state == CellularLiveDecodeState.Decoded -> R.string.cell_live_decoded
    message.state == CellularLiveDecodeState.Unavailable -> R.string.cell_status_record_unknown
    message.state == CellularLiveDecodeState.OnDemand -> R.string.cell_live_on_demand
    else -> R.string.cell_live_decoding
}

private fun liveStatus(message: CellularLiveMessage): CellularStatus = when {
    message.error != null -> CellularStatus(cellularLiveStatusLabel(message), when (message.error) {
        CellularLiveError.DetailLimit -> StatusTone.Informational
        CellularLiveError.DecoderUnavailable, CellularLiveError.DecoderTimeout, CellularLiveError.InvalidTime -> StatusTone.Abnormal
    })
    message.status != null -> cellularRecordStatus(message.status.wire)
    message.state == CellularLiveDecodeState.Decoded -> CellularStatus(R.string.cell_status_decoded, StatusTone.Normal)
    message.state == CellularLiveDecodeState.Unavailable -> CellularStatus(R.string.cell_status_record_unknown, StatusTone.Unknown)
    else -> CellularStatus(cellularLiveStatusLabel(message), StatusTone.Processing)
}
