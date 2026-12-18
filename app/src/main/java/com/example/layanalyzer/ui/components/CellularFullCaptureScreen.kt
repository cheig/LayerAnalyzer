package com.example.layanalyzer.ui.components

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.model.CaptureHistoryStatus
import com.example.layanalyzer.model.cellularConversionStatus
import com.example.layanalyzer.model.cellularIntegrityStatus
import com.example.layanalyzer.model.historyStatuses
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
internal fun CellularFullCaptureScreen(
    vpnCapturing: Boolean,
    recentFiles: List<RecentCapture> = emptyList(),
    onOpen: (RecentCapture) -> Unit,
    onOpenRrcRadio: ((RecentCapture) -> Unit)? = null,
    onBack: () -> Unit,
    availableIds: Set<Int> = InstalledProbe.availableSubscriptionIds,
    captureProgress: StateFlow<FullCaptureProgress> = CellularFullCapture.progress,
    onRenameHistory: (suspend (RecentCapture, String) -> Unit)? = null,
    onDeleteHistory: (suspend (List<RecentCapture>) -> com.example.layanalyzer.model.CaptureHistoryDeleteResult)? = null
) {
    val context = LocalContext.current
    val progress by captureProgress.collectAsStateWithLifecycle()
    val live by CellularLiveCapture.state.collectAsStateWithLifecycle()
    var tab by rememberSaveable { mutableIntStateOf(if (progress.phase.active || live.captureId != null) 0 else 1) }
    val historyActions = remember(tab) { CaptureHistoryActions() }
    val deleting = historyActions.deleting
    val back = {
        if (!deleting) {
            if (historyActions.selecting) historyActions.toggleSelectionMode() else onBack()
        }
    }
    BackHandler(onBack = back)
    var lastLiveId by rememberSaveable { mutableStateOf(live.captureId) }
    LaunchedEffect(live.captureId) {
        if (live.captureId != null && live.captureId != lastLiveId) tab = 0
        lastLiveId = live.captureId
    }
    val selectionPersistence = remember(context) { SharedPreferencesCellularSelection(context) }
    val sourceStore = remember(selectionPersistence) { CellularSubscriptionSelectionStore(selectionPersistence) }
    var checked by remember(sourceStore) { mutableStateOf(sourceStore.load()) }
    val selectedAvailable = remember(checked, availableIds) {
        CellularSubscriptionSelection.fromIds(checked.subscriptionIds.filter {
            CellularSubscriptionCatalog.bundled.byId.getValue(it).numericSourceId in availableIds
        })
    }
    val request = remember(selectedAvailable, availableIds) { selectedAvailable?.resolveRequest(availableIds) }
    var search by rememberSaveable { mutableStateOf("") }
    var selectedOnly by rememberSaveable { mutableStateOf(false) }
    var showSourceResults by rememberSaveable { mutableStateOf(false) }
    var confirmationRequest by remember { mutableStateOf<CellularSubscriptionRequest?>(null) }
    var pending by remember { mutableStateOf<String?>(null) }
    var raw by rememberSaveable { mutableStateOf<String?>(null) }
    var exportId by rememberSaveable { mutableStateOf<String?>(null) }
    var renameId by rememberSaveable { mutableStateOf<String?>(null) }
    var showCoverage by rememberSaveable { mutableStateOf(false) }
    var showHelp by rememberSaveable { mutableStateOf(false) }
    var rootStatus by remember { mutableStateOf(CellularRootChecker.passiveStatus()) }
    val rootScope = rememberCoroutineScope()
    val phase = progress.phase
    val editable = !phase.active && pending == null && confirmationRequest == null
    val capturedId = live.captureId ?: progress.manifest?.captureId
    val history = remember(recentFiles, capturedId, phase.active) {
        recentFiles.filter { it.cellularRaw != null && (!phase.active || it.cellularRaw.captureId != capturedId) }
            .sortedByDescending { it.cellularRaw?.startedAtMillis }
    }
    val savedCapture = history.firstOrNull { it.cellularRaw?.captureId == capturedId }

    fun rememberSelection(selection: CellularSubscriptionSelection) {
        checked = selection
        sourceStore.save(selection)
        CellularFullCapture.consent.cancel()
    }

    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val token = pending
        pending = null
        if (token != null) {
            if (granted && !vpnCapturing) CellularCaptureService.startFull(context, token)
            else {
                CellularFullCapture.consent.cancel()
                CellularFullCapture.refused(if (granted) FullCapturePhase.Busy else FullCapturePhase.NotificationBlocked)
            }
        }
    }
    DisposableEffect(Unit) { onDispose { CellularFullCapture.consent.cancel() } }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.cell_full_title)) },
                navigationIcon = {
                    IconButton(onClick = back, enabled = !deleting) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back))
                    }
                },
                actions = { TextButton(onClick = { showHelp = true }) { Text(stringResource(R.string.cell_full_help)) } }
            )
        },
        bottomBar = {
            Surface(tonalElevation = 3.dp) {
                Column {
                    val selectingHistory = tab == 2 && historyActions.selecting
                    if (!selectingHistory || phase.active) {
                        CellularCaptureFooter(progress, canStart = editable && !vpnCapturing && request != null && !deleting,
                            onStop = CellularFullCapture::stop, onStart = { confirmationRequest = request },
                            historyTab = tab == 2)
                    }
                    if (selectingHistory) CaptureHistoryBatchBar(historyActions, history.map { it.localPath }.toSet())
                }
            }
        }
    ) { padding ->
        Column(Modifier.padding(padding).fillMaxSize()) {
            TabRow(selectedTabIndex = tab) {
                Tab(selected = tab == 0, enabled = !deleting, onClick = { tab = 0 }, text = { Text(stringResource(R.string.cell_live_tab)) })
                Tab(selected = tab == 1, enabled = !deleting, onClick = { tab = 1 }, text = { Text(stringResource(R.string.cell_live_settings)) })
                Tab(selected = tab == 2, enabled = !deleting, onClick = { tab = 2 }, text = { Text(stringResource(R.string.cell_capture_history_tab)) })
            }
            if (tab == 0) {
                Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
                    cellularLiveStatusPhase(progress, vpnCapturing, savedCapture != null)?.let {
                        CellularPhaseLine(it, vpnCapturing, Modifier.padding(vertical = 4.dp))
                    }
                    if (!phase.active && savedCapture != null) {
                        var actions by rememberSaveable(capturedId) { mutableStateOf(false) }
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(savedCapture.displayName, style = MaterialTheme.typography.titleSmall,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(stringResource(R.string.cell_history_raw_counts,
                                    savedCapture.cellularRaw?.recordCount ?: 0L, savedCapture.frameCount),
                                    style = MaterialTheme.typography.bodySmall)
                                savedCapture.historyStatuses().forEach {
                                    CellularHistoryStatusLine(it, savedCapture.cellularRaw?.undecodedRecords ?: 0)
                                }
                            }
                            if (savedCapture.frameCount > 0) TextButton(onClick = { exportId = capturedId }) {
                                Text(stringResource(R.string.cell_full_export_short))
                            }
                            Box {
                                IconButton(onClick = { actions = true }) {
                                    Icon(Icons.Default.MoreVert, stringResource(R.string.more_file_actions))
                                }
                                DropdownMenu(expanded = actions, onDismissRequest = { actions = false }) {
                                    DropdownMenuItem(text = { Text(stringResource(R.string.cell_raw_title)) },
                                        onClick = { actions = false; raw = capturedId })
                                    DropdownMenuItem(text = { Text(stringResource(R.string.cell_capture_rename)) },
                                        onClick = { actions = false; renameId = capturedId })
                                }
                            }
                        }
                    }
                    CellularLiveMessagesPanel(live, Modifier.weight(1f))
                }
            } else if (tab == 2) {
                CellularCaptureHistory(history, onSelect = { raw = it }, modifier = Modifier.weight(1f),
                    actions = historyActions, onRename = onRenameHistory, onDelete = onDeleteHistory)
            } else {
                Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(stringResource(R.string.cell_full_status), style = MaterialTheme.typography.titleMedium)
                        CellularPhaseLine(progress.startRefusal ?: phase, vpnCapturing)
                        CellularRootStatusLine(rootStatus)
                        OutlinedButton(
                            onClick = {
                                rootStatus = CellularRootStatus.Checking
                                rootScope.launch {
                                    rootStatus = withContext(Dispatchers.IO) { CellularRootChecker.verifyRootAccess() }
                                }
                            },
                            enabled = editable && rootStatus != CellularRootStatus.Checking
                        ) {
                            Text(stringResource(R.string.cell_root_check_action))
                        }
                        if (phase.active || progress.manifest != null) {
                            Text(stringResource(R.string.cell_full_received, progress.received, progress.archived))
                            if (progress.request != null) TextButton(onClick = { showSourceResults = !showSourceResults }) {
                                Text(stringResource(R.string.cell_subscription_results))
                            }
                            if (showSourceResults) CellularV5Subscriptions(progress.request, progress.capability, progress.sourceTotals)
                        }
                        progress.manifest?.let { manifest ->
                            if (!phase.active && savedCapture != null) TextButton(onClick = { raw = manifest.captureId }) {
                                Text(stringResource(R.string.cell_raw_title))
                            }
                            CellularFullResultSummary(manifest)
                        }
                    }
                    HorizontalDivider()
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(stringResource(R.string.cell_full_protocols), style = MaterialTheme.typography.titleMedium)
                        Text(stringResource(R.string.cell_full_selection_hint), style = MaterialTheme.typography.bodySmall)
                        OutlinedTextField(value = search, onValueChange = { search = it },
                            label = { Text(stringResource(R.string.cell_subscription_search)) }, singleLine = true,
                            modifier = Modifier.fillMaxWidth(), enabled = editable)
                        Row {
                            TextButton(enabled = editable && availableIds.isNotEmpty(), onClick = {
                                CellularSubscriptionSelection.selectAll(availableNumericSourceIds = availableIds)?.let(::rememberSelection)
                            }) { Text(stringResource(R.string.cell_full_select_all)) }
                            TextButton(enabled = editable && checked.subscriptionIds.isNotEmpty(), onClick = {
                                rememberSelection(requireNotNull(CellularSubscriptionSelection.fromIds(emptySet())))
                            }) { Text(stringResource(R.string.cell_full_select_none)) }
                        }
                        if (availableIds.isEmpty()) Text(stringResource(R.string.cell_subscription_device_unavailable),
                            style = MaterialTheme.typography.bodySmall)
                        val displayedSelection = if (phase.active) progress.request?.subscriptionIds.orEmpty() else checked.subscriptionIds
                        FilterChip(selected = selectedOnly, onClick = { selectedOnly = !selectedOnly },
                            label = { Text(stringResource(R.string.cell_subscription_selected_only, displayedSelection.size)) })
                        CellularSubscriptionTree(
                            selectedIds = displayedSelection,
                            availableIds = availableIds,
                            search = search,
                            selectedOnly = selectedOnly,
                            editable = editable,
                            onSelection = ::rememberSelection
                        )
                        if (request == null && !phase.active) Text(stringResource(R.string.cell_full_select_required),
                            style = MaterialTheme.typography.bodySmall)
                        TextButton(onClick = { showCoverage = true }) { Text(stringResource(R.string.cell_coverage_catalog_action)) }
                    }
                }
            }
        }
    }

    raw?.let { id ->
        CellularRawRecordsDialog(
            captureId = id,
            onOpen = onOpen,
            onOpenRrcRadio = onOpenRrcRadio,
            onDismiss = { raw = null }
        )
    }
    exportId?.let { id ->
        history.firstOrNull { it.cellularRaw?.captureId == id }?.let { capture ->
            CellularSessionExportDialog(id, capture.displayName, pcapOnly = true) { exportId = null }
        }
    }
    renameId?.let { id ->
        history.firstOrNull { it.cellularRaw?.captureId == id }?.let { capture ->
            CellularCaptureRenameDialog(id, capture.displayName, onSaved = { renameId = null }) { renameId = null }
        }
    }
    if (showCoverage) {
        CellularCoverageDialog(selected = emptyList(), subscriptions = null, onClose = { showCoverage = false })
    }
    if (showHelp) CellularCaptureHelpDialog { showHelp = false }
    confirmationRequest?.let { requested ->
        CellularCaptureConfirmationDialog(
            request = requested,
            canConfirm = !vpnCapturing && !phase.active,
            sourcesAvailable = requested.numericSourceIds.all { it in availableIds },
            onDismiss = {
                confirmationRequest = null
                CellularFullCapture.consent.cancel()
            },
            onConfirm = { confirmed ->
                confirmationRequest = null
                val token = CellularFullCapture.consent.confirmSubscriptions(confirmed)
                if (Build.VERSION.SDK_INT >= 33 && context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                    pending = token
                    if (!permission.safeLaunch(Manifest.permission.POST_NOTIFICATIONS, context)) {
                        pending = null
                        CellularFullCapture.consent.cancel()
                    }
                } else CellularCaptureService.startFull(context, token)
            }
        )
    }
}

@Composable
internal fun CellularCaptureFooter(progress: FullCaptureProgress, canStart: Boolean,
                                   onStop: () -> Unit, onStart: () -> Unit, historyTab: Boolean = false) {
    val phase = progress.phase
    if (phase.processing) {
        val processed = progress.conversionProcessed
        val total = progress.manifest?.archived ?: 0
        Column(Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)) {
            CellularStatusLine(when {
                phase != FullCapturePhase.Converting -> stringResource(cellularFullPhaseLabel(phase, false))
                processed == null -> stringResource(R.string.cell_full_verifying)
                else -> stringResource(R.string.cell_full_processing_count, processed, total)
            }, StatusTone.Processing)
            if (processed != null && total > 0) {
                LinearProgressIndicator(progress = { (processed.toDouble() / total).toFloat().coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth())
            } else LinearProgressIndicator(Modifier.fillMaxWidth())
        }
    } else {
        Row(Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal = 16.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.End) {
            Button(onClick = if (phase.active) onStop else onStart,
                enabled = phase != FullCapturePhase.CleanupUnknown && (phase.active || canStart)) {
                Text(stringResource(when {
                    phase.active -> R.string.stop
                    historyTab -> R.string.cell_history_start_new
                    else -> R.string.start
                }))
            }
        }
    }
}

@Composable
private fun CellularV5Subscriptions(
    request: CellularSubscriptionRequest?,
    capability: CellularV5Capability?,
    totals: Map<Int, LiveSourceTotals>
) {
    val results = capability?.subscriptions.orEmpty().associateBy { it.numericSourceId }
    request?.subscriptions.orEmpty().forEach { source ->
        val result = results[source.numericSourceId]
        val status = cellularSubscription(result?.status).presentation()
        val count = totals[source.numericSourceId]
        CellularStatusLine(stringResource(R.string.cell_live_source_counts, source.name, stringResource(status.label),
            cellularCount(count?.received), cellularCount(count?.archived)), status.tone)
    }
    if (results.isNotEmpty()) CellularDiagnostics {
        results.values.sortedBy { it.numericSourceId }.joinToString("\n") {
            "source=${it.numericSourceId} code=0x%04X status=${it.status} result=${it.result}".format(it.code)
        }
    }
}

@Composable
internal fun CellularCaptureHelpDialog(onClose: () -> Unit) {
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(stringResource(R.string.cell_full_help_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.cell_full_requirements))
                Text(stringResource(R.string.cell_full_selection_hint))
                Text(stringResource(R.string.cell_full_scope))
                Text(stringResource(R.string.cell_full_synthetic_headers))
                Text(stringResource(R.string.cell_full_consent))
            }
        },
        confirmButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.close)) } }
    )
}

@Composable
internal fun CellularFullResultSummary(m: CellularRawManifest) {
    Text(stringResource(R.string.cell_full_summary, m.archived, m.conversion.frameCount))
    if (m.interrupted) CellularHistoryStatusLine(CaptureHistoryStatus.Interrupted)
    CellularHistoryStatusLine(cellularIntegrityStatus(m.rawComplete))
    CellularHistoryStatusLine(cellularConversionStatus(m.conversion.state, m.archived, m.undecodedRecords), m.undecodedRecords)
    CellularStatusLine(cellularStopStatus(m.stopReason))
    if (m.schemaVersion == 4 && m.conversionComplete) {
        Text(stringResource(R.string.cell_full_structured_summary, m.conversion.structuredRecordCount,
            m.conversion.convertedRecords, m.undecodedRecords))
        Text(stringResource(R.string.cell_full_parsed_scope), style = MaterialTheme.typography.bodySmall)
    } else {
        Text(stringResource(R.string.cell_full_unprocessed_summary, m.undecodedRecords,
            m.archived - m.conversion.processedRecords))
    }
    m.helperFinal?.let { h -> Text(stringResource(R.string.cell_full_totals, h.byCode.sumOf { it.targetReceived },
        h.byCode.sumOf { it.emitted }, h.byCode.sumOf { it.targetReceived - it.emitted })) }
    val cleanup = listOf(m.cleanup.unsubscribe, m.cleanup.release, m.cleanup.deinit).map { it.presentation() }
    val cleanupTone = when {
        cleanup.any { it.tone == StatusTone.Abnormal } -> StatusTone.Abnormal
        cleanup.any { it.tone == StatusTone.Unknown } -> StatusTone.Unknown
        cleanup.any { it.tone == StatusTone.Normal } -> StatusTone.Normal
        else -> StatusTone.Informational
    }
    CellularStatusLine(stringResource(R.string.cell_status_cleanup, stringResource(cleanup[0].label),
        stringResource(cleanup[1].label), stringResource(cleanup[2].label)), cleanupTone)
    CellularStatusLine(when (m.cleanup.helperExited) {
        true -> CellularStatus(R.string.cell_status_exited, StatusTone.Normal)
        false -> CellularStatus(R.string.cell_status_not_exited, StatusTone.Abnormal)
        null -> CellularStatus(R.string.cell_status_exit_unknown, StatusTone.Unknown)
    })
    CellularDiagnostics {
        "rawComplete=${m.rawComplete}\ninterrupted=${m.interrupted}\nconversion=${m.conversion.state}\n" +
            "stopReason=${m.stopReason}\nunsubscribe=${m.cleanup.unsubscribe.name}\nrelease=${m.cleanup.release.name}\n" +
            "deinit=${m.cleanup.deinit.name}\nhelperExited=${m.cleanup.helperExited}"
    }
}

internal fun cellularLiveStatusPhase(
    progress: FullCaptureProgress,
    vpnCapturing: Boolean,
    hasSavedCapture: Boolean
): FullCapturePhase? {
    progress.startRefusal?.let { return it }
    val phase = progress.phase
    return when {
        phase == FullCapturePhase.CleanupUnknown || phase == FullCapturePhase.Denied ||
            phase == FullCapturePhase.RootUnavailable || phase == FullCapturePhase.DeviceUnsupported ||
            phase == FullCapturePhase.IncompatibleHelper || phase == FullCapturePhase.SaveFailed -> phase
        !phase.active && vpnCapturing -> FullCapturePhase.Busy
        !phase.active && hasSavedCapture -> null
        phase.processing || phase == FullCapturePhase.Capturing -> null
        else -> phase
    }
}

@Composable
private fun CellularRootStatusLine(status: CellularRootStatus, modifier: Modifier = Modifier) {
    val (label, tone) = when (status) {
        CellularRootStatus.RootMissing -> R.string.cell_root_status_missing to StatusTone.Abnormal
        CellularRootStatus.SuDetected -> R.string.cell_root_status_detected to StatusTone.Informational
        CellularRootStatus.Checking -> R.string.cell_root_status_checking to StatusTone.Processing
        CellularRootStatus.Granted -> R.string.cell_root_status_granted to StatusTone.Normal
        CellularRootStatus.Denied -> R.string.cell_root_status_denied to StatusTone.Abnormal
    }
    CellularStatusLine(stringResource(label), tone, modifier)
}

@Composable
private fun CellularPhaseLine(phase: FullCapturePhase, vpnCapturing: Boolean, modifier: Modifier = Modifier) {
    val tone = when (phase) {
        FullCapturePhase.Authorizing, FullCapturePhase.Subscribing, FullCapturePhase.Stopping,
        FullCapturePhase.Archiving, FullCapturePhase.Converting -> StatusTone.Processing
        FullCapturePhase.Capturing, FullCapturePhase.Ready -> StatusTone.Normal
        FullCapturePhase.Denied, FullCapturePhase.RootUnavailable, FullCapturePhase.DeviceUnsupported,
        FullCapturePhase.NotificationBlocked, FullCapturePhase.IncompatibleHelper,
        FullCapturePhase.SaveFailed -> StatusTone.Abnormal
        FullCapturePhase.CleanupUnknown -> StatusTone.Unknown
        else -> StatusTone.Informational
    }
    CellularStatusLine(stringResource(cellularFullPhaseLabel(phase, vpnCapturing)), tone, modifier)
}

internal fun cellularFullItemLabel(item: CellularFullItem): Int = when (item) {
    CellularFullItem.Lte -> R.string.cell_full_item_lte
    CellularFullItem.Eps -> R.string.cell_full_item_eps
    CellularFullItem.Ims -> R.string.cell_full_item_ims
    CellularFullItem.Nr -> R.string.cell_full_item_nr
    CellularFullItem.FiveGs -> R.string.cell_full_item_fivegs
}

private fun cellularFullPhaseLabel(phase: FullCapturePhase, vpnCapturing: Boolean): Int = when (phase) {
    FullCapturePhase.Idle -> if (vpnCapturing) R.string.cell_busy else R.string.cell_idle
    FullCapturePhase.Authorizing -> R.string.cell_authorizing
    FullCapturePhase.Subscribing -> R.string.cell_registering
    FullCapturePhase.Capturing -> R.string.cell_subscribed
    FullCapturePhase.PartialSubscriptions -> R.string.cell_full_partial_subscriptions
    FullCapturePhase.Stopping -> R.string.cell_stopping
    FullCapturePhase.Archiving -> R.string.cell_full_archiving
    FullCapturePhase.Converting -> R.string.cell_full_converting
    FullCapturePhase.Ready -> R.string.cell_full_ready
    FullCapturePhase.Partial -> R.string.cell_full_partial
    FullCapturePhase.Denied -> R.string.cell_denied
    FullCapturePhase.RootUnavailable -> R.string.cell_root_unavailable
    FullCapturePhase.DeviceUnsupported -> R.string.cell_device_unsupported
    FullCapturePhase.NotificationBlocked -> R.string.cell_notify_blocked
    FullCapturePhase.Busy -> if (vpnCapturing) R.string.cell_busy else R.string.cell_full_retry_busy
    FullCapturePhase.Unavailable -> R.string.cell_unavailable
    FullCapturePhase.IncompatibleHelper -> R.string.cell_full_helper_mismatch
    FullCapturePhase.SaveFailed -> R.string.cell_save_failed
    FullCapturePhase.CleanupUnknown -> R.string.cell_full_cleanup
}
