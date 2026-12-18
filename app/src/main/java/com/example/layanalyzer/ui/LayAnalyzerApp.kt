// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ui

import com.example.layanalyzer.BuildConfig
import com.example.layanalyzer.LayerAnalyzerApplication
import androidx.activity.compose.BackHandler
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.ui.res.stringResource
import androidx.paging.compose.collectAsLazyPagingItems
import com.example.layanalyzer.R
import com.example.layanalyzer.ai.agent.AgentSettings
import com.example.layanalyzer.ai.client.GatewayAccountUiState
import com.example.layanalyzer.ai.playbook.AgentPlaybook
import com.example.layanalyzer.data.recipe.CaptureDiffBootstrap
import com.example.layanalyzer.model.AgentConsentPrompt
import com.example.layanalyzer.model.AnalysisScope
import com.example.layanalyzer.model.AgentEvidenceScope
import com.example.layanalyzer.model.ExportResult
import com.example.layanalyzer.model.RtpStreamIdentity
import com.example.layanalyzer.model.TcpGraphRequest
import com.example.layanalyzer.model.rtpWavFileName
import com.example.layanalyzer.model.WorkspacePage
import com.example.layanalyzer.media.RtpPlayerState
import com.example.layanalyzer.ui.components.CellularRrcRadioScreen
import com.example.layanalyzer.ui.components.PacketDetailScreen
import com.example.layanalyzer.ui.components.PacketListScreen
import com.example.layanalyzer.ui.components.PacketListAgentInputs
import com.example.layanalyzer.ui.components.PacketListCellularRrcInputs
import com.example.layanalyzer.ui.components.PacketListRtpInputs
import com.example.layanalyzer.ui.components.PacketListTcpSrtInputs
import com.example.layanalyzer.ui.components.PacketListTlsInputs
import com.example.layanalyzer.ui.components.PacketListVoipInputs
import com.example.layanalyzer.ui.components.TcpStreamGraphScreen
import com.example.layanalyzer.ui.components.shareExportResult
import com.example.layanalyzer.ui.components.rtp.rtpExportDestination
import com.example.layanalyzer.viewmodel.PacketDetailViewModel
import com.example.layanalyzer.viewmodel.PacketListViewModel
import com.example.layanalyzer.viewmodel.ProtocolAgentViewModel
import com.example.layanalyzer.viewmodel.RtpViewModel
import com.example.layanalyzer.viewmodel.VoipCallsViewModel
import androidx.compose.ui.platform.LocalContext
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun LayAnalyzerApp(
    listViewModel: PacketListViewModel,
    detailViewModel: PacketDetailViewModel,
    agentViewModel: ProtocolAgentViewModel,
    rtpViewModel: RtpViewModel,
    /** RTP3-UI-01: the VoIP call list; its state is threaded down to `PacketListScreen`. */
    voipCallsViewModel: VoipCallsViewModel,
    agentConfiguration: AgentSettings = AgentSettings(),
    agentConsentPrompt: AgentConsentPrompt? = null,
    gatewayAccount: GatewayAccountUiState = GatewayAccountUiState(),
    onExitConfirmed: () -> Unit = {}
) {
    // UI language: the ViewModel persists the choice and bumps this counter; we
    // recreate the Activity so Compose re-reads every stringResource.  The
    // counter (not the language itself) is what we key on, so re-selecting the
    // current language — already filtered out one level down — cannot loop.
    val activity = LocalContext.current as? android.app.Activity
    val uiLanguageVersion by listViewModel.uiLanguageChangeVersion.collectAsStateWithLifecycle()
    LaunchedEffect(uiLanguageVersion) {
        if (uiLanguageVersion > 0L) {
            activity?.recreate()
        }
    }

    val selectedPacket by detailViewModel.selectedPacket.collectAsStateWithLifecycle()
    val isDetailLoading by detailViewModel.isLoading.collectAsStateWithLifecycle()
    val currentFile by listViewModel.currentFile.collectAsStateWithLifecycle()
    val displayFilterUiState by listViewModel.displayFilterUiState.collectAsStateWithLifecycle()
    val isFiltering by listViewModel.isFiltering.collectAsStateWithLifecycle()
    val preferences by listViewModel.preferences.collectAsStateWithLifecycle()
    val tcpStreamGraph by listViewModel.tcpStreamGraph.collectAsStateWithLifecycle()
    val showCellularRrc by listViewModel.showCellularRrcScreen.collectAsStateWithLifecycle()
    val cellularRrcState by listViewModel.cellularRrcState.collectAsStateWithLifecycle()

    val listState = remember(currentFile?.localPath, displayFilterUiState.appliedExpression) { LazyListState() }
    var showExitConfirmation by rememberSaveable { mutableStateOf(false) }
    var pendingRtpIdentity by remember { mutableStateOf<RtpStreamIdentity?>(null) }

    BackHandler(
        enabled = selectedPacket == null && !isDetailLoading && !showExitConfirmation
    ) {
        showExitConfirmation = true
    }

    LaunchedEffect(selectedPacket?.frameNumber) {
        selectedPacket?.frameNumber?.let { listViewModel.selectWorkspaceFrame(it) }
    }

    LaunchedEffect(
        selectedPacket?.frameNumber,
        displayFilterUiState.appliedExpression,
        displayFilterUiState.visibleCount,
        isFiltering
    ) {
        if (!isFiltering && selectedPacket != null) {
            detailViewModel.refreshNavigation()
        }
    }

    val features = preferences.offlineFeatures
    var showTimeline by remember(features.timeline, currentFile, displayFilterUiState.appliedExpression) { mutableStateOf(false) }
    currentFile?.let { file ->
        if (features.timeline && showTimeline) com.example.layanalyzer.ui.components.TimelineEvidenceDialog(
            listViewModel.timelineEvidence, file,
            open = { frame -> showTimeline = false; detailViewModel.loadPacketDetail(frame) },
            close = { showTimeline = false }
        )
    }
    val appContext = LocalContext.current
    var showRecipe by rememberSaveable(features.recipe) { mutableStateOf(false) }
    if (features.recipe && showRecipe) com.example.layanalyzer.ui.components.RecipeDialog(
        listViewModel.recipeComparison, currentFile,
        locate = listViewModel::locateDiffRecipeFrame,
        open = { frame -> showRecipe = false; detailViewModel.loadPacketDetail(frame) },
        onAnalyzeDiff = { _, recipeTitle, sideA, sideB ->
            val bootstrap = CaptureDiffBootstrap.build(recipeTitle, sideA, sideB)
            val question = appContext.getString(R.string.recipe_ai_compare_question, recipeTitle)
            showRecipe = false
            listViewModel.selectWorkspacePage(WorkspacePage.Agent)
            agentViewModel.submitQuestion(
                question = question,
                scope = AnalysisScope.CompleteFile,
                playbookId = AgentPlaybook.CAPTURE_AB_DIFF_ID,
                abDiffBootstrapSection = bootstrap
            )
        },
        close = { showRecipe = false }
    )

    // 拆分子 Composable 宿主与分组收集函数，控制单函数 DEX 局部变量寄存器数在 255 以内，防止 ART VerifyError。
    val activeTcpStreamGraph = tcpStreamGraph
    if (activeTcpStreamGraph != null) {
        TcpStreamGraphScreen(
            state = activeTcpStreamGraph,
            onRequest = listViewModel::showTcpStreamGraph,
            onPacketClick = { frame ->
                listViewModel.closeTcpStreamGraph()
                detailViewModel.loadPacketDetail(frame)
            },
            onBack = listViewModel::closeTcpStreamGraph
        )
    } else if (showCellularRrc) {
        CellularRrcRadioScreen(
            state = cellularRrcState,
            onRefresh = listViewModel::refreshCellularRrc,
            onPacketClick = { frame ->
                listViewModel.closeCellularRrc()
                detailViewModel.loadPacketDetail(frame)
            },
            onBack = listViewModel::closeCellularRrc
        )
    } else if (selectedPacket == null && !isDetailLoading) {
        LayAnalyzerPacketListHost(
            listViewModel = listViewModel,
            detailViewModel = detailViewModel,
            agentViewModel = agentViewModel,
            rtpViewModel = rtpViewModel,
            voipCallsViewModel = voipCallsViewModel,
            listState = listState,
            appliedDisplayFilter = displayFilterUiState.appliedExpression,
            rtpHeuristicEnabled = preferences.rtpHeuristicEnabled,
            pendingRtpIdentity = pendingRtpIdentity,
            onClearPendingRtpIdentity = { pendingRtpIdentity = null },
            agentConfiguration = agentConfiguration,
            agentConsentPrompt = agentConsentPrompt,
            gatewayAccount = gatewayAccount,
            onShowTimeline = { showTimeline = true },
            onShowRecipe = { showRecipe = true }
        )
    } else {
        LayAnalyzerPacketDetailHost(
            listViewModel = listViewModel,
            detailViewModel = detailViewModel,
            defaultTreeExpansionDepth = preferences.defaultTreeExpansionDepth,
            appliedFilter = displayFilterUiState.draftExpression,
            onAnalyzeRtpStream = { identity ->
                pendingRtpIdentity = identity
                detailViewModel.clearSelection()
            }
        )
    }

    if (showExitConfirmation) {
        AlertDialog(
            onDismissRequest = { showExitConfirmation = false },
            title = { Text(stringResource(R.string.exit_confirmation_title)) },
            text = { Text(stringResource(R.string.exit_confirmation_message)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        showExitConfirmation = false
                        onExitConfirmed()
                    }
                ) {
                    Text(stringResource(R.string.exit_confirmation_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { showExitConfirmation = false }) {
                    Text(stringResource(R.string.cancel))
                }
            }
        )
    }
}

@Composable
private fun LayAnalyzerPacketListHost(
    listViewModel: PacketListViewModel,
    detailViewModel: PacketDetailViewModel,
    agentViewModel: ProtocolAgentViewModel,
    rtpViewModel: RtpViewModel,
    voipCallsViewModel: VoipCallsViewModel,
    listState: LazyListState,
    appliedDisplayFilter: String,
    rtpHeuristicEnabled: Boolean,
    pendingRtpIdentity: RtpStreamIdentity?,
    onClearPendingRtpIdentity: () -> Unit,
    agentConfiguration: AgentSettings,
    agentConsentPrompt: AgentConsentPrompt?,
    gatewayAccount: GatewayAccountUiState,
    onShowTimeline: () -> Unit,
    onShowRecipe: () -> Unit
) {
    val packetItems = listViewModel.packetFlow.collectAsLazyPagingItems()
    val currentFile by listViewModel.currentFile.collectAsStateWithLifecycle()
    val displayFilterUiState by listViewModel.displayFilterUiState.collectAsStateWithLifecycle()
    val isFiltering by listViewModel.isFiltering.collectAsStateWithLifecycle()
    val workspacePage by listViewModel.workspacePage.collectAsStateWithLifecycle()
    val openProgress by listViewModel.openProgress.collectAsStateWithLifecycle()
    val openError by listViewModel.openError.collectAsStateWithLifecycle()
    val espDecryptionNotice by listViewModel.espDecryptionNotice.collectAsStateWithLifecycle()
    val largeCaptureWarning by listViewModel.largeCaptureWarning.collectAsStateWithLifecycle()
    val recentFiles by listViewModel.recentFiles.collectAsStateWithLifecycle()
    val searchState by listViewModel.searchState.collectAsStateWithLifecycle()
    val expertSummary by listViewModel.expertSummary.collectAsStateWithLifecycle()
    val statisticsState by listViewModel.statisticsState.collectAsStateWithLifecycle()
    val flowGraph by listViewModel.flowGraph.collectAsStateWithLifecycle()
    val httpObjectsState by listViewModel.httpObjectsState.collectAsStateWithLifecycle()
    val packetContextActions by listViewModel.packetContextActions.collectAsStateWithLifecycle()
    val highlightedFrames by listViewModel.highlightedFrames.collectAsStateWithLifecycle()
    val preferences by listViewModel.preferences.collectAsStateWithLifecycle()
    val listExportState by listViewModel.exportState.collectAsStateWithLifecycle()
    val decodeAsRules by listViewModel.decodeAsRules.collectAsStateWithLifecycle()
    val healthSummary by listViewModel.healthSummary.collectAsStateWithLifecycle()
    val workspace by listViewModel.workspace.collectAsStateWithLifecycle()
    // EVL-EXPORT-01: whether the evidence-frame export scope may be offered.
    // Derived from the workspace evidence set; fail-closed when it is empty or
    // the frame set cannot be compiled.
    val evidenceFramesScopeAvailability by listViewModel.evidenceFramesScopeAvailability.collectAsStateWithLifecycle()
    val communicationAnalysis by listViewModel.communicationAnalysis.collectAsStateWithLifecycle()
    val analysisJob by listViewModel.analysisJob.collectAsStateWithLifecycle()

    val tlsInputs = collectPacketListTlsInputs(listViewModel)
    val agentInputs = collectPacketListAgentInputs(
        listViewModel = listViewModel,
        detailViewModel = detailViewModel,
        agentViewModel = agentViewModel,
        appliedDisplayFilter = appliedDisplayFilter,
        agentConfiguration = agentConfiguration,
        agentConsentPrompt = agentConsentPrompt,
        gatewayAccount = gatewayAccount
    )
    val rtpInputs = collectPacketListRtpInputs(
        listViewModel = listViewModel,
        rtpViewModel = rtpViewModel,
        rtpHeuristicEnabled = rtpHeuristicEnabled,
        pendingRtpIdentity = pendingRtpIdentity,
        onClearPendingRtpIdentity = onClearPendingRtpIdentity
    )
    val voipInputs = collectPacketListVoipInputs(voipCallsViewModel)
    val srtState by listViewModel.srtState.collectAsStateWithLifecycle()
    val tcpSrtInputs = PacketListTcpSrtInputs(
        srtState = srtState,
        onRefreshSrt = listViewModel::refreshSrt,
        onCancelSrt = listViewModel::cancelSrt,
        onTcpStreamGraph = listViewModel::showTcpStreamGraph
    )
    val cellularRrcState by listViewModel.cellularRrcState.collectAsStateWithLifecycle()
    val cellularRrcInputs = PacketListCellularRrcInputs(
        cellularRrcState = cellularRrcState,
        onShowCellularRrc = listViewModel::showCellularRrc,
        onRefreshCellularRrc = listViewModel::refreshCellularRrc,
        onOpenRecentForRrc = listViewModel::openRecentCaptureForRrc
    )

    PacketListScreen(
        onShowTimeline = onShowTimeline,
        onShowRecipe = onShowRecipe,
        packetItems = packetItems,
        currentFile = currentFile,
        tls = tlsInputs,
        openProgress = openProgress,
        openError = openError,
        espDecryptionNotice = espDecryptionNotice,
        largeCaptureWarning = largeCaptureWarning,
        recentFiles = recentFiles,
        displayFilterUiState = displayFilterUiState,
        isFiltering = isFiltering,
        searchState = searchState,
        expertSummary = expertSummary,
        statisticsState = statisticsState,
        flowGraph = flowGraph,
        onFlowGraph = listViewModel::showFlowGraph,
        onCloseFlowGraph = listViewModel::closeFlowGraph,
        httpObjectsState = httpObjectsState,
        packetContextActions = packetContextActions,
        highlightedFrames = highlightedFrames,
        communicationAnalysis = communicationAnalysis,
        analysisJob = analysisJob,
        agent = agentInputs,
        preferences = preferences,
        exportState = listExportState,
        decodeAsRules = decodeAsRules,
        healthSummary = healthSummary,
        workspace = workspace,
        evidenceFramesScopeAvailability = evidenceFramesScopeAvailability,
        scenarioTemplates = listViewModel.scenarioTemplates,
        listState = listState,
        workspacePage = workspacePage,
        onWorkspacePageChange = listViewModel::selectWorkspacePage,
        onOpenCapture = { listViewModel.openCaptureUri(it) },
        onOpenRecent = { listViewModel.openRecentCapture(it) },
        onRenameRecent = listViewModel::renameRecentCapture,
        onDeleteCaptures = listViewModel::deleteRecentCaptures,
        onCloseFile = { listViewModel.closeFile() },
        onCancelOpen = { listViewModel.cancelOpen() },
        onDismissError = { listViewModel.clearOpenError() },
        onDismissEspDecryptionNotice = { listViewModel.clearEspDecryptionNotice() },
        onConfirmLargeCapture = { listViewModel.confirmLargeCapture() },
        onDismissLargeCapture = { listViewModel.dismissLargeCaptureWarning() },
        onDisplayFilterChange = { listViewModel.updateDisplayFilter(it) },
        onApplyDisplayFilter = { listViewModel.applyDisplayFilter() },
        onCancelDisplayFilter = { listViewModel.cancelFiltering() },
        onClearDisplayFilter = { listViewModel.clearDisplayFilter() },
        onSearchModeChange = { listViewModel.updateSearchMode(it) },
        onSearchQueryChange = { listViewModel.updateSearchQuery(it) },
        onRunSearch = {
            listViewModel.runSearch { frameNumber ->
                detailViewModel.loadPacketDetail(frameNumber)
            }
        },
        onCancelSearch = { listViewModel.cancelSearch() },
        onRefreshExpertInfo = { listViewModel.refreshExpertSummary() },
        onCancelExpertInfo = { listViewModel.cancelExpertSummary() },
        onRefreshStatistics = { listViewModel.refreshStatistics() },
        onCancelStatistics = { listViewModel.cancelStatistics() },
        onExportStatisticsCsv = { listViewModel.exportStatisticsCsv(it) },
        onLoadHttpObjects = { listViewModel.loadHttpObjects() },
        onExportHttpObject = { listViewModel.exportHttpObjectForShare(it) },
        onExportAllHttpObjects = { listViewModel.exportAllHttpObjectsForShare() },
        onPreparePacketContextActions = { listViewModel.preparePacketContextActions(it) },
        onApplyPacketFollowFilter = { listViewModel.applyScenarioStep(it) },
        onTogglePacketHighlight = { listViewModel.togglePacketHighlight(it) },
        timeActions = com.example.layanalyzer.ui.components.TimeActions(
            0, listViewModel.timeReferences.collectAsStateWithLifecycle().value,
            { listViewModel.changeClock(frame = it) }, { detailViewModel.loadPacketDetail(it) }),
        shift = listViewModel.timeShift.collectAsStateWithLifecycle().value,
        onShift = { listViewModel.changeClock(shift = it) },
        onRefreshCommunication = { listViewModel.refreshCommunicationAnalysis() },
        onCancelCommunication = { listViewModel.cancelCommunicationAnalysis() },
        onCancelAnalysis = { listViewModel.cancelActiveAnalysis() },
        onStatisticsBucketChange = { listViewModel.setStatisticsBucket(it) },
        onNextSearchResult = {
            listViewModel.nextSearchResult()?.let { detailViewModel.loadPacketDetail(it) }
        },
        onPreviousSearchResult = {
            listViewModel.previousSearchResult()?.let { detailViewModel.loadPacketDetail(it) }
        },
        onPreferencesChange = { listViewModel.updatePreferences(it) },
        profiles = listViewModel.profiles.collectAsStateWithLifecycle().value,
        protocolSession = listViewModel.analysisRevisions.collectAsStateWithLifecycle().value.sessionHandle,
        protocolKeysActive = listViewModel.protocolKeysActive.collectAsStateWithLifecycle().value,
        onProtocolKeys = listViewModel::updateProtocolKeys,
        onSaveFilteredCapture = { listViewModel.saveFilteredCapture(it) },
        onExportFilteredCapture = { listViewModel.exportFilteredCaptureForShare() },
        onExportDiagnosticReport = { mode, scope -> listViewModel.exportEvidencePackageForShare(mode, scope) },
        onSaveEvidencePackage = { uri, mode, scope -> listViewModel.saveEvidencePackage(uri, mode, scope) },
        onClearExportState = { listViewModel.clearExportState() },
        onAddDecodeAsRule = { scope, transport, source, destination, sourcePort, destinationPort, protocol ->
            listViewModel.addDecodeAsRule(scope, transport, source, destination, sourcePort, destinationPort, protocol)
        },
        onRemoveDecodeAsRule = { listViewModel.removeDecodeAsRule(it) },
        onRefreshDashboard = { listViewModel.refreshDashboard() },
        onApplyScenarioStep = { listViewModel.applyScenarioStep(it) },
        onToggleFavoriteFilter = { listViewModel.toggleFavoriteFilter(it) },
        onPacketClick = { frameNumber -> detailViewModel.loadPacketDetail(frameNumber) },
        onSaveWorkspaceNote = listViewModel::saveWorkspaceNote,
        onRemoveEvidence = listViewModel::removeEvidence,
        onRemoveEvidenceFrames = listViewModel::removeEvidenceFrames,
        onClearEvidence = listViewModel::clearEvidence,
        onShowEvidenceFramesOnly = { listViewModel.showEvidenceFramesOnly() },
        rtp = rtpInputs,
        voip = voipInputs,
        tcpSrt = tcpSrtInputs,
        cellularRrc = cellularRrcInputs
    )
}

@Composable
private fun collectPacketListTlsInputs(
    listViewModel: PacketListViewModel
): PacketListTlsInputs {
    val tlsKeyLogImportState by listViewModel.tlsKeyLogImportState.collectAsStateWithLifecycle()
    val liveCaptureState by listViewModel.liveCaptureState.collectAsStateWithLifecycle()
    // Seed for the capture settings draft (TLS-304); the store is written only when
    // a capture is started, so this is stable across a session.
    val liveCaptureSettings = remember(listViewModel) { listViewModel.loadLiveCaptureSettings() }
    // TLS-306: the live TLS summary and its projected counts. The service publishes
    // both at most once per C10's 250 ms gate, so collecting them is cheap.
    val tlsConnectionSnapshot by listViewModel.tlsConnectionSnapshot.collectAsStateWithLifecycle()
    val tlsConnectionSummary by listViewModel.tlsConnectionSummary.collectAsStateWithLifecycle()
    // TLS-315: why the last start request for an intercepted capture was refused.
    val tlsStartBlock by listViewModel.tlsStartBlock.collectAsStateWithLifecycle()
    val tlsFollowViewer by listViewModel.tlsFollowViewer.collectAsStateWithLifecycle()
    val tlsFollowExportState by listViewModel.tlsFollowExportState.collectAsStateWithLifecycle()
    val savedCaptureOpenInfo by listViewModel.savedCaptureOpenInfo.collectAsStateWithLifecycle()
    val captureMergeState by listViewModel.captureMergeState.collectAsStateWithLifecycle()

    return PacketListTlsInputs(
        tlsKeyLogImportState = tlsKeyLogImportState,
        onBeginTlsKeyLogSelection = listViewModel::beginTlsKeyLogSelection,
        onImportTlsKeyLog = listViewModel::importTlsKeyLog,
        onClearTlsKeyLog = listViewModel::clearTlsKeyLog,
        onCancelTlsKeyLogImport = listViewModel::cancelTlsKeyLogImport,
        liveCaptureState = liveCaptureState,
        liveCaptureSettings = liveCaptureSettings,
        tlsConnectionSnapshot = tlsConnectionSnapshot,
        tlsConnectionSummary = tlsConnectionSummary,
        loadTlsCaState = { listViewModel.loadTlsCaState() },
        tlsStartBlock = tlsStartBlock,
        onDismissTlsStartBlock = { listViewModel.clearTlsStartBlock() },
        tlsFollowViewer = tlsFollowViewer,
        tlsFollowExportState = tlsFollowExportState,
        onFollowTlsStream = { listViewModel.openTlsFollow(it) },
        onCloseTlsFollow = { listViewModel.closeTlsFollow() },
        onExportTlsFollow = { listViewModel.exportTlsFollowForShare() },
        onCancelTlsFollowExport = { listViewModel.cancelTlsFollowExport() },
        onClearTlsFollowExportState = { listViewModel.clearTlsFollowExportState() },
        savedCaptureOpenInfo = savedCaptureOpenInfo,
        onDismissSavedCaptureOpenInfo = { listViewModel.dismissSavedCaptureOpenInfo() },
        onPrepareCaptureExport = listViewModel::prepareCaptureExport,
        onSaveCaptureExport = listViewModel::saveCaptureExport,
        onImportCaptureBundle = listViewModel::importTlsCaptureBundle,
        onCancelCaptureExport = listViewModel::cancelCaptureExport,
        onStartLiveCapture = { listViewModel.startLiveCapture(it) },
        onStopLiveCapture = { listViewModel.stopLiveCapture() },
        onOpenSavedLiveCapture = { listViewModel.openSavedLiveCapture() },
        onClearLiveCaptureError = { listViewModel.clearLiveCaptureError() },
        captureMergeState = captureMergeState,
        onOpenMergeDialog = { listViewModel.openMergeDialog(it) },
        onDismissMergeDialog = { listViewModel.dismissMergeDialog() },
        onAddMergeUris = { listViewModel.addMergeUris(it) },
        onMoveMergeSourceUp = { listViewModel.moveMergeSourceUp(it) },
        onMoveMergeSourceDown = { listViewModel.moveMergeSourceDown(it) },
        onRemoveMergeSource = { listViewModel.removeMergeSource(it) },
        onMergeOrderModeChange = { listViewModel.setMergeOrderMode(it) },
        onMergeFormatChange = { listViewModel.setMergeOutputFormat(it) },
        onMergeIncludeSecretsChange = { listViewModel.setMergeIncludeTlsSecrets(it) },
        onMergeOutputNameChange = { listViewModel.setMergeOutputName(it) },
        onStartMergeCaptures = { listViewModel.startMergeCaptures() },
        onCancelMergeCaptures = { listViewModel.cancelMergeCaptures() },
        onOpenMergedCapture = { listViewModel.openMergedCapture(it) }
    )
}

@Composable
private fun collectPacketListAgentInputs(
    listViewModel: PacketListViewModel,
    detailViewModel: PacketDetailViewModel,
    agentViewModel: ProtocolAgentViewModel,
    appliedDisplayFilter: String,
    agentConfiguration: AgentSettings,
    agentConsentPrompt: AgentConsentPrompt?,
    gatewayAccount: GatewayAccountUiState
): PacketListAgentInputs {
    val appContext = LocalContext.current.applicationContext
    val exportScope = rememberCoroutineScope()
    var isExportingDiagnostics by remember { mutableStateOf(false) }

    val agentUiState by agentViewModel.uiState.collectAsStateWithLifecycle()
    val agentJob by agentViewModel.analysisJob.collectAsStateWithLifecycle()
    val agentRunRecord by agentViewModel.lastRunRecord.collectAsStateWithLifecycle()
    val agentFilterPreview by listViewModel.agentFilterPreview.collectAsStateWithLifecycle()
    val agentSavedSessions by agentViewModel.savedSessions.collectAsStateWithLifecycle()
    val agentDeletingSavedSessions by agentViewModel.deletingSavedSessionIds.collectAsStateWithLifecycle()
    val agentRestoredSession by agentViewModel.restoredSession.collectAsStateWithLifecycle()
    val agentInterruptedJob by agentViewModel.interruptedJob.collectAsStateWithLifecycle()
    val agentLocalDataUsage by agentViewModel.localDataUsage.collectAsStateWithLifecycle()
    val agentScenarioPackage by agentViewModel.scenarioPackage.collectAsStateWithLifecycle()
    val agentPlaybooks by agentViewModel.playbooks.collectAsStateWithLifecycle()
    val agentEditingScenario by agentViewModel.editingScenario.collectAsStateWithLifecycle()
    val agentScenarioSaveCompleted by agentViewModel.scenarioSaveCompleted.collectAsStateWithLifecycle()
    // OPT-SAVE-01: the in-flight save flag, collected here so the editor's
    // Save button can disable while a save runs.
    val agentSavingScenario by agentViewModel.savingScenario.collectAsStateWithLifecycle()
    // OPT-QNT-01: quarantine notices also live here rather than inside
    // PacketListScreen, so the notice is not lost by navigating away from the
    // Agent page between the store's load and the user getting back to it.
    val agentScenarioQuarantineCodes by agentViewModel.scenarioQuarantineCodes.collectAsStateWithLifecycle()

    return PacketListAgentInputs(
        agentUiState = agentUiState,
        agentJob = agentJob,
        onAgentSubmitQuestion = { question, scope, displayFilterOverride, evidenceFrameCount ->
            // EVL-CONTEXT-04: when the run is framed by an evidence
            // override, the packet list must show the same view the agent
            // analyzes.  Apply it through the normal applyDisplayFilter
            // path — its existing error handling surfaces any failure, so
            // an unapplied override is never silently pretended to be in
            // effect.
            if (displayFilterOverride != null &&
                AgentEvidenceScope.shouldApplyOverrideToPacketList(
                    displayFilterOverride, appliedDisplayFilter
                )
            ) {
                listViewModel.applyDisplayFilter(displayFilterOverride)
            }
            agentViewModel.submitQuestion(
                question, scope,
                displayFilterOverride = displayFilterOverride,
                evidenceFrameCount = evidenceFrameCount
            )
        },
        onAgentContinueConversation = { agentViewModel.continueConversation(it) },
        onAgentCancel = { agentViewModel.cancel() },
        onAgentRetry = { agentViewModel.retry() },
        onAgentNewConversation = { agentViewModel.startNewConversation() },
        onAgentClearTransientError = { agentViewModel.clearTransientError() },
        agentFilterPreview = agentFilterPreview,
        onAgentEvidenceClick = { evidence, report ->
            when {
                !evidence.displayFilter.isNullOrBlank() -> {
                    listViewModel.prepareAgentFilterPreview(evidence, report)
                }
                evidence.frameNumber != null &&
                    listViewModel.validateAgentEvidence(evidence, report) == null -> {
                    detailViewModel.loadPacketDetail(evidence.frameNumber)
                }
            }
        },
        onAgentSaveFinding = { finding, report ->
            listViewModel.saveAgentFinding(finding, report)
        },
        onAgentExportReport = { report ->
            listViewModel.exportAgentReportForShare(report, agentRunRecord)
        },
        onConfirmAgentFilterPreview = { listViewModel.applyAgentFilterPreview() },
        onDismissAgentFilterPreview = { listViewModel.dismissAgentFilterPreview() },
        agentSettings = agentConfiguration,
        agentConsentPrompt = agentConsentPrompt,
        gatewayAccount = gatewayAccount,
        onRefreshGatewayAccount = { agentViewModel.refreshGatewayAccount() },
        agentByokEnabled = true,
        agentResponseCaptureAvailable = BuildConfig.DEBUG,
        onAgentClearResponseDumps = {
            (appContext as? LayerAnalyzerApplication)?.clearAgentResponseDebugCaptures()
        },
        onAgentSettingsChange = { agentViewModel.updateSettings(it) },
        onAgentPrivacyModeChange = { agentViewModel.updatePrivacyMode(it) },
        onAgentModelSelectionChange = { providerId, modelId ->
            agentViewModel.selectModel(providerId, modelId)
        },
        onAgentAcceptConsent = { agentViewModel.acceptConsent() },
        onAgentDeclineConsent = { agentViewModel.declineConsent() },
        onAgentSaveProviderKey = { providerId, secret ->
            agentViewModel.saveByokSecret(providerId, secret)
        },
        onAgentClearProviderKey = { providerId ->
            agentViewModel.clearByokSecret(providerId)
        },
        onAgentFetchProviderModels = agentViewModel::fetchProviderModels,
        agentSavedSessions = agentSavedSessions,
        agentDeletingSavedSessions = agentDeletingSavedSessions,
        agentRestoredSession = agentRestoredSession,
        agentRestoredSessionMatchesCapture = agentViewModel.canOpenRestoredEvidence(),
        agentInterruptedJob = agentInterruptedJob,
        onAgentResumeInterruptedJob = { agentViewModel.resumeInterruptedJob() },
        onAgentDismissInterruptedJob = { agentViewModel.dismissInterruptedJob() },
        agentLocalDataUsage = agentLocalDataUsage,
        onAgentOpenSavedSession = { agentViewModel.restoreSavedSession(it) },
        onAgentDeleteSavedSession = { agentViewModel.deleteSavedSession(it) },
        onAgentDismissRestoredSession = { agentViewModel.dismissRestoredSession() },
        onAgentClearLocalData = { agentViewModel.clearLocalData(it) },
        onAgentExportDiagnostics = {
            if (!isExportingDiagnostics) {
                isExportingDiagnostics = true
                exportScope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            val content = agentViewModel.exportDiagnostics()
                            if (content.isNullOrBlank()) {
                                null
                            } else {
                                runCatching {
                                    val directory = File(appContext.filesDir, "exports").apply { mkdirs() }
                                    val file = File(
                                        directory,
                                        "agent-diagnostics-${System.currentTimeMillis()}.json"
                                    )
                                    file.writeText(content, Charsets.UTF_8)
                                    ExportResult(
                                        filePath = file.absolutePath,
                                        displayName = file.name,
                                        mimeType = "application/json"
                                    )
                                }.getOrNull()
                            }
                        }
                        result?.let { exported ->
                            runCatching { shareExportResult(appContext, exported) }
                        }
                    } finally {
                        isExportingDiagnostics = false
                    }
                }
            }
        },
        agentScenarioPackage = agentScenarioPackage,
        agentPlaybooks = agentPlaybooks,
        onAgentClearScenarioPackage = { agentViewModel.clearDownloadedScenarioPackage() },
        onAgentPlaybookUsed = agentViewModel::recordPlaybookUsage,
        onAgentEditScenario = agentViewModel::startEditScenario,
        onAgentCopyScenario = agentViewModel::copyScenario,
        onAgentDeleteScenario = agentViewModel::deleteScenario,
        onAgentNewScenario = agentViewModel::startNewScenario,
        onAgentViewScenarioDetails = agentViewModel::startViewScenario,
        agentEditingScenario = agentEditingScenario,
        agentScenarioToolWhitelist = agentViewModel.scenarioToolWhitelist,
        onAgentDismissScenarioEditor = agentViewModel::dismissEditingScenario,
        onAgentSaveScenario = agentViewModel::saveScenario,
        agentScenarioSaving = agentSavingScenario,
        onAgentScenarioPlaybookChange = { playbook ->
            // Controlled editor (OPT-DRAFT-01): the ViewModel's draft is
            // the single source of the editing input, so field changes
            // land there and survive an activity recreation.
            agentViewModel.updateDraft { draft -> draft.copy(playbook = playbook) }
        },
        agentScenarioSaveCompleted = agentScenarioSaveCompleted,
        agentScenarioQuarantineCodes = agentScenarioQuarantineCodes,
        agentRunRecord = agentRunRecord
    )
}

@Composable
private fun collectPacketListRtpInputs(
    listViewModel: PacketListViewModel,
    rtpViewModel: RtpViewModel,
    rtpHeuristicEnabled: Boolean,
    pendingRtpIdentity: RtpStreamIdentity?,
    onClearPendingRtpIdentity: () -> Unit
): PacketListRtpInputs {
    val appContext = LocalContext.current.applicationContext
    val rtpState by rtpViewModel.state.collectAsStateWithLifecycle()
    val rtpHighlightedStreamId by rtpViewModel.highlightedStreamId.collectAsStateWithLifecycle()
    val rtpHeuristicApplyVersion by listViewModel.rtpHeuristicApplyVersion.collectAsStateWithLifecycle()
    val rtpPlayerState by rtpViewModel.playerState.collectAsStateWithLifecycle()
    val rtpPlaybackState by rtpViewModel.playerPlaybackState.collectAsStateWithLifecycle()
    val rtpExportState by rtpViewModel.exportState.collectAsStateWithLifecycle()
    val rtpExternalOpenState by rtpViewModel.externalOpenState.collectAsStateWithLifecycle()
    // RTP5-UI-01: the video half of the streams page — the export/open states it drives,
    // the HEVC notice, and the in-app preview page (RTP5-KT-03).
    val rtpVideoExportState by rtpViewModel.videoExportState.collectAsStateWithLifecycle()
    val rtpVideoOpenState by rtpViewModel.videoOpenState.collectAsStateWithLifecycle()
    val rtpHevcDecoderAvailability by rtpViewModel.hevcDecoderAvailability.collectAsStateWithLifecycle()
    val rtpVideoPreview by rtpViewModel.videoPreview.collectAsStateWithLifecycle()
    val rtpVideoPreviewAvailability by rtpViewModel.videoPreviewAvailability.collectAsStateWithLifecycle()
    val rtpVideoPreviewPlaybackState by rtpViewModel.videoPreviewPlaybackState.collectAsStateWithLifecycle()
    val rtpVideoPreviewDurationMs by rtpViewModel.videoPreviewDurationMs.collectAsStateWithLifecycle()

    return PacketListRtpInputs(
        rtpState = rtpState,
        rtpHeuristicEnabled = rtpHeuristicEnabled,
        rtpHighlightedStreamId = rtpHighlightedStreamId,
        rtpOpenRequest = pendingRtpIdentity,
        rtpHeuristicApplyVersion = rtpHeuristicApplyVersion,
        onRtpOpenRequestHandled = onClearPendingRtpIdentity,
        onRtpScan = rtpViewModel::scan,
        onRtpCancel = rtpViewModel::cancel,
        onRtpToggleHeuristic = { enabled -> listViewModel.setRtpHeuristicEnabled(enabled) },
        onRtpSetOverride = rtpViewModel::setOverride,
        onRtpHighlightStream = rtpViewModel::highlightStream,
        rtpPlayerState = rtpPlayerState,
        rtpPlaybackState = rtpPlaybackState,
        rtpPlayerPositionMsFlow = rtpViewModel.playerPositionMs,
        rtpExportState = rtpExportState,
        onRtpOpenPlayer = { stream ->
            rtpViewModel.openPlayer(listOf(stream), autoPlay = false)
        },
        onRtpPlayStream = rtpViewModel::openPlayerStream,
        onRtpPlayStreams = { streams -> rtpViewModel.openPlayer(streams) },
        onRtpExportWav = { streams, destinations ->
            rtpViewModel.exportWav(streams, destinations)
        },
        onRtpExportRaw = { streams, destinations ->
            rtpViewModel.exportRaw(streams, destinations)
        },
        // RTP4-KT-03：导出格式对话框选完格式后的目的地写入，以及「外部打开」的
        // 容器准备（容器优先、WAV 回退的判定在 RtpPlayerScreen 里）。
        onRtpExportFormat = { stream, format, destination ->
            rtpViewModel.exportFormat(stream, format, destination)
        },
        rtpExternalOpenState = rtpExternalOpenState,
        onRtpOpenExternal = { stream -> rtpViewModel.prepareExternalOpen(stream) },
        onRtpClearExternalOpenState = rtpViewModel::clearExternalOpenState,
        onRtpClosePlayer = rtpViewModel::closePlayer,
        onRtpPlayerPlayPause = {
            if (rtpPlaybackState == RtpPlayerState.Playing) {
                rtpViewModel.pausePlayer()
            } else {
                rtpViewModel.playPlayer()
            }
        },
        onRtpPlayerSeek = rtpViewModel::seekPlayer,
        onRtpPlayerTimingChange = rtpViewModel::setPlayerTiming,
        onRtpPlayerCancelDecode = rtpViewModel::cancelPlayerDecode,
        onRtpPlayerRetryDecode = rtpViewModel::retryPlayerDecode,
        onRtpPlayerSelectStream = rtpViewModel::selectPlayerStream,
        onRtpPlayerExportWav = { uri ->
            rtpPlayerState.selectedStream?.let { stream ->
                rtpViewModel.exportWav(
                    streams = listOf(stream),
                    destinations = listOf(
                        rtpExportDestination(
                            context = appContext,
                            uri = uri,
                            displayName = rtpWavFileName(stream)
                        )
                    ),
                    timing = rtpPlayerState.timing
                )
            }
        },
        onRtpPlayerShareWav = {
            rtpPlayerState.selectedStream?.let { stream ->
                rtpViewModel.shareWav(
                    streams = listOf(stream),
                    timing = rtpPlayerState.timing
                )
            }
        },
        onRtpPlayerClearExportState = rtpViewModel::clearExportState,
        rtpVideoExportState = rtpVideoExportState,
        // 一次点击 = 一条流：卡片菜单的「导出 MP4」「导出裸流」都是单流的（多流视频导出
        // 不在 RTP5-UI-01 的菜单里），目的地也只有一个，所以两个列表各放一项。
        // `paramSets` 故意不传：SDP 的那一路（KT-00 的 `SdpVideoParams.from`）在仓库里
        // 还没有生产者（RTP3-NAT-04 的 `readRtpSetupInfo` 不存在），所以带内没有参数集的
        // 流今天导不出 MP4 —— 那是 ViewModel 里说清楚过的失败，不是这里能绕过的。
        onRtpExportVideo = { stream, format, destination, startAtKeyframe, dropCorrupt ->
            rtpViewModel.exportVideo(
                streams = listOf(stream),
                format = format,
                destinations = listOf(destination),
                startAtKeyframe = startAtKeyframe,
                dropCorrupt = dropCorrupt
            )
        },
        onRtpClearVideoExportState = rtpViewModel::clearVideoExportState,
        onRtpCancelVideoExport = rtpViewModel::cancelVideoExport,
        onRtpCancelAudioExport = rtpViewModel::cancelAudioExport,
        rtpVideoOpenState = rtpVideoOpenState,
        // 「外部播放」用 ViewModel 的默认格式（裸流）：卡片只给这一个「打开」入口，
        // KT-02 为它准备的正是 `video/h264` → `application/octet-stream` 的那条回退
        // （`rtp_open_external_video_fallback`），而裸流那条路既不经过封装器也不需要
        // 参数集，是最少前提条件的一条。要 MP4 的用户走「导出 MP4」。
        onRtpOpenVideoExternal = { stream -> rtpViewModel.prepareExternalVideoOpen(stream) },
        onRtpClearVideoOpenState = rtpViewModel::clearVideoOpenState,
        rtpHevcDecoderAvailability = rtpHevcDecoderAvailability,
        onRtpRefreshHevcDecoderAvailability = rtpViewModel::refreshHevcDecoderAvailability,
        rtpVideoPreviewState = rtpVideoPreview,
        rtpVideoPreviewAvailability = rtpVideoPreviewAvailability,
        rtpVideoPreviewPlaybackState = rtpVideoPreviewPlaybackState,
        rtpVideoPreviewPositionMsFlow = rtpViewModel.videoPreviewPositionMs,
        rtpVideoPreviewDurationMs = rtpVideoPreviewDurationMs,
        onRtpVideoPreviewAvailable = rtpViewModel::refreshVideoPreviewAvailability,
        onRtpOpenVideoPreview = rtpViewModel::openVideoPreview,
        onRtpPrepareVideoPreview = rtpViewModel::prepareVideoPreview,
        onRtpCloseVideoPreview = rtpViewModel::closeVideoPreview,
        onRtpVideoPreviewPlayPause = {
            if (rtpVideoPreviewPlaybackState == RtpPlayerState.Playing) {
                rtpViewModel.pauseVideoPreview()
            } else {
                rtpViewModel.playVideoPreview()
            }
        },
        onRtpVideoPreviewSeek = rtpViewModel::seekVideoPreview,
        onRtpAttachVideoPreviewSurface = rtpViewModel::attachVideoPreviewSurface,
        onRtpDetachVideoPreviewSurface = rtpViewModel::detachVideoPreviewSurface
    )
}

@Composable
private fun collectPacketListVoipInputs(
    voipCallsViewModel: VoipCallsViewModel
): PacketListVoipInputs {
    val voipCallsState by voipCallsViewModel.state.collectAsStateWithLifecycle()
    val voipPlayback by voipCallsViewModel.playback.collectAsStateWithLifecycle()
    // RTP3-UI-03: the dual-track player's own state (tracks, playback, position, mute).
    val voipDualTrack by voipCallsViewModel.dualTrackPlayback.collectAsStateWithLifecycle()
    val voipPlayerPlaybackState by voipCallsViewModel.playerPlaybackState.collectAsStateWithLifecycle()
    val voipPlayerMuteState by voipCallsViewModel.playerMuteState.collectAsStateWithLifecycle()

    return PacketListVoipInputs(
        voipCallsState = voipCallsState,
        onVoipCallsLoad = { voipCallsViewModel.load() },
        voipPlayback = voipPlayback,
        onVoipPlayCall = { callId -> voipCallsViewModel.selectCall(callId) },
        voipDualTrack = voipDualTrack,
        voipPlayerPlaybackState = voipPlayerPlaybackState,
        voipPlayerPositionMsFlow = voipCallsViewModel.playerPositionMs,
        voipPlayerMuteState = voipPlayerMuteState,
        onVoipPlayerPlayPause = { voipCallsViewModel.playPause() },
        onVoipPlayerSeek = { positionMs -> voipCallsViewModel.seekPlayer(positionMs) },
        onVoipPlayerMute = { left, right -> voipCallsViewModel.setTrackMuted(left, right) },
        onVoipClosePlayer = { voipCallsViewModel.closePlayback() }
    )
}

@Composable
private fun LayAnalyzerPacketDetailHost(
    listViewModel: PacketListViewModel,
    detailViewModel: PacketDetailViewModel,
    defaultTreeExpansionDepth: Int,
    appliedFilter: String,
    onAnalyzeRtpStream: (RtpStreamIdentity) -> Unit
) {
    val selectedPacket by detailViewModel.selectedPacket.collectAsStateWithLifecycle()
    val isDetailLoading by detailViewModel.isLoading.collectAsStateWithLifecycle()
    val selectedByteRange by detailViewModel.selectedByteRange.collectAsStateWithLifecycle()
    val selectedField by detailViewModel.selectedField.collectAsStateWithLifecycle()
    val navigationState by detailViewModel.navigationState.collectAsStateWithLifecycle()
    val followStream by detailViewModel.followStream.collectAsStateWithLifecycle()
    val isFollowingStream by detailViewModel.isFollowingStream.collectAsStateWithLifecycle()
    val packetBytesViewer by detailViewModel.packetBytesViewer.collectAsStateWithLifecycle()
    val dataSourceState by detailViewModel.dataSourceState.collectAsStateWithLifecycle()
    val detailExportState by detailViewModel.exportState.collectAsStateWithLifecycle()
    val bookmarkedFrames by detailViewModel.bookmarkedFrames.collectAsStateWithLifecycle()
    val isResolvingReassembly by detailViewModel.isResolvingReassembly.collectAsStateWithLifecycle()
    val detailActionMessage by detailViewModel.actionMessage.collectAsStateWithLifecycle()
    val expertSummary by listViewModel.expertSummary.collectAsStateWithLifecycle()
    val workspace by listViewModel.workspace.collectAsStateWithLifecycle()

    val frameNumber = selectedPacket?.frameNumber
    val expertSeverity = remember(frameNumber, expertSummary) {
        frameNumber?.let { frame ->
            expertSummary.items
                .filter { it.frameNumber == frame }
                .maxByOrNull { if (it.severity.equals("error", true)) 2 else 1 }
                ?.severity
        } ?: "none"
    }
    val workspaceNote = remember(frameNumber, workspace) {
        workspace?.notes?.firstOrNull { it.frameNumber == frameNumber }?.text.orEmpty()
    }

    BackHandler {
        detailViewModel.clearSelection()
    }
    PacketDetailScreen(
        referenceOwner = detailViewModel,
        detailState = selectedPacket,
        isLoading = isDetailLoading,
        selectedByteRange = selectedByteRange,
        selectedField = selectedField,
        navigationState = navigationState,
        followStream = followStream,
        isFollowingStream = isFollowingStream,
        packetBytesViewer = packetBytesViewer,
        dataSourceState = dataSourceState,
        exportState = detailExportState,
        defaultTreeExpansionDepth = defaultTreeExpansionDepth,
        appliedFilter = appliedFilter,
        expertSeverity = expertSeverity,
        isBookmarked = frameNumber in bookmarkedFrames || frameNumber in (workspace?.bookmarks ?: emptySet()),
        workspaceNote = workspaceNote,
        isEvidence = frameNumber in (workspace?.evidenceFrames ?: emptySet()),
        onFieldSelected = { detailViewModel.selectField(it) },
        onGoToFrame = detailViewModel::loadPacketDetail,
        onSetReassemblyHighlighted = { selection, highlighted ->
            detailViewModel.setReassemblyHighlighted(selection, highlighted, listViewModel::setPacketHighlights)
        },
        isResolvingReassembly = isResolvingReassembly,
        actionMessage = detailActionMessage,
        onClearActionMessage = detailViewModel::clearActionMessage,
        onShowPacketBytes = { detailViewModel.showPacketBytes(it) },
        onSwitchDataSource = { detailViewModel.selectPacketDataSource(it) },
        onDismissPacketBytesViewer = { detailViewModel.dismissPacketBytesViewer() },
        onByteSelected = { detailViewModel.selectByte(it) },
        onByteRangeSelected = { detailViewModel.selectByteRange(it) },
        onColumn = { listViewModel.addColumn(it); detailViewModel.clearSelection() },
        onApplyFieldAsFilter = { filter ->
            listViewModel.applyDisplayFilter(filter)
            detailViewModel.clearSelection()
        },
        onPrepareFieldFilter = { filter ->
            listViewModel.updateDisplayFilter(filter)
            detailViewModel.clearSelection()
        },
        onFollowStream = { detailViewModel.followStream(it) },
        onExportPacketDetails = { detailViewModel.exportPacketDetailsForShare() },
        onExportSelectedBytes = { detailViewModel.exportSelectedBytesForShare() },
        onClearExportState = { detailViewModel.clearExportState() },
        onDismissFollowStream = { detailViewModel.clearFollowStream() },
        onStreamPacketClick = { targetFrame ->
            detailViewModel.clearFollowStream()
            detailViewModel.loadPacketDetail(targetFrame)
        },
        onPreviousPacket = { detailViewModel.loadAdjacentPacket(-1) },
        onNextPacket = { detailViewModel.loadAdjacentPacket(1) },
        timeActions = com.example.layanalyzer.ui.components.TimeActions(
            frameNumber ?: 0L, listViewModel.timeReferences.collectAsStateWithLifecycle().value,
            { listViewModel.changeClock(frame = it) }, detailViewModel::loadPacketDetail),
        onToggleBookmark = {
            frameNumber?.let { listViewModel.toggleWorkspaceBookmark(it) }
            detailViewModel.toggleBookmark()
        },
        onSaveNote = { text -> frameNumber?.let { listViewModel.saveWorkspaceNote(it, text) } },
        onToggleEvidence = { frameNumber?.let { listViewModel.toggleEvidence(it) } },
        onAnalyzeRtpStream = onAnalyzeRtpStream,
        onTcpStreamGraph = { streamIndex ->
            listViewModel.showTcpStreamGraph(TcpGraphRequest(streamIndex = streamIndex))
        },
        onBack = { detailViewModel.clearSelection() }
    )
}
