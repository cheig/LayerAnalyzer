// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.viewmodel

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.StatFs
import android.provider.OpenableColumns
import android.provider.DocumentsContract
import com.example.layanalyzer.data.TlsCaptureBundle
import com.example.layanalyzer.data.TlsCaptureExportKind
import com.example.layanalyzer.data.TlsRawCaptureWriter
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlin.coroutines.coroutineContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.layanalyzer.BuildConfig
import com.example.layanalyzer.capture.LiveCaptureStore
import com.example.layanalyzer.capture.LiveCaptureVpnService
import com.example.layanalyzer.capture.LiveCaptureSettingsStore
import com.example.layanalyzer.capture.SharedPreferencesCaptureSettingsPersistence
import com.example.layanalyzer.capture.TlsInterceptionPolicy
import com.example.layanalyzer.capture.TlsModeChangePolicy
import com.example.layanalyzer.capture.TlsStartBlockReason
import com.example.layanalyzer.capture.TlsStartFacts
import com.example.layanalyzer.capture.TlsStartGate
import com.example.layanalyzer.capture.TlsStartReadiness
import com.example.layanalyzer.capture.tls.TlsCaState
import com.example.layanalyzer.capture.tls.TlsCertificateManager
import com.example.layanalyzer.capture.tls.TlsCaManagerHolder
import com.example.layanalyzer.capture.tls.TlsConnectionPreviewStore
import com.example.layanalyzer.capture.tls.TlsConnectionSnapshot
import com.example.layanalyzer.R
import androidx.paging.Pager
import androidx.paging.PagingConfig
import androidx.paging.PagingData
import androidx.paging.cachedIn
import androidx.annotation.StringRes
import com.example.layanalyzer.data.PacketPagingSource
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.data.StaleCaptureAnalysisException
import com.example.layanalyzer.data.CaptureSessionCoordinator
import com.example.layanalyzer.data.ScanQueueProbe
import com.example.layanalyzer.data.CaptureAnalysisRevision
import com.example.layanalyzer.data.CaptureAnalysisSource
import com.example.layanalyzer.data.CAPTURE_QUOTA_BYTES
import com.example.layanalyzer.data.CaptureArtifactLifecycle
import com.example.layanalyzer.data.CaptureMergeService
import com.example.layanalyzer.data.MergeOrderMode
import com.example.layanalyzer.data.MergeOutputFormat
import com.example.layanalyzer.data.MergeSourceItem
import com.example.layanalyzer.ui.components.CaptureMergeUiState
import com.example.layanalyzer.data.CaptureArtifactRepository
import com.example.layanalyzer.data.CaptureArtifactState
import com.example.layanalyzer.data.CaptureOpenFailure
import com.example.layanalyzer.data.CaptureOpenNotice
import com.example.layanalyzer.data.CaptureOpenPlan
import com.example.layanalyzer.data.CaptureOpenPlanner
import com.example.layanalyzer.data.CaptureOpenSecrets
import com.example.layanalyzer.data.CaptureOpenScope
import com.example.layanalyzer.data.SavedCaptureOpenInfo
import com.example.layanalyzer.data.TlsAnalysisSecretLease
import com.example.layanalyzer.capture.tls.TlsAssetErrorCode
import com.example.layanalyzer.capture.tls.TlsAssetException
import com.example.layanalyzer.model.CaptureArtifactManifest
import com.example.layanalyzer.data.AgentAnalysisResult
import com.example.layanalyzer.data.OrdinaryCaptureImport
import com.example.layanalyzer.data.SearchQueryValidator
import com.example.layanalyzer.data.AnalysisWorkspaceStore
import com.example.layanalyzer.ai.audit.AgentRunRecord
import com.example.layanalyzer.ai.export.AgentReportExport
import com.example.layanalyzer.ai.export.AgentReportExporter
import com.example.layanalyzer.data.CaptureHealthAnalyzer
import com.example.layanalyzer.data.EvidencePackageWriter
import com.example.layanalyzer.data.EvidenceExportScopePolicy
import com.example.layanalyzer.data.EvidenceExportPlanner
import com.example.layanalyzer.data.EvidenceExportManifestFields
import com.example.layanalyzer.data.EvidenceExportReportSections
import com.example.layanalyzer.data.EvidenceFrameCountGuard
import com.example.layanalyzer.data.EvidenceFrameCountVerification
import com.example.layanalyzer.data.EvidenceFrameFilter
import com.example.layanalyzer.data.EvidenceFrameViewDecision
import com.example.layanalyzer.data.EvidenceFrameViewPolicy
import com.example.layanalyzer.data.MetadataRedactor
import com.example.layanalyzer.data.ScenarioTemplateStore
import com.example.layanalyzer.ai.audit.AgentDiagnosticsRecorder
import com.example.layanalyzer.data.AnalyzerProfileStore
import com.example.layanalyzer.data.ProtocolKeyStore
import com.example.layanalyzer.data.ProtobufFolders
import com.example.layanalyzer.data.decodersChanged
import com.example.layanalyzer.model.TimeShift
import com.example.layanalyzer.model.PacketColorRule
import com.example.layanalyzer.model.AnalyzerPreferences
import com.example.layanalyzer.model.OfflineEvidenceFeatures
import com.example.layanalyzer.model.AnalysisScope
import com.example.layanalyzer.model.AnalysisJobPhase
import com.example.layanalyzer.model.AnalysisJobState
import com.example.layanalyzer.model.AnalysisWorkspace
import com.example.layanalyzer.model.AgentEvidence
import com.example.layanalyzer.model.AgentError
import com.example.layanalyzer.model.AgentErrorCode
import com.example.layanalyzer.model.AgentFilterPreviewState
import com.example.layanalyzer.model.AgentFinding
import com.example.layanalyzer.model.AgentReport
import com.example.layanalyzer.model.AgentSavedFinding
import com.example.layanalyzer.model.EvidenceExportMode
import com.example.layanalyzer.model.EvidenceExportScope
import com.example.layanalyzer.model.EvidenceSource
import com.example.layanalyzer.model.CaptureHealthSummary
import com.example.layanalyzer.model.CellularRrcReport
import com.example.layanalyzer.model.CellularRrcState
import com.example.layanalyzer.model.CommunicationAnalysis
import com.example.layanalyzer.model.FlowGraph
import com.example.layanalyzer.model.FlowRequest
import com.example.layanalyzer.model.FlowGraphState
import com.example.layanalyzer.model.SrtReport
import com.example.layanalyzer.model.SrtUiState
import com.example.layanalyzer.model.TcpGraphRequest
import com.example.layanalyzer.model.TcpStreamGraph
import com.example.layanalyzer.model.TcpStreamGraphState
import com.example.layanalyzer.model.ScenarioTemplate
import com.example.layanalyzer.model.WorkspaceNote
import com.example.layanalyzer.model.WorkspacePage
import com.example.layanalyzer.model.DecodeAsRule
import com.example.layanalyzer.model.DecodeAsScope
import com.example.layanalyzer.model.DecodeAsTransport
import com.example.layanalyzer.model.DisplayFilterResult
import com.example.layanalyzer.model.DisplayFilterUiState
import com.example.layanalyzer.model.EspDecryptionMode
import com.example.layanalyzer.model.EspDecryptionResult
import com.example.layanalyzer.model.FilterSyntaxStatus
import com.example.layanalyzer.model.ExportResult
import com.example.layanalyzer.model.ExportUiState
import com.example.layanalyzer.model.ExpertInfoSummary
import com.example.layanalyzer.model.FileSessionInfo
import com.example.layanalyzer.model.HttpObjectEntry
import com.example.layanalyzer.model.HttpObjectsState
import com.example.layanalyzer.model.LiveCaptureSettings
import com.example.layanalyzer.model.LiveCaptureState
import com.example.layanalyzer.model.OpenProgress
import com.example.layanalyzer.model.PacketSearchMode
import com.example.layanalyzer.model.PacketSearchState
import com.example.layanalyzer.model.PacketContextActionsState
import com.example.layanalyzer.model.PacketTlsFollowAction
import com.example.layanalyzer.model.TlsErrorCode
import com.example.layanalyzer.model.TlsCaptureSettingsJson
import com.example.layanalyzer.model.TlsFollowException
import com.example.layanalyzer.model.TlsFollowResult
import com.example.layanalyzer.model.TlsFollowUnavailableReason
import com.example.layanalyzer.model.TLS_FOLLOW_PREVIEW_LIMIT
import com.example.layanalyzer.model.PacketSummary
import com.example.layanalyzer.data.observeCaptureHistory
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.model.StatisticsUiState
import com.example.layanalyzer.model.TimeDisplayFormat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import com.example.layanalyzer.data.recipe.DiffRecipeKind
import com.example.layanalyzer.data.recipe.DiffRecipeReport
import com.example.layanalyzer.data.recipe.LocalRecipeComparison
import com.example.layanalyzer.data.recipe.RecipeReport
import com.example.layanalyzer.data.recipe.Side
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Locale
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

data class CaptureOpenRequest(
    val uri: Uri,
    val displayName: String? = null
)

data class LargeCaptureWarning(
    val uri: Uri,
    val displayName: String,
    val sizeBytes: Long,
    val fallbackName: String? = null
)

@OptIn(ExperimentalCoroutinesApi::class)
class PacketListViewModel(
    private val repository: PacketRepository,
    private val sessionCoordinator: CaptureSessionCoordinator,
    context: Context,
    private val agentDiagnostics: AgentDiagnosticsRecorder? = null,
    private val captureVolumeFreeBytes: (() -> Long)? = null
) : ViewModel() {
    private val appContext = context.applicationContext
    private val tlsSecretStore by lazy { com.example.layanalyzer.capture.tls.TlsSecretStore(appContext) }

    /**
     * The local asset entry point for a saved live capture (TLS-301/302). It is only
     * touched by [openSavedLiveCapture]; ordinary URI/recent opens never read a manifest.
     */
    private val captureArtifactRepository by lazy { CaptureArtifactRepository(appContext) }
    private val tlsCaptureBundle by lazy { TlsCaptureBundle(appContext) }
    private val captureLifecycle by lazy { com.example.layanalyzer.data.CaptureArtifactLifecycle(appContext) }
    private val captureMergeService by lazy {
        CaptureMergeService(appContext, captureArtifactRepository, captureLifecycle)
    }
    private var captureMergeJob: Job? = null
    private var captureInspectJob: Job? = null
    private val _captureMergeState = MutableStateFlow(CaptureMergeUiState())
    internal val captureMergeState = _captureMergeState.asStateFlow()
    private var captureExportJob: Job? = null
    private var captureExportUsesNative = false
    private var activeArtifactId: String? = null
    private data class PendingCaptureExport(
        val kind: TlsCaptureExportKind, val path: String, val captureId: String?,
        val generation: Long, val filtered: Boolean, val confirmed: Boolean
    )
    private var pendingCaptureExport: PendingCaptureExport? = null
    private var tlsCaptureSession: Pair<Long, Long>? = null
    private var tlsCaptureId = UUID.randomUUID().toString()
    @Synchronized
    private fun tlsImportTarget(): TlsKeyLogImportTarget? {
        val session = sessionCoordinator.currentToken() ?: return null
        val analysis = repository.currentAnalysisRevision()
        if (!analysis.ready || analysis.sessionHandle != session.sessionHandle) return null
        val identity = session.sessionHandle to session.sessionGeneration
        if (identity != tlsCaptureSession) {
            tlsCaptureSession = identity
            val file = repository.currentFile() ?: return null
            tlsCaptureId = captureLifecycle.identityForFile(File(file.localPath))
        }
        return TlsKeyLogImportTarget(tlsCaptureId, session, analysis)
    }
    private val tlsImportController = TlsKeyLogImportController(viewModelScope, object : TlsKeyLogImportBackend {
        override fun currentTarget() = tlsImportTarget()
        override fun currentAnalysis() = repository.currentAnalysisRevision()
        override fun acquire(target: TlsKeyLogImportTarget,
                             parsed: com.example.layanalyzer.capture.tls.KeyLogParseResult.Success,
                             checkCancelled: () -> Unit): com.example.layanalyzer.data.TlsAnalysisSecretLease {
            return tlsSecretStore.acquireImportedLease(target.captureId, parsed, checkCancelled)
        }
        override suspend fun configure(target: TlsKeyLogImportTarget,
                                       lease: com.example.layanalyzer.data.TlsAnalysisSecretLease?,
                                       progress: (Int, Int) -> Unit) =
            configureTlsSecrets(lease, progress, target.session, target.analysis)
    })
    val tlsKeyLogImportState = tlsImportController.state
    fun beginTlsKeyLogSelection(): Boolean = tlsImportController.beginSelection()
    fun importTlsKeyLog(uri: Uri?) = tlsImportController.selected(uri?.let { selected ->
        { appContext.contentResolver.openInputStream(selected) ?: throw java.io.IOException() }
    })
    fun clearTlsKeyLog() = tlsImportController.clear()
    fun cancelTlsKeyLogImport() = tlsImportController.cancel()
    private fun text(@StringRes id: Int, vararg args: Any): String = appContext.getString(id, *args)
    private val prefs = appContext.getSharedPreferences("recent_captures", Context.MODE_PRIVATE)
    private val sessionPrefs = appContext.getSharedPreferences("active_session", Context.MODE_PRIVATE)
    private val analyzerPrefs =
        appContext.getSharedPreferences(RtpHeuristicPreferenceOps.PREFERENCE_FILE, Context.MODE_PRIVATE)
    private val workspaceStore = AnalysisWorkspaceStore(appContext)
    private val templateStore = ScenarioTemplateStore(appContext)

    /**
     * The persisted VPN capture settings, with the TLS decryption block nested
     * under it (TLS-304). The store is the only writer; the settings screen edits
     * a draft and only [startLiveCapture] commits, so cancelling an edit leaves the
     * stored document untouched (design §10.1/§12).
     */
    private val captureSettingsStore =
        LiveCaptureSettingsStore(SharedPreferencesCaptureSettingsPersistence(appContext))

    /**
     * Read-only CA status for the settings screen. Use the same manager as the
     * wizard and service; [TlsCertificateManager.status] never generates, resets
     * or unseals the root here.
     */
    private val tlsCaManager by lazy { TlsCaManagerHolder.get(appContext) }

    /** Filesystem/Keystore work, so it runs off the main thread. */
    suspend fun loadTlsCaState(): TlsCaState = withContext(Dispatchers.IO) { tlsCaManager.status().state }

    private var openJob: Job? = null
    private var closeJob: Job? = null
    private var startCaptureJob: Job? = null
    private var filterJob: Job? = null
    private var filterValidationJob: Job? = null
    private var searchJob: Job? = null
    private val expertUseCase = VisibleReadUseCase(
        viewModelScope, sessionCoordinator, { analysisGeneration }, repository::usesScopedReads,
        ScanQueueProbe.forUi(ScanQueueProbe.Operation.Expert), repository::registerExpert
    )
    private val statisticsUseCase = CaptureStatisticsUseCase(
        viewModelScope, sessionCoordinator, { analysisGeneration }, repository::usesScopedReads,
        ScanQueueProbe.forUi(ScanQueueProbe.Operation.Statistics), repository::registerStatistics
    )
    private var communicationJob: Job? = null
    private var httpObjectsJob: Job? = null
    private var packetContextJob: Job? = null
    private var tlsFollowJob: Job? = null
    private var tlsFollowExportJob: Job? = null
    private var statisticsExportJob: Job? = null
    private var evidenceExportJob: Job? = null
    private var httpObjectExportJob: Job? = null
    private var decodeAsJob: Job? = null
    private var tlsFollowGeneration: Long = 0
    private var pendingEvidenceDestination: Uri? = null
    private var openGeneration: Long = 0
    private var analysisGeneration: Long = 0
    private var searchRequestGeneration: Long = 0
    private var sessionGeneration: Long = 0
    private val preferencesMutex = Mutex()
    private val decodeAsMutex = Mutex()
    private val workspaceSaveMutex = Mutex()

    private val pagerGeneration = MutableStateFlow(0)

    val packetFlow: Flow<PagingData<PacketSummary>> = pagerGeneration.flatMapLatest {
        Pager(
            PagingConfig(pageSize = 50, initialLoadSize = 100, enablePlaceholders = true)
        ) {
            PacketPagingSource(repository)
        }.flow
    }.cachedIn(viewModelScope)

    private val _currentFile = MutableStateFlow<FileSessionInfo?>(repository.currentFile())
    val currentFile = _currentFile.asStateFlow()

    private val _workspacePage = MutableStateFlow(WorkspacePage.Packets)
    val workspacePage = _workspacePage.asStateFlow()

    private val _openProgress = MutableStateFlow<OpenProgress?>(null)
    val openProgress = _openProgress.asStateFlow()

    private val _openError = MutableStateFlow<String?>(null)
    val openError = _openError.asStateFlow()

    private val _largeCaptureWarning = MutableStateFlow<LargeCaptureWarning?>(null)
    val largeCaptureWarning = _largeCaptureWarning.asStateFlow()

    /**
     * The facts of the last saved-capture open (TLS-310): which scope the analysis input
     * covers, how many packets were dropped, whether retained secrets were applied, and
     * the capture's vantage. Null for an ordinary URI/recent open, or after [closeFile].
     * It is counts and fixed enums only — never a secret byte or a secret path (C03 6).
     */
    private val _savedCaptureOpenInfo = MutableStateFlow<SavedCaptureOpenInfo?>(null)
    val savedCaptureOpenInfo = _savedCaptureOpenInfo.asStateFlow()

    /** Dismisses the one-shot post-open summary (TLS-310); the session is unaffected. */
    fun dismissSavedCaptureOpenInfo() {
        _savedCaptureOpenInfo.value = null
    }

    /**
     * Why the last start request for an intercepted capture was refused (TLS-315 step 1:
     * features, configuration, CA material, storage). Null while nothing is blocked. It is
     * decided before the service is asked to run, so a refusal never publishes a running
     * capture state; a TLS-disabled configuration never sets it (C03 1, acceptance 2).
     */
    private val _tlsStartBlock = MutableStateFlow<TlsStartBlockReason?>(null)
    val tlsStartBlock = _tlsStartBlock.asStateFlow()

    /** Clears the refusal notice; the next start attempt re-evaluates the conditions. */
    fun clearTlsStartBlock() {
        _tlsStartBlock.value = null
    }

    private val captureDisplayNames = com.example.layanalyzer.data.CaptureDisplayNames(
        File(appContext.filesDir, "captures"), appContext.noBackupFilesDir
    )
    private val _recentFiles = MutableStateFlow(loadRecentFiles())
    // Keep the projection current while off-screen; never replay an unfiltered recent
    // list when returning to history during an active capture.
    val recentFiles = observeCaptureHistory(
        _recentFiles,
        combine(
            com.example.layanalyzer.data.CaptureArtifactLifecycle.cleanupRevision,
            com.example.layanalyzer.data.CellularRawRepository.revision,
            com.example.layanalyzer.data.CaptureDisplayNames.revision
        ) { _, _, _ -> Unit },
        resolveDisplayName = { row -> if (row.cellularRaw == null) captureDisplayNames.read(File(row.localPath)) else null }
    ) {
        try { captureArtifactRepository.history() +
            com.example.layanalyzer.data.CellularRawRepository(appContext).history()
        } catch (_: java.io.IOException) { emptyList() }
    }.stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    private val _displayFilter = MutableStateFlow("")
    val displayFilter = _displayFilter.asStateFlow()

    private val _displayFilterUiState = MutableStateFlow(DisplayFilterUiState())
    val displayFilterUiState = _displayFilterUiState.asStateFlow()

    private val _filterResult = MutableStateFlow<DisplayFilterResult?>(null)
    val filterResult = _filterResult.asStateFlow()

    private val _isFiltering = MutableStateFlow(false)
    val isFiltering = _isFiltering.asStateFlow()

    private val _searchState = MutableStateFlow(PacketSearchState())
    val searchState = _searchState.asStateFlow()

    private val _expertSummary = MutableStateFlow(ExpertInfoSummary())
    val expertSummary = _expertSummary.asStateFlow()

    private val _statisticsState = MutableStateFlow(StatisticsUiState())
    val statisticsState = _statisticsState.asStateFlow()

    private val flowGraphUseCase = VisibleReadUseCase<FlowRequest, FlowGraph>(
        viewModelScope, sessionCoordinator, { analysisGeneration }, usesScopedReads = { true },
        register = repository::registerFlowGraph
    )
    private val _flowGraph = MutableStateFlow<FlowGraphState?>(null)
    internal val flowGraph = _flowGraph.asStateFlow()

    private val tcpStreamGraphUseCase = VisibleReadUseCase<TcpGraphRequest, TcpStreamGraph>(
        viewModelScope, sessionCoordinator, { analysisGeneration }, usesScopedReads = { true },
        register = repository::registerTcpStreamGraph
    )
    private val _tcpStreamGraph = MutableStateFlow<TcpStreamGraphState?>(null)
    internal val tcpStreamGraph = _tcpStreamGraph.asStateFlow()

    private val srtUseCase = VisibleReadUseCase<Unit, SrtReport>(
        viewModelScope, sessionCoordinator, { analysisGeneration }, usesScopedReads = { true },
        register = repository::registerSrt
    )
    private val _srtState = MutableStateFlow(SrtUiState())
    val srtState = _srtState.asStateFlow()

    private val cellularRrcUseCase = VisibleReadUseCase<Unit, CellularRrcReport>(
        viewModelScope, sessionCoordinator, { analysisGeneration }, usesScopedReads = { true },
        register = repository::registerCellularRrc
    )
    private val _cellularRrcState = MutableStateFlow(CellularRrcState())
    val cellularRrcState = _cellularRrcState.asStateFlow()
    private val _showCellularRrcScreen = MutableStateFlow(false)
    val showCellularRrcScreen = _showCellularRrcScreen.asStateFlow()
    private var pendingOpenCellularRrc = false

    private val _httpObjectsState = MutableStateFlow(HttpObjectsState())
    val httpObjectsState = _httpObjectsState.asStateFlow()

    private val _packetContextActions = MutableStateFlow(PacketContextActionsState())
    val packetContextActions = _packetContextActions.asStateFlow()

    /**
     * TLS-308 dedicated TLS follow viewer. Null when closed. The result is the bounded (1 MiB)
     * preview; the full stream is never held here, it is exported through the native file writer.
     */
    private val _tlsFollowViewer = MutableStateFlow<TlsFollowViewerState?>(null)
    val tlsFollowViewer = _tlsFollowViewer.asStateFlow()

    private val _tlsFollowExportState = MutableStateFlow(ExportUiState())
    val tlsFollowExportState = _tlsFollowExportState.asStateFlow()

    private val _highlightedFrames = MutableStateFlow<Set<Long>>(emptySet())
    val highlightedFrames = _highlightedFrames.asStateFlow()

    /** Increments after an RTP heuristic toggle has been applied natively. */
    private val _rtpHeuristicApplyVersion = MutableStateFlow(0L)
    val rtpHeuristicApplyVersion = _rtpHeuristicApplyVersion.asStateFlow()

    private val protobufFolders = ProtobufFolders(appContext)
    private val keyStore = ProtocolKeyStore(appContext)
    private val _protocolKeysActive = MutableStateFlow(false)
    val protocolKeysActive = _protocolKeysActive.asStateFlow()
    val analysisRevisions = repository.analysisRevisions
    private val profileStore = AnalyzerProfileStore(appContext)
    private val initialProfiles = profileStore.load(loadAnalyzerPreferences())
    private val _profiles = MutableStateFlow(initialProfiles.second)
    val profiles = _profiles.asStateFlow()
    private val _preferences = MutableStateFlow(initialProfiles.second.getValue(initialProfiles.first))
    val preferences = _preferences.asStateFlow()

    /**
     * 语言变更后递增，供 UI 侧收集并重建 Activity。
     *
     * 用计数器而不是 `UiLanguage?` 事件，是因为重复选同一个语言也要能收敛：
     * `UiLanguagePreferenceOps.changed` 已经滤掉了"没变"，这里只保证
     * "变了就一定有一次重建"，且重建后再次 collect 不会误触发。
     */
    private val _uiLanguageChangeVersion = MutableStateFlow(0L)
    val uiLanguageChangeVersion = _uiLanguageChangeVersion.asStateFlow()

    private val _nameResolutionEnabled = MutableStateFlow(_preferences.value.nameResolutionEnabled)
    val nameResolutionEnabled = _nameResolutionEnabled.asStateFlow()

    /**
     * One-shot error message about the last ESP NULL-decryption attempt. Null
     * when there is nothing to say; cleared by [clearEspDecryptionNotice] after
     * it has been shown.
     */
    private val _espDecryptionNotice = MutableStateFlow<String?>(null)
    val espDecryptionNotice = _espDecryptionNotice.asStateFlow()

    private val _exportState = MutableStateFlow(ExportUiState())
    val exportState = _exportState.asStateFlow()

    private val _decodeAsRules = MutableStateFlow<List<DecodeAsRule>>(emptyList())
    val decodeAsRules = _decodeAsRules.asStateFlow()

    private val _healthSummary = MutableStateFlow(CaptureHealthSummary())
    val healthSummary = _healthSummary.asStateFlow()

    private val _communicationAnalysis = MutableStateFlow(CommunicationAnalysis())
    val communicationAnalysis = _communicationAnalysis.asStateFlow()

    // Each panel owns its result, but there is only one shared job banner.
    private var expertBanner: AnalysisJobState? = null
    private var statisticsBanner: AnalysisJobState? = null
    private val _analysisJob = MutableStateFlow(AnalysisJobState(phase = AnalysisJobPhase.Completed))
    val analysisJob = _analysisJob.asStateFlow()

    private val _workspace = MutableStateFlow<AnalysisWorkspace?>(null)
    val workspace = _workspace.asStateFlow()

    /**
     * EVL-EXPORT-01: whether the evidence-frame export scope may be selected.
     *
     * Pure, read-only derivation over the workspace evidence set: the compile +
     * policy logic has no Android dependency, so it is unit-tested directly.
     * Fail-closed — an empty evidence set, or one that cannot be compiled,
     * reports unavailable rather than falling back to the current view.
     */
    val evidenceFramesScopeAvailability =
        _workspace
            .map { workspace ->
                EvidenceExportScopePolicy.evaluate(
                    EvidenceExportScope.EvidenceFrames,
                    EvidenceFrameFilter.compileOrNull(workspace?.evidenceFrames.orEmpty())
                )
            }
            .stateIn(
                viewModelScope,
                SharingStarted.Eagerly,
                EvidenceExportScopePolicy.evaluate(
                    EvidenceExportScope.EvidenceFrames,
                    EvidenceFrameFilter.CompileResult.Empty
                )
            )

    private val _agentFilterPreview = MutableStateFlow<AgentFilterPreviewState?>(null)
    val agentFilterPreview = _agentFilterPreview.asStateFlow()

    val scenarioTemplates: List<ScenarioTemplate> = templateStore.load()
    internal val timelineEvidence = com.example.layanalyzer.data.LocalTimelineEvidence(repository, sessionCoordinator)
    internal val recipeComparison by lazy { LocalRecipeComparison(appContext, repository, sessionCoordinator, scenarioTemplates) }

    /** Reopen through the normal, serial file-switch path. A remembered path alone never authorizes a jump. */
    internal suspend fun locateRecipeFrame(side: Side, report: RecipeReport, frame: Long): Boolean {
        if (recipeComparison.current(report, frame)) return true
        val location = recipeComparison.location(side, report.fingerprint) ?: return false
        val recent = recentFiles.value.firstOrNull { it.localPath == location.localPath } ?: return false
        openRecentCapture(recent)
        openJob?.join()
        if (repository.currentFile()?.localPath != recent.localPath) return false
        val generation = sessionCoordinator.state.value.sessionGeneration
        withTimeoutOrNull(30_000L) {
            sessionCoordinator.state.first { it.sessionGeneration != generation ||
                it.fingerprintState != com.example.layanalyzer.data.CaptureFingerprintState.Preparing }
        }
        return recipeComparison.current(report, frame)
    }

    internal suspend fun locateDiffRecipeFrame(
        kind: DiffRecipeKind,
        side: Side,
        report: DiffRecipeReport,
        frame: Long
    ): Boolean {
        if (recipeComparison.currentDiff(report, frame)) return true
        val location = recipeComparison.location(kind, side, report.fingerprint) ?: return false
        val recent = recentFiles.value.firstOrNull { it.localPath == location.localPath } ?: return false
        openRecentCapture(recent)
        openJob?.join()
        if (repository.currentFile()?.localPath != recent.localPath) return false
        val generation = sessionCoordinator.state.value.sessionGeneration
        withTimeoutOrNull(30_000L) {
            sessionCoordinator.state.first {
                it.sessionGeneration != generation ||
                    it.fingerprintState != com.example.layanalyzer.data.CaptureFingerprintState.Preparing
            }
        }
        return recipeComparison.currentDiff(report, frame)
    }

    val liveCaptureState = LiveCaptureStore.state.stateIn(
        viewModelScope,
        SharingStarted.Eagerly,
        LiveCaptureState()
    )

    /**
     * The live TLS summary the capture service publishes (TLS-306). It is already a
     * [StateFlow] gated by the connection store's own C10 250 ms budget, so
     * collecting it never repaints per received byte; null means no capture is
     * intercepting and the preview says so.
     */
    val tlsConnectionSnapshot: StateFlow<TlsConnectionSnapshot?> = TlsConnectionPreviewStore.snapshot

    /**
     * The ViewModel projection of that snapshot onto the preview's counts
     * (design §10.2). Pure: it reads no clock, disk or Compose state, so it is the
     * host-JVM unit under test rather than the composable.
     */
    val tlsConnectionSummary: StateFlow<TlsConnectionSummary?> = TlsConnectionPreviewStore.snapshot
        .map { snapshot -> snapshot?.let(TlsConnectionUiProjection::summary) }
        .stateIn(viewModelScope, SharingStarted.Eagerly, null)

    val hasOpenFile = currentFile.stateIn(
        viewModelScope,
        SharingStarted.Eagerly,
        repository.currentFile()
    )

    init {
        tlsImportController.syncAnalysis(repository.currentAnalysisRevision())
        viewModelScope.launch {
            repository.analysisRevisions.drop(1).collect { revision ->
                tlsImportController.syncAnalysis(revision)
                markAnalysisStale(cancelNative = false)
                pagerGeneration.value += 1
            if (pendingOpenCellularRrc) {
                pendingOpenCellularRrc = false
                showCellularRrc()
            }
                if (revision.sessionHandle == 0L) {
                    _currentFile.value = null
                    _protocolKeysActive.value = false
                }
            }
        }
        viewModelScope.launch {
            sessionCoordinator.filterRefreshEvents.collect { refresh ->
                val session = refresh.session
                if (session.sessionHandle != repository.currentSessionHandle()) return@collect
                _displayFilter.value = session.appliedDisplayFilter
                _filterResult.value = DisplayFilterResult(
                    success = false,
                    filteredCount = session.visibleFrameCount,
                    error = text(R.string.error_filter_restore_conflict)
                )
                _displayFilterUiState.value = DisplayFilterUiState(
                    draftExpression = session.appliedDisplayFilter,
                    appliedExpression = session.appliedDisplayFilter,
                    syntaxStatus = FilterSyntaxStatus.Valid,
                    visibleCount = session.visibleFrameCount,
                    totalCount = session.frameCount
                )
                _searchState.value = PacketSearchState()
                pagerGeneration.value += 1
            if (pendingOpenCellularRrc) {
                pendingOpenCellularRrc = false
                showCellularRrc()
            }
            }
        }

        val restoredFile = repository.currentFile()
        val restoredFilter = sessionPrefs.getString("displayFilter", "").orEmpty()
        if (restoredFile != null && restoredFilter.isNotBlank()) {
            _displayFilter.value = restoredFilter
            val activeFilter = repository.getAppliedDisplayFilter()
            _displayFilterUiState.value = DisplayFilterUiState(
                draftExpression = restoredFilter,
                appliedExpression = activeFilter,
                syntaxStatus = FilterSyntaxStatus.Valid,
                visibleCount = safeVisibleFrameCount(),
                totalCount = safeFrameCount()
            )
            applyDisplayFilter()
        } else if (restoredFile != null) {
            _displayFilterUiState.value = DisplayFilterUiState(
                syntaxStatus = FilterSyntaxStatus.Valid,
                visibleCount = safeVisibleFrameCount(),
                totalCount = safeFrameCount()
            )
        }
    }

    private fun safeVisibleFrameCount(): Int = try {
        repository.getVisibleFrameCount()
    } catch (_: StaleCaptureAnalysisException) {
        0
    }

    private fun safeFrameCount(): Int = try {
        repository.getFrameCount()
    } catch (_: StaleCaptureAnalysisException) {
        0
    }

    fun openCaptureUri(uri: Uri, fallbackName: String? = null, confirmedLargeFile: Boolean = false) {
        val generation = ++openGeneration
        openJob?.cancel()
        _largeCaptureWarning.value = null
        openJob = viewModelScope.launch {
            _openError.value = null
            _openProgress.value = OpenProgress(text(R.string.progress_preparing_file))
            try {
                val metadata = withContext(Dispatchers.IO) { queryMetadata(uri, fallbackName) }
                if (!confirmedLargeFile && metadata.sizeBytes > LARGE_FILE_WARNING_BYTES) {
                    if (generation == openGeneration) {
                        _openProgress.value = null
                        _largeCaptureWarning.value = LargeCaptureWarning(uri, metadata.displayName, metadata.sizeBytes, fallbackName)
                    }
                    return@launch
                }
                prepareForFileSwitch()
                closeJob?.join()
                copyUriToPrivateStorage(uri, metadata, generation)
            } catch (e: CancellationException) {
                if (generation == openGeneration) _openProgress.value = null
                throw e
            } catch (e: Exception) {
                ensureActive() // a late provider failure belongs to the cancelled request
                if (generation == openGeneration) {
                    _openProgress.value = null
                    _openError.value = e.message ?: text(R.string.error_open_capture)
                }
            }
        }
    }

    fun confirmLargeCapture() {
        val warning = _largeCaptureWarning.value ?: return
        _largeCaptureWarning.value = null
        openCaptureUri(warning.uri, warning.fallbackName, confirmedLargeFile = true)
    }

    fun dismissLargeCaptureWarning() {
        _largeCaptureWarning.value = null
    }

    internal fun openMergeDialog(initialCaptures: List<RecentCapture> = emptyList()) {
        val sources = initialCaptures
            .filter { it.cellularRaw == null }
            .distinctBy { it.localPath }
            .map { capture ->
                MergeSourceItem(
                    id = "recent:${capture.localPath}",
                    displayName = capture.displayName,
                    localPath = capture.localPath,
                    sizeBytes = capture.sizeBytes
                )
            }
        captureInspectJob?.cancel()
        _captureMergeState.value = CaptureMergeUiState(
            isOpen = true,
            sources = sources,
            outputName = "merged-${System.currentTimeMillis() / 1000}"
        )
        if (sources.size >= 2) {
            inspectMergeSources()
        }
    }

    internal fun dismissMergeDialog() {
        if (_captureMergeState.value.merging) return
        captureInspectJob?.cancel()
        _captureMergeState.value = CaptureMergeUiState()
    }

    internal fun addMergeUris(uris: List<Uri>) {
        if (_captureMergeState.value.merging || uris.isEmpty()) return
        viewModelScope.launch {
            val resolved = captureMergeService.resolveUriItems(uris)
            val existingUris = _captureMergeState.value.sources.mapNotNull { it.uri?.toString() }.toSet()
            val added = resolved.filter { it.uri?.toString() !in existingUris }
            if (added.isNotEmpty()) {
                _captureMergeState.value = _captureMergeState.value.copy(
                    sources = _captureMergeState.value.sources + added,
                    result = null,
                    error = null
                )
                inspectMergeSources()
            }
        }
    }

    internal fun moveMergeSourceUp(index: Int) {
        val list = _captureMergeState.value.sources
        if (_captureMergeState.value.merging || index <= 0 || index >= list.size) return
        val mutable = list.toMutableList()
        val item = mutable.removeAt(index)
        mutable.add(index - 1, item)
        _captureMergeState.value = _captureMergeState.value.copy(sources = mutable, result = null, error = null)
    }

    internal fun moveMergeSourceDown(index: Int) {
        val list = _captureMergeState.value.sources
        if (_captureMergeState.value.merging || index < 0 || index >= list.lastIndex) return
        val mutable = list.toMutableList()
        val item = mutable.removeAt(index)
        mutable.add(index + 1, item)
        _captureMergeState.value = _captureMergeState.value.copy(sources = mutable, result = null, error = null)
    }

    internal fun removeMergeSource(index: Int) {
        val list = _captureMergeState.value.sources
        if (_captureMergeState.value.merging || index < 0 || index >= list.size) return
        val mutable = list.toMutableList()
        mutable.removeAt(index)
        _captureMergeState.value = _captureMergeState.value.copy(
            sources = mutable,
            inspection = null,
            result = null,
            error = null
        )
        if (mutable.size >= 2) inspectMergeSources()
    }

    internal fun setMergeOrderMode(mode: MergeOrderMode) {
        if (_captureMergeState.value.merging) return
        _captureMergeState.value = _captureMergeState.value.copy(orderMode = mode, result = null, error = null)
    }

    internal fun setMergeOutputFormat(format: MergeOutputFormat) {
        if (_captureMergeState.value.merging) return
        _captureMergeState.value = _captureMergeState.value.copy(requestedFormat = format, result = null, error = null)
    }

    internal fun setMergeIncludeTlsSecrets(include: Boolean) {
        if (_captureMergeState.value.merging) return
        _captureMergeState.value = _captureMergeState.value.copy(includeTlsSecrets = include, result = null, error = null)
    }

    internal fun setMergeOutputName(name: String) {
        if (_captureMergeState.value.merging) return
        _captureMergeState.value = _captureMergeState.value.copy(outputName = name, result = null, error = null)
    }

    private fun inspectMergeSources() {
        val sources = _captureMergeState.value.sources
        captureInspectJob?.cancel()
        if (sources.size < 2) {
            _captureMergeState.value = _captureMergeState.value.copy(inspecting = false, inspection = null)
            return
        }
        captureInspectJob = viewModelScope.launch {
            _captureMergeState.value = _captureMergeState.value.copy(inspecting = true, error = null)
            val inspection = captureMergeService.inspect(sources)
            if (_captureMergeState.value.sources == sources) {
                _captureMergeState.value = _captureMergeState.value.copy(
                    inspecting = false,
                    inspection = inspection
                )
            }
        }
    }

    internal fun startMergeCaptures() {
        val current = _captureMergeState.value
        if (current.merging || current.sources.size < 2) return
        captureMergeJob?.cancel()
        captureMergeJob = viewModelScope.launch {
            _captureMergeState.value = current.copy(
                merging = true,
                packetsMerged = 0,
                totalFiles = current.sources.size,
                result = null,
                error = null
            )
            try {
                val res = captureMergeService.merge(
                    items = current.sources,
                    outputBaseName = current.outputName,
                    requestedFormat = current.requestedFormat,
                    orderMode = current.orderMode,
                    includeTlsSecrets = current.includeTlsSecrets,
                    onProgress = { packets, files ->
                        _captureMergeState.value = _captureMergeState.value.copy(
                            packetsMerged = packets,
                            totalFiles = files
                        )
                    }
                )
                if (res.success && res.recentCapture != null) {
                    val updated = listOf(res.recentCapture) + _recentFiles.value.filter {
                        it.localPath != res.recentCapture.localPath && File(it.localPath).exists()
                    }
                    _recentFiles.value = updated
                    persistRecentFiles(updated)
                    _captureMergeState.value = _captureMergeState.value.copy(
                        merging = false,
                        packetsMerged = res.packetCount,
                        result = res,
                        error = null
                    )
                } else {
                    _captureMergeState.value = _captureMergeState.value.copy(
                        merging = false,
                        result = res,
                        error = res.error.ifBlank { text(R.string.capture_merge_failed) }
                    )
                }
            } catch (_: CancellationException) {
                _captureMergeState.value = _captureMergeState.value.copy(
                    merging = false,
                    error = text(R.string.capture_merge_cancelled)
                )
            }
        }
    }

    internal fun cancelMergeCaptures() {
        if (!_captureMergeState.value.merging) return
        com.example.layanalyzer.NativeEngine.cancelLongRunningOperations()
        captureMergeJob?.cancel()
    }

    internal fun openMergedCapture(recent: RecentCapture) {
        _captureMergeState.value = CaptureMergeUiState()
        openRecentCapture(recent)
    }

    fun openRecentCapture(recent: RecentCapture) {
        openRecentCaptureInternal(recent, openCellularRrc = false)
    }

    fun openRecentCaptureForRrc(recent: RecentCapture) {
        openRecentCaptureInternal(recent, openCellularRrc = true)
    }

    private fun openRecentCaptureInternal(recent: RecentCapture, openCellularRrc: Boolean) {
        val generation = ++openGeneration
        openJob?.cancel()
        prepareForFileSwitch()
        pendingOpenCellularRrc = openCellularRrc
        openJob = viewModelScope.launch {
            _openError.value = null
            _openProgress.value = OpenProgress(text(R.string.progress_opening_file, recent.displayName))
            try {
                closeJob?.join()
                val rawId = recent.cellularRaw?.captureId ?: com.example.layanalyzer.data.CellularRawRepository.captureIdForFile(File(recent.localPath))
                if (rawId != null) {
                    val job = currentCoroutineContext()
                    val rawRepository = com.example.layanalyzer.data.CellularRawRepository(appContext)
                    val file = withContext(Dispatchers.IO) { rawRepository.readable(rawId) { !job.isActive } }
                    openPreparedFile(PreparedCapture(file, recent.displayName, file.length()), openGenerationToken = generation)
                    return@launch
                }
                val artifactId = withContext(Dispatchers.IO) {
                    captureArtifactRepository.captureIdForAnalysisFile(File(recent.localPath))
                }
                if (artifactId != null) {
                    openArtifactCapture(artifactId, recent.displayName, openGenerationToken = generation)
                    return@launch
                }
                openPreparedFile(
                    PreparedCapture(
                        file = File(recent.localPath),
                        displayName = recent.displayName,
                        sizeBytes = recent.sizeBytes
                    ),
                    openGenerationToken = generation
                )
            } catch (e: CancellationException) {
                if (generation == openGeneration) _openProgress.value = null
                throw e
            } catch (e: Exception) {
                if (generation == openGeneration) {
                    _openProgress.value = null
                    _openError.value = e.message ?: text(R.string.error_open_recent_capture)
                }
            }
        }
    }

    fun cancelOpen() {
        openGeneration++
        pendingOpenCellularRrc = false
        openJob?.cancel()
        openJob = null
        _openProgress.value = null
    }

    fun clearOpenError() {
        _openError.value = null
    }

    /** Transfers the lease into the existing atomic analysis transaction. */
    suspend fun configureTlsSecrets(
        lease: com.example.layanalyzer.data.TlsAnalysisSecretLease?,
        progress: (Int, Int) -> Unit = { _, _ -> },
        expectedSession: com.example.layanalyzer.data.CaptureSessionToken? = sessionCoordinator.currentToken(),
        expectedAnalysis: com.example.layanalyzer.data.CaptureAnalysisRevision = repository.currentAnalysisRevision()
    ): com.example.layanalyzer.data.TlsAnalysisResult {
        markAnalysisStale()
        filterValidationJob?.cancel()
        val result = try {
            sessionCoordinator.configureTlsSecrets(lease, expectedSession, expectedAnalysis, progress)
        } finally {
            if (repository.currentSessionHandle() == 0L) {
                _currentFile.value = null
                _openError.value = text(R.string.error_tls_reopen_capture)
                sessionPrefs.edit().clear().apply()
            }
        }
        if (result.success && repository.isAnalysisCurrent(result.analysis)) {
            // The transaction only knows the observation; the import page owns the text.
            // Report it here so retained-secret opens surface it too, not just imports.
            tlsImportController.recordObservation(result.analysis, result.plaintextStats)
            val session = sessionCoordinator.state.value
            _displayFilterUiState.value = _displayFilterUiState.value.copy(
                appliedExpression = session.appliedDisplayFilter,
                visibleCount = result.visibleFrameCount,
                totalCount = session.frameCount
            )
            _filterResult.value = DisplayFilterResult(true, result.visibleFrameCount)
            pagerGeneration.value += 1
            if (pendingOpenCellularRrc) {
                pendingOpenCellularRrc = false
                showCellularRrc()
            }
        }
        return result
    }

    fun selectWorkspacePage(page: WorkspacePage) {
        _workspacePage.value = page
    }

    suspend fun renameRecentCapture(capture: RecentCapture, name: String) = withContext(Dispatchers.IO) {
        val raw = capture.cellularRaw
        if (raw != null) com.example.layanalyzer.data.CellularRawRepository(appContext).rename(raw.captureId, name)
        else captureDisplayNames.rename(File(capture.localPath), name)
        Unit
    }

    fun deleteRecentCapture(capture: RecentCapture) {
        viewModelScope.launch {
            deleteRecentCaptures(listOf(capture)).failures.firstOrNull()?.let { failure ->
                _openError.value = if (failure.inUse) text(R.string.error_close_before_delete)
                    else text(R.string.error_delete_capture, capture.displayName)
            }
        }
    }

    suspend fun deleteRecentCaptures(captures: List<RecentCapture>): com.example.layanalyzer.model.CaptureHistoryDeleteResult {
        try {
            return withContext(Dispatchers.IO) {
                val rawRepository = com.example.layanalyzer.data.CellularRawRepository(appContext)
                com.example.layanalyzer.data.deleteCaptureHistory(captures, { repository.currentFile()?.localPath }) { capture ->
                    val raw = capture.cellularRaw
                    if (raw != null) rawRepository.purge(raw.captureId)
                    else captureLifecycle.purgeFile(File(capture.localPath))
                }
            }
        } finally {
            // Refresh even when the screen is recreated while a file is being removed.
            withContext(kotlinx.coroutines.NonCancellable) {
                _recentFiles.value = withContext(Dispatchers.IO) { loadRecentFiles() }
            }
        }
    }

    fun closeFile() {
        cancelCaptureExport()
        statisticsExportJob?.cancel()
        evidenceExportJob?.cancel()
        httpObjectExportJob?.cancel()
        decodeAsJob?.cancel()
        pendingCaptureExport = null
        activeArtifactId = null
        tlsImportController.invalidate()
        openGeneration++
        sessionGeneration++
        sessionCoordinator.invalidateSession()
        val previousOpenJob = openJob
        val previousCloseJob = closeJob
        previousOpenJob?.cancel()
        openJob = null
        filterJob?.cancel()
        markAnalysisStale()
        _isFiltering.value = false
        // 立即重置 UI 状态并将原生关闭卸载到 IO 线程，避免主线程 ANR；串行等待前序打开/关闭结束。
        closeJob = viewModelScope.launch(Dispatchers.IO) {
            previousCloseJob?.join()
            previousOpenJob?.join()
            repository.closeFile()
        }
        sessionPrefs.edit().clear().apply()
        _currentFile.value = null
        _workspacePage.value = WorkspacePage.Packets
        _openProgress.value = null
        _savedCaptureOpenInfo.value = null
        _displayFilter.value = ""
        _displayFilterUiState.value = DisplayFilterUiState()
        _filterResult.value = null
        _searchState.value = PacketSearchState()
        _decodeAsRules.value = emptyList()
        _packetContextActions.value = PacketContextActionsState()
        tlsFollowJob?.cancel()
        tlsFollowExportJob?.cancel()
        _tlsFollowViewer.value = null
        _tlsFollowExportState.value = ExportUiState()
        _highlightedFrames.value = emptySet()
        _healthSummary.value = CaptureHealthSummary()
        timeReferences.value = emptySet()
        timeShift.value = TimeShift()
        _workspace.value = null
        _agentFilterPreview.value = null
        pagerGeneration.value += 1
    }

    private fun markAnalysisStale(cancelNative: Boolean = true) {
        analysisGeneration++
        filterJob?.cancel()
        filterJob = null
        _isFiltering.value = false
        cancelSearchRequest()
        _searchState.value = _searchState.value.copy(
            results = emptyList(),
            selectedResultIndex = -1,
            isSearching = false,
            hasSearched = false,
            error = null
        )
        if (cancelNative) repository.cancelLongRunningOperations()
        expertUseCase.cancel()
        statisticsUseCase.cancel()
        closeFlowGraph()
        closeTcpStreamGraph()
        closeCellularRrc()
        srtUseCase.cancel()
        communicationJob?.cancel()
        httpObjectsJob?.cancel()
        packetContextJob?.cancel()
        tlsFollowJob?.cancel()
        tlsFollowExportJob?.cancel()
        _expertSummary.value = ExpertInfoSummary()
        _statisticsState.value = StatisticsUiState(bucketSeconds = _statisticsState.value.bucketSeconds)
        _srtState.value = SrtUiState()
        _cellularRrcState.value = CellularRrcState()
        _httpObjectsState.value = HttpObjectsState()
        _packetContextActions.value = PacketContextActionsState()
        _healthSummary.value = CaptureHealthSummary()
        _communicationAnalysis.value = CommunicationAnalysis()
    }

    fun updateDisplayFilter(filter: String) {
        _displayFilter.value = filter
        filterValidationJob?.cancel()
        _displayFilterUiState.value = _displayFilterUiState.value.copy(
            draftExpression = filter,
            syntaxStatus = if (filter.isBlank()) FilterSyntaxStatus.Valid else FilterSyntaxStatus.Checking,
            syntaxError = null
        )
        if (filter.isBlank()) return
        val expectedSession = sessionCoordinator.currentToken()
        filterValidationJob = viewModelScope.launch {
            delay(FILTER_VALIDATION_DEBOUNCE_MS)
            val result = withContext(Dispatchers.IO) {
                sessionCoordinator.validateDisplayFilter(filter, expectedSession)
            }
            if (_displayFilterUiState.value.draftExpression != filter) return@launch
            _displayFilterUiState.value = _displayFilterUiState.value.copy(
                syntaxStatus = if (result.isSuccess) FilterSyntaxStatus.Valid else FilterSyntaxStatus.Invalid,
                syntaxError = result.exceptionOrNull()?.message
            )
        }
    }

    fun applyDisplayFilter(filter: String) {
        updateDisplayFilter(filter)
        applyDisplayFilter()
    }

    /**
     * EVL-UI-04: frame the packet list with the workspace evidence set.
     * Fail-closed — an empty or uncompilable evidence set applies nothing.
     *
     * Compiles the workspace evidence frames and asks [EvidenceFrameViewPolicy]
     * whether the result may be applied. Only a [EvidenceFrameViewDecision.Apply]
     * reaches [applyDisplayFilter]; rejections are returned for the UI to warn
     * about without changing the current view. Apply success also records the
     * filter in `workspace.filterHistory` (handled by [applyDisplayFilter]), so
     * this function must not call [addFilterHistory] itself.
     */
    fun showEvidenceFramesOnly(): EvidenceFrameViewDecision {
        val decision = EvidenceFrameViewPolicy.decide(
            EvidenceFrameFilter.compileOrNull(_workspace.value?.evidenceFrames.orEmpty())
        )
        if (decision is EvidenceFrameViewDecision.Apply) {
            applyDisplayFilter(decision.filter)
        }
        return decision
    }

    fun applyDisplayFilter() {
        // Native cancellation is issued by the coordinator after it owns the
        // filter mutex, so a queued UI request cannot cancel an Agent lease.
        markAnalysisStale(cancelNative = false)
        val requestedFilter = _displayFilterUiState.value.draftExpression.trim()
        val generation = analysisGeneration
        val analysisRevision = repository.currentAnalysisRevision()
        val expectedSession = sessionCoordinator.currentToken()
        beginAnalysisJob(AnalysisScope.CurrentFilter, text(R.string.job_applying_filter), _displayFilterUiState.value.visibleCount.toLong())
        filterJob = viewModelScope.launch {
            _isFiltering.value = true
            try {
                val (result, visibleCount, totalCount) = withContext(Dispatchers.IO) {
                    val applied = sessionCoordinator.applyUserFilter(requestedFilter, expectedSession)
                    val visible = if (applied.success) applied.filteredCount else repository.getVisibleFrameCount()
                    val total = repository.getFrameCount()
                    Triple(applied, visible, total)
                }
                if (!isActive || (generation != analysisGeneration || !repository.isAnalysisCurrent(analysisRevision))) return@launch
                _filterResult.value = result
                _analysisJob.value = if (result.success) {
                    _analysisJob.value.copy(phase = AnalysisJobPhase.Completed, processed = result.filteredCount.toLong(), message = text(R.string.job_filter_ready))
                } else {
                    _analysisJob.value.copy(phase = AnalysisJobPhase.Failed, errorCode = "FILTER_FAILED", message = result.error)
                }
                if (result.success) {
                    _displayFilter.value = requestedFilter
                    _displayFilterUiState.value = _displayFilterUiState.value.copy(
                        draftExpression = requestedFilter,
                        appliedExpression = requestedFilter,
                        syntaxStatus = FilterSyntaxStatus.Valid,
                        syntaxError = null,
                        visibleCount = result.filteredCount,
                        totalCount = totalCount
                    )
                    sessionPrefs.edit().putString("displayFilter", requestedFilter).apply()
                    _workspace.value?.let { workspace ->
                        val history = if (requestedFilter.isBlank()) workspace.filterHistory else
                            (listOf(requestedFilter) + workspace.filterHistory.filterNot { it == requestedFilter }).take(20)
                        updateWorkspace(workspace.copy(displayFilter = requestedFilter, filterHistory = history))
                    }
                    _searchState.value = PacketSearchState()
                    pagerGeneration.value += 1
            if (pendingOpenCellularRrc) {
                pendingOpenCellularRrc = false
                showCellularRrc()
            }
                } else {
                    _displayFilterUiState.value = _displayFilterUiState.value.copy(
                        syntaxStatus = FilterSyntaxStatus.Invalid,
                        syntaxError = result.error,
                        visibleCount = visibleCount,
                        totalCount = totalCount
                    )
                }
            } finally {
                if ((generation == analysisGeneration && repository.isAnalysisCurrent(analysisRevision))) {
                    _isFiltering.value = false
                    filterJob = null
                }
            }
        }
    }

    fun clearDisplayFilter() {
        updateDisplayFilter("")
        applyDisplayFilter()
    }

    fun cancelFiltering() {
        analysisGeneration++
        filterJob?.cancel()
        filterJob = null
        repository.cancelLongRunningOperations()
        _isFiltering.value = false
        _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Cancelled, message = text(R.string.job_cancelled))
    }

    fun updateSearchMode(mode: PacketSearchMode) {
        cancelSearchRequest()
        _searchState.value = _searchState.value.copy(
            mode = mode,
            results = emptyList(),
            selectedResultIndex = -1,
            hasSearched = false,
            error = null
        )
    }

    fun updateSearchQuery(query: String) {
        cancelSearchRequest()
        _searchState.value = _searchState.value.copy(
            query = query,
            results = emptyList(),
            selectedResultIndex = -1,
            hasSearched = false,
            error = null
        )
    }

    fun runSearch(onFirstResult: (Long) -> Unit = {}) {
        val state = _searchState.value
        val query = state.query.trim()
        cancelSearchRequest()
        if (query.isBlank()) {
            _searchState.value = state.copy(
                results = emptyList(),
                selectedResultIndex = -1,
                isSearching = false,
                hasSearched = true,
                error = text(R.string.error_enter_search_term)
            )
            return
        }
        if (state.mode == PacketSearchMode.Hex) {
            SearchQueryValidator.validateHex(query)?.let { validationError ->
                _searchState.value = state.copy(
                    results = emptyList(),
                    selectedResultIndex = -1,
                    isSearching = false,
                    hasSearched = true,
                    error = validationError
                )
                return
            }
        }
        val requestGeneration = searchRequestGeneration
        val generation = analysisGeneration
        val analysisRevision = repository.currentAnalysisRevision()
        beginAnalysisJob(AnalysisScope.CurrentFilter, text(R.string.job_searching_packets), _displayFilterUiState.value.visibleCount.toLong())
        searchJob = viewModelScope.launch {
            _searchState.value = state.copy(isSearching = true, error = null)
            try {
                val result = runCatching {
                    withContext(Dispatchers.IO) {
                        repository.searchPackets(state.mode, query)
                    }
                }
                result.exceptionOrNull()?.let { if (it is CancellationException) throw it }
                if (
                    !isActive ||
                    (generation != analysisGeneration || !repository.isAnalysisCurrent(analysisRevision)) ||
                    requestGeneration != searchRequestGeneration
                ) {
                    return@launch
                }
                result.fold(
                    onSuccess = { results ->
                        _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Completed, processed = results.size.toLong(), message = text(R.string.job_search_ready))
                        _searchState.value = state.copy(
                            query = query,
                            results = results,
                            selectedResultIndex = if (results.isNotEmpty()) 0 else -1,
                            isSearching = false,
                            hasSearched = true,
                            error = null
                        )
                        results.firstOrNull()?.let(onFirstResult)
                    },
                    onFailure = { throwable ->
                        _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Failed, errorCode = "SEARCH_FAILED", message = throwable.message)
                        _searchState.value = state.copy(
                            query = query,
                            results = emptyList(),
                            selectedResultIndex = -1,
                            isSearching = false,
                            hasSearched = true,
                            error = throwable.message ?: text(R.string.error_search_failed)
                        )
                    }
                )
            } finally {
                if (
                    (generation == analysisGeneration && repository.isAnalysisCurrent(analysisRevision)) &&
                    requestGeneration == searchRequestGeneration
                ) {
                    if (_searchState.value.isSearching) {
                        _searchState.value = _searchState.value.copy(isSearching = false)
                    }
                    searchJob = null
                }
            }
        }
    }

    private fun cancelSearchRequest() {
        searchRequestGeneration++
        searchJob?.cancel()
        searchJob = null
        repository.cancelSearch()
    }

    fun cancelSearch() {
        cancelSearchRequest()
        _searchState.value = _searchState.value.copy(isSearching = false)
        _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Cancelled, message = text(R.string.job_cancelled))
    }

    fun nextSearchResult(): Long? {
        val state = _searchState.value
        if (state.results.isEmpty()) return null
        val nextIndex = (state.selectedResultIndex + 1).floorMod(state.results.size)
        _searchState.value = state.copy(selectedResultIndex = nextIndex)
        return state.results.getOrNull(nextIndex)
    }

    fun previousSearchResult(): Long? {
        val state = _searchState.value
        if (state.results.isEmpty()) return null
        val previousIndex = (state.selectedResultIndex - 1).floorMod(state.results.size)
        _searchState.value = state.copy(selectedResultIndex = previousIndex)
        return state.results.getOrNull(previousIndex)
    }

    fun setNameResolutionEnabled(enabled: Boolean) {
        updatePreferences(_preferences.value.copy(nameResolutionEnabled = enabled))
    }

    fun setRtpHeuristicEnabled(enabled: Boolean) {
        updatePreferences(_preferences.value.copy(rtpHeuristicEnabled = enabled))
    }

    fun setEspDecryptionMode(mode: EspDecryptionMode) {
        updatePreferences(_preferences.value.copy(espDecryptionMode = mode))
    }

    fun clearEspDecryptionNotice() {
        _espDecryptionNotice.value = null
    }

    /**
     * Turns a native ESP-decryption result into the user-facing notice. Only a
     * rejection is worth saying out loud; a `Probe` that decoded nothing stays
     * silent, so a capture with no ESP says nothing at all.
     */
    private fun reportEspDecryptionOutcome(result: EspDecryptionResult) {
        _espDecryptionNotice.value = if (!result.isSuccess) result.error else null
    }

    fun addColumn(field: String) {
        val p = _preferences.value
        val columns = (p.columns + field).distinct()
        if (columns.size > 6) {
            _exportState.value = ExportUiState(error = text(R.string.columns))
        } else updatePreferences(p.copy(columns = columns, hiddenColumns = p.hiddenColumns - field))
    }

    private fun refreshDecoders() {
        val fingerprint = sessionCoordinator.state.value.fileFingerprint
        sessionCoordinator.bumpAnalysisConfigVersion()
        markAnalysisStale()
        if (fingerprint.isNotEmpty()) viewModelScope.launch(Dispatchers.IO) {
            (appContext as? com.example.layanalyzer.LayerAnalyzerApplication)?.agentToolCache?.invalidateCapture(fingerprint)
        }
        val applied = _displayFilterUiState.value.appliedExpression
        if (_currentFile.value != null && applied.isNotBlank()) applyDisplayFilter(applied)
    }

    internal fun updateProtocolKeys(handle: Long, rows: List<List<String>>, enable: Boolean) {
        viewModelScope.launch {
            preferencesMutex.withLock {
                val active = enable && rows.isNotEmpty()
                try {
                    withContext(Dispatchers.IO) { repository.applyProtocolKeys(handle, rows, active, keyStore) }
                    if (handle != 0L && handle == repository.currentSessionHandle()) {
                        _protocolKeysActive.value = active
                        refreshDecoders()
                        pagerGeneration.value++
                    }
                    _exportState.value = ExportUiState(message = text(R.string.protocol_keys_saved))
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    _exportState.value = ExportUiState(error = text(R.string.protocol_keys_error))
                }
            }
        }
    }

    fun updatePreferences(preferences: AnalyzerPreferences) {
        val next = preferences.copy(defaultTreeExpansionDepth = preferences.defaultTreeExpansionDepth.coerceIn(0, 5))
        val expected = _currentFile.value
        val handle = repository.currentSessionHandle()
        viewModelScope.launch {
            preferencesMutex.withLock {
                if (expected !== _currentFile.value || handle != repository.currentSessionHandle()) return@withLock
                val previous = _preferences.value
                if (previous == next) return@withLock
                val saved = profiles.value + (next.profile to next)
                val rtpChanged = RtpHeuristicPreferenceOps.changed(previous, next)
                val espChanged = EspDecryptionPreferenceOps.changed(previous, next)
                val analysisChanged = previous.nameResolutionEnabled != next.nameResolutionEnabled ||
                    previous.decodersChanged(next) || rtpChanged || espChanged
                try {
                    withContext(Dispatchers.IO) {
                        repository.applyProfile(previous, next, handle, protobufFolders::resolve) { profileStore.save(next.profile, saved) }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    if (rtpChanged) _rtpHeuristicApplyVersion.value++
                    _exportState.value = ExportUiState(error = text(R.string.profile_error))
                    return@withLock
                }
                _profiles.value = saved
                _preferences.value = next
                _nameResolutionEnabled.value = next.nameResolutionEnabled
                saveAnalyzerPreferences(next)
                if (rtpChanged) _rtpHeuristicApplyVersion.value++
                if (espChanged) clearEspDecryptionNotice()
                if (previous.uiLanguage != next.uiLanguage) _uiLanguageChangeVersion.value++
                if (previous.favoriteFilters != next.favoriteFilters) {
                    _workspace.value?.let { updateWorkspace(it.copy(favoriteFilters = next.favoriteFilters)) }
                }
                if (analysisChanged && expected === _currentFile.value) refreshDecoders()
                if (analysisChanged || previous.profile != next.profile || previous.columns != next.columns ||
                    previous.hiddenColumns != next.hiddenColumns || previous.rules != next.rules ||
                    previous.colorRulesEnabled != next.colorRulesEnabled || previous.timeDisplayFormat != next.timeDisplayFormat
                ) pagerGeneration.value++
            }
        }
    }

    fun exportFilteredCaptureForShare() {
        val info = _currentFile.value ?: return
        captureExportJob?.cancel()
        captureExportUsesNative = true
        captureExportJob = viewModelScope.launch {
            val owner = coroutineContext[Job]
            _exportState.value = ExportUiState(isExporting = true, canCancelCaptureExport = true)
            try {
                val result = runCatching {
                    withContext(Dispatchers.IO) {
                        val extension = if (info.cellularTimeline) "pcapng" else "pcap"
                        val fileName = "filtered-${System.currentTimeMillis()}.$extension"
                        val file = createExportFile(fileName)
                        exportUserFilteredCapture(file, info)
                        val mime = if (info.cellularTimeline) com.example.layanalyzer.data.CellularTimeline.MIME
                            else "application/vnd.tcpdump.pcap"
                        ExportResult(file.absolutePath, fileName, mime)
                    }
                }
                result.exceptionOrNull()?.let { if (it is CancellationException) throw it }
                if (captureExportJob === owner) {
                    _exportState.value = result.fold(
                        onSuccess = { ExportUiState(message = text(R.string.export_filtered_complete), shareResult = it) },
                        onFailure = { ExportUiState(error = it.message ?: text(R.string.error_export_filtered_capture)) }
                    )
                }
            } finally {
                if (captureExportJob === owner) captureExportJob = null
            }
        }
    }

    /** Freeze the authorized source before SAF; a file switch invalidates this selection. */
    fun prepareCaptureExport(kind: TlsCaptureExportKind, confirmed: Boolean): Boolean {
        val file = _currentFile.value ?: return false
        if (kind == TlsCaptureExportKind.SelectedPlaintext) return false
        if (kind != TlsCaptureExportKind.OriginalCapture &&
            (!confirmed || activeArtifactId == null || _displayFilter.value.isNotBlank() ||
                _displayFilterUiState.value.appliedExpression.isNotBlank())) {
            _exportState.value = ExportUiState(error = text(R.string.tls_capture_export_failed))
            return false
        }
        pendingCaptureExport = PendingCaptureExport(kind, file.localPath, activeArtifactId,
            sessionGeneration, _displayFilter.value.isNotBlank() ||
                _displayFilterUiState.value.appliedExpression.isNotBlank(), confirmed)
        return true
    }

    fun saveCaptureExport(destination: Uri?) {
        val request = pendingCaptureExport.also { pendingCaptureExport = null } ?: return
        if (destination == null) return
        captureExportJob?.cancel()
        captureExportUsesNative = false
        captureExportJob = viewModelScope.launch {
            val owner = coroutineContext[Job]
            _exportState.value = ExportUiState(isExporting = true, canCancelCaptureExport = true)
            try {
                withContext(Dispatchers.IO) {
                    val work = coroutineContext
                    val check = {
                        work.ensureActive()
                        if (sessionGeneration != request.generation || _currentFile.value?.localPath != request.path) {
                            throw CancellationException()
                        }
                    }
                    tlsCaptureBundle.withWorkspace { directory ->
                        val staged = File(directory, "export.tmp")
                        staged.outputStream().use { output ->
                            check()
                            if (request.kind == TlsCaptureExportKind.SelfContainedPcapng) {
                                tlsCaptureBundle.writePcapng(requireNotNull(request.captureId), output,
                                    request.filtered, request.confirmed, check)
                            } else if (request.kind == TlsCaptureExportKind.CompleteDecryptableSession) {
                                tlsCaptureBundle.writeComplete(request.captureId ?: error("CAPTURE_CONTEXT_MISSING"),
                                    output, request.filtered, request.confirmed, check)
                            } else {
                                File(request.path).inputStream().use { TlsRawCaptureWriter.copy(it, output, check) }
                            }
                        }
                        check()
                        appContext.contentResolver.openOutputStream(destination, "wt")?.use { output ->
                            staged.inputStream().use { input ->
                                val buffer = ByteArray(64 * 1024)
                                try {
                                    while (true) {
                                        check()
                                        val count = input.read(buffer)
                                        if (count < 0) break
                                        output.write(buffer, 0, count)
                                    }
                                } finally { buffer.fill(0) }
                            }
                        } ?: error("DESTINATION_UNAVAILABLE")
                        check()
                    }
                }
                if (captureExportJob === owner) {
                    _exportState.value = ExportUiState(message = text(R.string.tls_capture_export_saved))
                }
            } catch (error: Exception) {
                // No app-private plaintext survives. Revoke the incomplete destination when possible.
                // Keep the return to Main and the terminal UI update non-cancellable too.
                // Returning directly from NonCancellable + IO to a cancelled owner discards
                // the result, leaving isExporting=true after the files have been cleaned.
                withContext(kotlinx.coroutines.NonCancellable) {
                    val cleaned = withContext(Dispatchers.IO) {
                        runCatching {
                            DocumentsContract.deleteDocument(appContext.contentResolver, destination)
                        }.getOrDefault(false) || runCatching {
                            appContext.contentResolver.openOutputStream(destination, "wt")?.use { it.flush() }
                                ?: error("DESTINATION_UNAVAILABLE")
                            true
                        }.getOrDefault(false)
                    }
                    if (captureExportJob === owner) _exportState.value = ExportUiState(error = text(
                        if (!cleaned) R.string.tls_capture_export_destination_cleanup
                        else if (error is CancellationException) R.string.tls_capture_export_cancelled
                        else R.string.tls_capture_export_failed
                    ))
                }
                if (error is CancellationException) throw error
            } finally {
                if (captureExportJob === owner) captureExportJob = null
            }
        }
    }

    fun cancelCaptureExport() {
        val job = captureExportJob?.takeIf { it.isActive } ?: return
        job.cancel()
        // Filtered exports can be blocked in a native traversal. Cancelling only
        // the coroutine stops the copy/share step, not the traversal itself.
        if (captureExportUsesNative) repository.cancelLongRunningOperations()
    }

    fun importTlsCaptureBundle(uri: Uri) {
        val generation = ++openGeneration
        openJob?.cancel()
        prepareForFileSwitch()
        openJob = viewModelScope.launch {
            _openError.value = null
            _openProgress.value = OpenProgress(text(R.string.tls_capture_import_progress))
            try {
                closeJob?.join()
                val id = withContext(Dispatchers.IO) {
                    val work = coroutineContext
                    appContext.contentResolver.openInputStream(uri)?.use {
                        tlsCaptureBundle.importComplete(it) { work.ensureActive() }
                    } ?: error("BUNDLE_UNAVAILABLE")
                }
                openArtifactCapture(id, openGenerationToken = generation)
            } catch (e: CancellationException) {
                if (generation == openGeneration) _openProgress.value = null
                throw e
            } catch (_: Exception) {
                if (generation == openGeneration) {
                    _openProgress.value = null
                    _openError.value = text(R.string.tls_capture_import_failed)
                }
            }
        }
    }

    private suspend fun openArtifactCapture(
        captureId: String,
        displayName: String? = null,
        openGenerationToken: Long = openGeneration
    ) {
        when (val resolution = resolveSavedCaptureOpen(captureArtifactRepository.legacyCaptureFile(captureId))) {
            is SavedCaptureOpenResolution.Open -> {
                val plan = resolution.plan
                val name = displayName ?: withContext(Dispatchers.IO) { captureDisplayNames.read(plan.analysisFile) }
                openPreparedFile(
                    PreparedCapture(plan.analysisFile, name ?: "$captureId.pcap", plan.byteLength),
                    plan,
                    openGenerationToken = openGenerationToken
                )
            }
            else -> error("CAPTURE_CONTEXT_MISSING")
        }
    }

    fun exportStatisticsCsv(table: String) {
        val statistics = _statisticsState.value.statistics ?: return
        statisticsExportJob?.cancel()
        statisticsExportJob = viewModelScope.launch {
            val owner = coroutineContext[Job]
            _exportState.value = ExportUiState(isExporting = true)
            try {
                val result = runCatching {
                    withContext(Dispatchers.IO) {
                        val file = createExportFile("$table-${System.currentTimeMillis()}.csv")
                        file.bufferedWriter().use { writer ->
                            if (table == "conversations") {
                                writer.appendLine("type,endpoint_a,port_a,endpoint_b,port_b,packets,bytes,start_time,duration,a_to_b,b_to_a")
                                statistics.conversations.forEach { row ->
                                    writer.appendLine(listOf(row.type, row.endpointA, row.portA, row.endpointB, row.portB, row.packets, row.bytes, row.startTime, row.duration, row.aToBPackets, row.bToAPackets).joinToString(",") { csvCell(it) })
                                }
                            } else {
                                writer.appendLine("type,address,port,packets,bytes,sent_packets,received_packets")
                                statistics.endpoints.forEach { row ->
                                    writer.appendLine(listOf(row.type, row.address, row.port, row.packets, row.bytes, row.sentPackets, row.receivedPackets).joinToString(",") { csvCell(it) })
                                }
                            }
                        }
                        ExportResult(file.absolutePath, file.name, "text/csv")
                    }
                }
                result.exceptionOrNull()?.let { if (it is CancellationException) throw it }
                if (statisticsExportJob === owner) {
                    _exportState.value = result.fold(
                        onSuccess = { ExportUiState(message = text(R.string.export_csv_complete), shareResult = it) },
                        onFailure = { ExportUiState(error = it.message ?: text(R.string.error_export_csv)) }
                    )
                }
            } finally {
                if (statisticsExportJob === owner) statisticsExportJob = null
            }
        }
    }

    fun exportDiagnosticReportForShare() {
        exportEvidencePackageForShare(EvidenceExportMode.MetadataOnly)
    }

    fun exportEvidencePackageForShare(
        mode: EvidenceExportMode,
        scope: EvidenceExportScope = EvidenceExportScope.CurrentView
    ) {
        exportEvidencePackageForShare(mode, scope, agentExport = null)
    }

    /** Export a reviewed Agent report only when it still belongs to this capture. */
    fun exportAgentReportForShare(
        report: AgentReport,
        runRecord: AgentRunRecord?,
        mode: EvidenceExportMode = EvidenceExportMode.Redacted
    ) {
        val error = validateAgentReport(report)
        if (error != null) {
            _exportState.value = ExportUiState(error = error.userMessage)
            return
        }
        exportEvidencePackageForShare(
            mode = mode,
            scope = EvidenceExportScope.CurrentView,
            agentExport = AgentReportExporter().export(report, runRecord, mode)
        )
    }

    private fun exportEvidencePackageForShare(
        mode: EvidenceExportMode,
        scope: EvidenceExportScope,
        agentExport: AgentReportExport?
    ) {
        val info = _currentFile.value ?: return
        val plan = EvidenceExportPlanner.planFor(mode, scope)
        evidenceExportJob?.cancel()
        evidenceExportJob = viewModelScope.launch {
            val owner = coroutineContext[Job]
            beginAnalysisJob(currentScope(), text(R.string.job_building_evidence), _displayFilterUiState.value.visibleCount.toLong())
            _exportState.value = ExportUiState(isExporting = true)
            try {
                val result = runCatching {
                withContext(Dispatchers.IO) {
                    val workspace = _workspace.value
                    // Fail closed before any work: the evidence-frame scope
                    // re-checks the compile decision even though the dialog
                    // already greys it out. The UI is not a trust boundary, so a
                    // stale selection must be refused here — never silently
                    // downgraded to the current view.
                    val evidenceCompile: EvidenceFrameFilter.CompileResult.Compiled? =
                        if (plan.applyEvidenceTemporaryFilter) {
                            val compiled = EvidenceFrameFilter.compileOrNull(
                                workspace?.evidenceFrames.orEmpty()
                            )
                            val availability = EvidenceExportScopePolicy.evaluate(
                                EvidenceExportScope.EvidenceFrames,
                                compiled
                            )
                            if (!availability.available) {
                                throw IllegalStateException(
                                    evidenceScopeUnavailableText(availability)
                                )
                            }
                            // `available` is true exactly for Compiled, guaranteed
                            // by EvidenceExportScopePolicy.
                            compiled as EvidenceFrameFilter.CompileResult.Compiled
                        } else {
                            null
                        }
                    // Export reads the live native session.  The UI summaries are
                    // lazy and may still be empty when the user exports right
                    // after opening a capture, which previously produced 0/N.
                    val statistics = repository.buildCaptureStatistics()
                    val expert = repository.getExpertInfoSummary()
                    val diagnosticJson = agentDiagnostics?.exportRedacted()
                    val fingerprint = workspace?.fileFingerprint
                        ?: workspaceStore.fingerprint(File(info.localPath))
                    val redactor = if (mode == EvidenceExportMode.Original) null else MetadataRedactor(fingerprint)
                    val generatedAt = System.currentTimeMillis()
                    val report = JSONObject()
                        .put("schemaVersion", 1)
                        .put("exportMode", mode.name)
                        .put("generatedBy", "LayerAnalyzer ${appVersion()}")
                        .put("generatedAtMillis", generatedAt)
                        .put("inputSha256", fingerprint)
                        .put("displayName", info.displayName)
                        .put("fileType", info.fileType)
                        .put("inputBytes", info.sizeBytes)
                        .put("frameCount", info.frameCount)
                        .put("scope", currentScope().name)
                        .put("displayFilter", when (mode) {
                            EvidenceExportMode.Original -> _displayFilterUiState.value.appliedExpression
                            EvidenceExportMode.Redacted -> redactor?.redact(_displayFilterUiState.value.appliedExpression).orEmpty()
                            EvidenceExportMode.MetadataOnly -> JSONObject.NULL
                        })
                        .put("analyzedPackets", statistics.packetCount)
                        .put("analyzedBytes", statistics.byteCount)
                        .put("capturedBytes", statistics.capturedByteCount)
                        .put("truncatedPacketCount", statistics.truncatedPacketCount)
                        .put("originalLengthBytes", statistics.byteCount)
                        .put("capturedLengthBytes", statistics.capturedByteCount)
                        .put("captureFormat", info.fileType)
                        .put("encapsulation", info.encapsulation)
                        .put("startTime", statistics.startTime)
                        .put("endTime", statistics.endTime)
                        .put("expertErrors", expert.errorPackets)
                        .put("expertWarnings", expert.warningPackets)
                        .put("expertReturned", expert.items.size)
                        .put("expertTotal", expert.totalItems)
                        .put("expertTruncated", expert.truncated)
                        .put("healthMetrics", JSONObject()
                            .put("dns", JSONObject().put("queries", statistics.dnsQueries).put("responses", statistics.dnsResponses).put("failures", statistics.dnsFailureTotal).put("averageResponseMs", statistics.dnsAverageResponseMs))
                            .put("tcp", JSONObject().put("syn", statistics.tcpSyn).put("synAck", statistics.tcpSynAck).put("retransmissions", statistics.tcpRetransmissions).put("duplicateAcks", statistics.tcpDuplicateAcks).put("resets", statistics.tcpResets).put("zeroWindows", statistics.tcpZeroWindows).put("averageRttMs", statistics.tcpAverageRttMs))
                            .put("tls", JSONObject().put("alerts", statistics.tlsAlertTotal).put("versions", JSONObject(statistics.tlsVersions)).put("sniCount", statistics.tlsSni.size))
                            .put("http", JSONObject().put("errors", statistics.httpErrorTotal).put("statusCodes", JSONObject(statistics.httpStatusCodes)).put("hostCount", statistics.httpHosts.size)))
                        .put("evidenceFrames", JSONArray(workspace?.evidenceFrames?.sorted().orEmpty()))
                        .put("notes", when (mode) {
                            EvidenceExportMode.MetadataOnly -> JSONArray().apply {
                                workspace?.notes.orEmpty().forEach { note -> put(JSONObject().put("frameNumber", note.frameNumber)) }
                            }
                            else -> JSONArray().apply {
                                workspace?.notes.orEmpty().forEach { note ->
                                    put(JSONObject().put("frameNumber", note.frameNumber).put("text", redactor?.redact(note.text) ?: note.text).put("updatedAtMillis", note.updatedAtMillis))
                                }
                            }
                        })
                        .put("payloadIncluded", mode == EvidenceExportMode.Original)
                        .put("redactionMappingPersisted", false)
                    // Provenance for the evidence loop (EVL-EXPORT-03): which
                    // scope was requested, the filter that actually applied, the
                    // de-duplicated evidence count, per-frame origin, and whether
                    // the attached capture is the evidence set only. Built by a
                    // pure, JVM-testable helper — this call is only wiring.
                    EvidenceExportManifestFields.applyTo(
                        manifest = report,
                        scope = scope,
                        plan = plan,
                        evidenceFilter = evidenceCompile?.filter,
                        items = workspace?.evidenceItems.orEmpty(),
                        notes = workspace?.notes.orEmpty(),
                        mode = mode,
                        redactor = redactor
                    )
                    val frames = JSONArray()
                    // One element per evidence frame, ascending by frame number,
                    // each carrying the same provenance object the manifest uses
                    // (EVL-EXPORT-04): its origin, finding id and — unless the
                    // mode forbids note text — its note. Frames stay
                    // de-duplicated by frame number, and a frame whose protocol
                    // tree cannot be read is still skipped, as it always was.
                    val notesByFrame = workspace?.notes.orEmpty()
                        .associateBy { note -> note.frameNumber }
                    workspace?.evidenceItems.orEmpty()
                        .sortedBy { item -> item.frameNumber }
                        .distinctBy { item -> item.frameNumber }
                        .forEach { item ->
                            repository.getPacketDetails(item.frameNumber)?.let { root ->
                                val node = protocolNodeJson(item.frameNumber, root, mode, redactor)
                                node.put(
                                    "provenance",
                                    EvidenceExportManifestFields.provenanceObject(
                                        item = item,
                                        note = notesByFrame[item.frameNumber],
                                        mode = mode,
                                        redactor = redactor
                                    )
                                )
                                frames.put(node)
                            }
                        }
                    val baseName = "evidence-${System.currentTimeMillis()}"
                    val markdown = buildString {
                        appendLine("# LayerAnalyzer 快速诊断报告")
                        appendLine()
                        appendLine("- 导出模式：${mode.name}")
                        appendLine("- 版本：${appVersion()}")
                        appendLine("- 输入 SHA-256：`$fingerprint`")
                        appendLine("- 文件：${info.displayName} (${info.fileType}, ${info.sizeBytes} bytes)")
                        val appliedFilter = _displayFilterUiState.value.appliedExpression
                        appendLine("- 作用域：${currentScope().name}${if (appliedFilter.isBlank() || mode == EvidenceExportMode.MetadataOnly) "" else " (`${redactor?.redact(appliedFilter) ?: appliedFilter}`)"}")
                        appendLine("- 帧：${statistics.packetCount}/${info.frameCount}")
                        appendLine("- 长度：orig ${statistics.byteCount} bytes / cap ${statistics.capturedByteCount} bytes；截断帧 ${statistics.truncatedPacketCount}")
                        appendLine("- 捕获格式：${info.fileType}；链路封装：${info.encapsulation}")
                        appendLine("- Expert：${expert.errorPackets} errors, ${expert.warningPackets} warnings (${expert.items.size}/${expert.totalItems}${if (expert.truncated) ", truncated" else ""})")
                        appendLine()
                        appendLine("## 证据帧")
                        appendLine(
                            EvidenceExportReportSections.evidenceFramesTable(
                                items = workspace?.evidenceItems.orEmpty(),
                                notes = workspace?.notes.orEmpty(),
                                findings = workspace?.agentFindings.orEmpty(),
                                mode = mode,
                                redactor = redactor
                            )
                        )
                        appendLine()
                        appendLine("## 备注")
                        workspace?.notes.orEmpty().forEach { note ->
                            appendLine(if (mode == EvidenceExportMode.MetadataOnly) "- Frame ${note.frameNumber}" else "- Frame ${note.frameNumber}: ${redactor?.redact(note.text) ?: note.text}")
                        }
                    }
                    var capture: File? = null
                    if (evidenceCompile != null) {
                        // The evidence frames are selected by the compiler, so
                        // the pcap must be produced while that filter is applied.
                        // It goes through the one lease protocol, which restores
                        // the user's view afterwards — no second restore path.
                        // The frame count is re-checked under the lease: a
                        // mismatch means the capture is not the evidence set and
                        // must not be exported.
                        val lease = sessionCoordinator.withTemporaryFilter(evidenceCompile.filter) {
                            if (plan.attachCapture) {
                                val file = createExportFile("$baseName.pcap")
                                capture = file
                                repository.exportFilteredCapture(file)
                            }
                            EvidenceFrameCountGuard.verify(
                                expected = evidenceCompile.frameCount,
                                actual = repository.getVisibleFrameCount()
                            )
                        }
                        when (lease) {
                            is AgentAnalysisResult.Success -> {
                                val verification = lease.value
                                if (verification is EvidenceFrameCountVerification.Mismatch) {
                                    capture?.delete()
                                    throw IllegalStateException(
                                        text(
                                            R.string.evidence_scope_frames_count_mismatch,
                                            verification.expected,
                                            verification.actual
                                        )
                                    )
                                }
                            }

                            is AgentAnalysisResult.Failure -> {
                                // The evidence filter never took hold, or the
                                // user's view could not be restored. Fail closed:
                                // no capture is exported.
                                capture?.delete()
                                throw IllegalStateException(lease.error.userMessage)
                            }
                        }
                    } else if (plan.attachCapture) {
                        capture = createExportFile("$baseName.pcap").also { repository.exportFilteredCapture(it) }
                    }
                    val packageFile = createExportFile("$baseName.zip")
                    val additionalEntries = buildMap {
                        putAll(agentExport?.entries.orEmpty())
                        diagnosticJson?.takeIf { it.isNotBlank() }?.let {
                            put("agent-diagnostics.json", it)
                        }
                    }
                    EvidencePackageWriter().write(
                        output = packageFile,
                        manifestJson = report.toString(2),
                        reportMarkdown = markdown,
                        framesJson = frames.toString(2),
                        captureFile = capture,
                        additionalEntries = additionalEntries
                    )
                    capture?.delete()
                    ExportResult(packageFile.absolutePath, packageFile.name, "application/zip")
                }
            }
            result.exceptionOrNull()?.let { if (it is CancellationException) throw it }
            if (evidenceExportJob === owner) {
                _exportState.value = result.fold(
                    onSuccess = { generated ->
                        _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Completed, message = text(R.string.job_evidence_ready))
                        val destination = pendingEvidenceDestination.also { pendingEvidenceDestination = null }
                        if (destination == null) {
                            ExportUiState(message = text(R.string.evidence_package_complete, mode.name), shareResult = generated)
                        } else {
                            val copyResult = runCatching {
                                withContext(Dispatchers.IO) {
                                    appContext.contentResolver.openOutputStream(destination, "w")?.use { output ->
                                        File(generated.filePath).inputStream().use { input -> input.copyTo(output) }
                                    } ?: throw IllegalStateException(text(R.string.error_write_destination))
                                }
                            }
                            copyResult.exceptionOrNull()?.let { if (it is CancellationException) throw it }
                            copyResult.fold(
                                onSuccess = { ExportUiState(message = "证据包已保存到所选位置。") },
                                onFailure = { ExportUiState(error = it.message ?: text(R.string.error_save_evidence)) }
                            )
                        }
                    },
                    onFailure = { _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Failed, errorCode = "EVIDENCE_EXPORT_FAILED", message = it.message); ExportUiState(error = it.message ?: text(R.string.error_generate_evidence)) }
                )
            }
            } finally {
                if (evidenceExportJob === owner) evidenceExportJob = null
            }
        }
    }

    /**
     * Execution-side fail-closed message for an evidence-frame scope the policy
     * refused. Mirrors the dialog's localisation in PacketListScreen, but returns
     * a plain string because the ViewModel is not a Composable. Called only when
     * [EvidenceExportScopePolicy.ScopeAvailability.available] is `false`, so the
     * `null` reason code is structurally unreachable.
     */
    private fun evidenceScopeUnavailableText(
        availability: EvidenceExportScopePolicy.ScopeAvailability
    ): String = when (availability.reasonCode) {
        EvidenceExportScopePolicy.ReasonCode.NoEvidenceFrames ->
            text(R.string.evidence_scope_frames_empty)

        EvidenceExportScopePolicy.ReasonCode.FilterRejected -> {
            val actual = availability.actual
            val limit = availability.limit
            if (actual != null && limit != null) {
                text(R.string.evidence_scope_frames_rejected_limit, actual, limit)
            } else {
                text(R.string.evidence_scope_frames_rejected_invalid)
            }
        }

        null -> text(R.string.evidence_scope_frames_rejected_invalid)
    }

    fun saveEvidencePackage(
        uri: Uri,
        mode: EvidenceExportMode,
        scope: EvidenceExportScope = EvidenceExportScope.CurrentView
    ) {
        pendingEvidenceDestination = uri
        exportEvidencePackageForShare(mode, scope)
    }

    private fun protocolNodeJson(
        frameNumber: Long,
        node: com.example.layanalyzer.model.ProtocolNode,
        mode: EvidenceExportMode,
        redactor: MetadataRedactor?
    ): JSONObject {
        val metadataOnly = mode == EvidenceExportMode.MetadataOnly
        val label = if (metadataOnly) node.filter ?: node.label.substringBefore(':') else redactor?.redact(node.label) ?: node.label
        val value = if (metadataOnly) JSONObject.NULL else node.value?.let { redactor?.redact(it) ?: it } ?: JSONObject.NULL
        return JSONObject()
            .put("frameNumber", frameNumber)
            .put("label", label)
            .put("value", value)
            .put("filter", node.filter ?: JSONObject.NULL)
            .put("start", node.start)
            .put("length", node.length)
            .put("severity", node.severity)
            .put("children", JSONArray().apply {
                node.children.forEach { child -> put(protocolNodeJson(frameNumber, child, mode, redactor)) }
            })
    }

    fun toggleWorkspaceBookmark(frameNumber: Long) {
        val current = _workspace.value ?: return
        val next = current.bookmarks.toMutableSet().apply { if (!add(frameNumber)) remove(frameNumber) }
        updateWorkspace(current.copy(bookmarks = next))
    }

    private suspend fun exportUserFilteredCapture(output: File, info: FileSessionInfo) {
        if (info.cellularTimeline) {
            val job = currentCoroutineContext()
            repository.exportFilteredTimeline(output, info) { job.ensureActive() }
        } else {
            check(repository.currentFile() === info) { text(R.string.error_export_filtered_capture) }
            repository.exportFilteredCapture(output)
        }
    }

    fun saveFilteredCapture(uri: Uri) {
        val info = _currentFile.value ?: return
        captureExportJob?.cancel()
        captureExportUsesNative = true
        captureExportJob = viewModelScope.launch {
            val owner = coroutineContext[Job]
            _exportState.value = ExportUiState(isExporting = true, canCancelCaptureExport = true)
            try {
                val result = runCatching {
                    withContext(Dispatchers.IO) {
                        val extension = if (info.cellularTimeline) "pcapng" else "pcap"
                        val temporary = createExportFile(".${UUID.randomUUID()}.$extension")
                        try {
                            exportUserFilteredCapture(temporary, info)
                            appContext.contentResolver.openOutputStream(uri, "w")?.use { output ->
                                temporary.inputStream().use { input ->
                                    val buffer = ByteArray(65536)
                                    while (true) {
                                        ensureActive()
                                        val count = input.read(buffer)
                                        if (count < 0) break
                                        output.write(buffer, 0, count)
                                    }
                                }
                            } ?: throw IllegalStateException(text(R.string.error_write_destination))
                        } catch (failure: Exception) {
                            if (info.cellularTimeline) withContext(kotlinx.coroutines.NonCancellable) {
                                runCatching { DocumentsContract.deleteDocument(appContext.contentResolver, uri) }
                            }
                            throw failure
                        } finally {
                            temporary.delete()
                        }
                    }
                    ExportUiState(message = text(R.string.export_saved_location, info.displayName))
                }
                result.exceptionOrNull()?.let { if (it is CancellationException) throw it }
                if (captureExportJob === owner) {
                    _exportState.value = result.getOrElse {
                        ExportUiState(error = it.message ?: text(R.string.error_save_filtered_capture))
                    }
                }
            } finally {
                if (captureExportJob === owner) captureExportJob = null
            }
        }
    }

    fun clearExportState() {
        _exportState.value = ExportUiState()
    }

    /** The saved capture settings, used to seed the settings screen's draft. */
    fun loadLiveCaptureSettings(): LiveCaptureSettings = captureSettingsStore.load()

    /**
     * Starts a capture with one frozen configuration (TLS-304), after an explicit
     * start-condition check (TLS-315 step 1, design §10.3).
     *
     * The check runs *before* the service is asked to run and, for an enabled TLS
     * configuration, reads the CA state off the main thread. A refusal publishes a
     * fixed [TlsStartBlockReason] the settings screen renders and returns without
     * touching the service, so no "running" state — and no capture that mints a root
     * no application has been asked to trust — is ever published on failure (C03 7,
     * acceptance 2). A TLS-disabled configuration short-circuits to ready: turning the
     * feature off changes nothing about the existing flow and adds no CA gate (C03 1).
     *
     * A live capture is never reconfigured (step 4): the request is refused while one
     * runs, because the mode belongs to the run that started with it and an intercepted
     * TLS connection cannot migrate back to end-to-end.
     */
    fun startLiveCapture(settings: LiveCaptureSettings) {
        if (!TlsModeChangePolicy.acceptsNewRun(LiveCaptureStore.state.value.isCapturing)) return
        startCaptureJob?.cancel()
        startCaptureJob = viewModelScope.launch {
            val readiness = tlsStartReadiness(settings)
            if (readiness is TlsStartReadiness.Blocked) {
                _tlsStartBlock.value = readiness.reason
                return@launch
            }
            // The gate is the decision; freezing is the belt to its braces and is the
            // only value that ever reaches the service (settings screen also blocks Start).
            val frozen = TlsInterceptionPolicy.frozenForCapture(settings)
            if (frozen == null) {
                _tlsStartBlock.value = TlsStartBlockReason.CONFIGURATION_INVALID
                return@launch
            }
            _tlsStartBlock.value = null
            captureSettingsStore.save(frozen)
            val intent = Intent(appContext, LiveCaptureVpnService::class.java).apply {
                putExtra(LiveCaptureVpnService.EXTRA_EXCLUDE_SELF, frozen.excludeSelf)
                putExtra(LiveCaptureVpnService.EXTRA_CAPTURE_IPV6, frozen.captureIpv6)
                putExtra(LiveCaptureVpnService.EXTRA_MAX_DURATION_MINUTES, frozen.maxDurationMinutes)
                putExtra(LiveCaptureVpnService.EXTRA_MAX_SIZE_MEGABYTES, frozen.maxSizeMegabytes)
                putExtra(LiveCaptureVpnService.EXTRA_SEGMENT_SIZE_MEGABYTES, frozen.segmentSizeMegabytes)
                putExtra(LiveCaptureVpnService.EXTRA_RING_SEGMENTS, frozen.ringSegments)
                putStringArrayListExtra(
                    LiveCaptureVpnService.EXTRA_ALLOWED_APPLICATIONS,
                    ArrayList(frozen.allowedApplications)
                )
                // The frozen TLS block. Disabled settings are written out too, so the
                // service's decode is the single gate and "enabled" is never inferred.
                // Only settings go on the Intent: no private key, no CA material and no
                // token ever does — the service resolves those from local assets
                // (step 2, C05/C08).
                putExtra(LiveCaptureVpnService.EXTRA_TLS_SETTINGS, TlsCaptureSettingsJson.encode(frozen.tls))
            }
            try {
                ContextCompat.startForegroundService(appContext, intent)
            } catch (error: IllegalStateException) {
                LiveCaptureStore.fail(error.message ?: text(R.string.error_capture_notification))
                return@launch
            } catch (error: SecurityException) {
                LiveCaptureStore.fail(error.message ?: text(R.string.error_capture_notification))
                return@launch
            }
        }
    }

    /**
     * The pure start-condition decision of [TlsStartGate], fed with this device's facts.
     * The CA read is filesystem/Keystore work, so it runs on IO; a failed stat is treated
     * as "not a storage problem" rather than as a refusal.
     */
    private suspend fun tlsStartReadiness(settings: LiveCaptureSettings): TlsStartReadiness {
        if (!settings.tls.enabled) return TlsStartReadiness.Ready
        val caState = withContext(Dispatchers.IO) { tlsCaManager.status().state }
        return TlsStartGate.evaluate(
            tls = settings.tls,
            configurationValid = TlsInterceptionPolicy.canStart(settings),
            facts = TlsStartFacts(
                featureBuilt = BuildConfig.TLS_ENABLED,
                caState = caState,
                freeBytes = freeSpaceOnCaptureVolume()
            )
        )
    }

    private fun freeSpaceOnCaptureVolume(): Long =
        runCatching { captureVolumeFreeBytes?.invoke() ?: StatFs(appContext.filesDir.absolutePath).availableBytes }
            .getOrDefault(Long.MAX_VALUE)

    fun stopLiveCapture() {
        // A stop can arrive while the CA readiness read is still on IO. Cancel
        // that pending request before it can publish a Start after this Stop.
        startCaptureJob?.cancel()
        startCaptureJob = null
        val intent = Intent(appContext, LiveCaptureVpnService::class.java).setAction(LiveCaptureVpnService.ACTION_STOP)
        appContext.startService(intent)
    }

    /**
     * Opens the saved live capture as the whole capture it is (TLS-310, design §8.5).
     *
     * It no longer opens the first `outputPath` segment alone: it resolves the capture's
     * `captureId`, merges every manifest segment into one read-only analysis file, and
     * loads the capture's retained secrets through the coordinator transaction inside the
     * same open. A legacy single-file capture with no manifest still opens exactly as
     * before (and never resolves a keylog — C08).
     */
    fun openSavedLiveCapture() {
        if (LiveCaptureStore.state.value.isCapturing) {
            val source = com.example.layanalyzer.capture.LiveReadSnapshot.active.get() ?: return
            val generation = ++openGeneration
            openJob?.cancel()
            prepareForFileSwitch()
            openJob = viewModelScope.launch {
                _openProgress.value = OpenProgress(text(R.string.live_snapshot))
                try {
                    closeJob?.join()
                    val temp = File.createTempFile("live-", ".pcapng", appContext.noBackupFilesDir)
                    try {
                        withContext(Dispatchers.IO) {
                            val job = coroutineContext
                            source.copyTo(temp) {
                                job.ensureActive()
                                if (generation != openGeneration ||
                                    com.example.layanalyzer.capture.LiveReadSnapshot.active.get() !== source)
                                    throw CancellationException()
                            }
                        }
                        openPreparedFile(PreparedCapture(temp, text(R.string.live_snapshot), temp.length()),
                            openGenerationToken = generation, ephemeral = true)
                    } finally {
                        // wiretap holds the immutable file descriptor for the session.
                        temp.delete()
                    }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    if (generation == openGeneration) _openError.value = text(R.string.tls_capture_export_failed)
                } finally {
                    if (generation == openGeneration) _openProgress.value = null
                }
            }
            return
        }
        val path = LiveCaptureStore.state.value.outputPath ?: return
        val savedCapture = File(path)
        if (!savedCapture.exists()) {
            _openError.value = text(R.string.error_saved_capture_missing)
            return
        }
        val generation = ++openGeneration
        openJob?.cancel()
        prepareForFileSwitch()
        openJob = viewModelScope.launch {
            _openError.value = null
            _savedCaptureOpenInfo.value = null
            _openProgress.value = OpenProgress(text(R.string.progress_opening_file, savedCapture.name))
            try {
                closeJob?.join()
                when (val resolution = resolveSavedCaptureOpen(savedCapture)) {
                    is SavedCaptureOpenResolution.DirectOpen ->
                        openPreparedFile(
                            PreparedCapture(
                                file = savedCapture,
                                displayName = savedCapture.name,
                                sizeBytes = savedCapture.length()
                            ),
                            openGenerationToken = generation
                        )
                    is SavedCaptureOpenResolution.Unavailable -> {
                        if (generation == openGeneration) {
                            _openProgress.value = null
                            _openError.value = text(openFailureMessage(resolution.failure))
                        }
                    }
                    is SavedCaptureOpenResolution.Open -> {
                        val plan = resolution.plan
                        openPreparedFile(
                            PreparedCapture(
                                file = plan.analysisFile,
                                displayName = savedCapture.name,
                                sizeBytes = plan.byteLength
                            ),
                            plan,
                            openGenerationToken = generation
                        )
                    }
                    SavedCaptureOpenResolution.None -> if (generation == openGeneration) _openProgress.value = null
                }
            } catch (e: CancellationException) {
                if (generation == openGeneration) _openProgress.value = null
                throw e
            } catch (e: Exception) {
                if (generation == openGeneration) {
                    _openProgress.value = null
                    _openError.value = e.message ?: text(R.string.error_open_live_capture)
                }
            }
        }
    }

    /** The outcome of resolving a saved capture's assets, before anything is opened. */
    private sealed interface SavedCaptureOpenResolution {
        /** The file is not a manifest capture; open it the classic way. */
        data object DirectOpen : SavedCaptureOpenResolution

        data class Open(val plan: CaptureOpenPlan.Open) : SavedCaptureOpenResolution

        data class Unavailable(val failure: CaptureOpenFailure) : SavedCaptureOpenResolution

        /** The user cancelled the merge; nothing was published. */
        data object None : SavedCaptureOpenResolution
    }

    /**
     * Resolves the capture's manifest, merged file and retained secrets, then derives the
     * open plan. Blocking file I/O, so it runs off the main thread. The disk-full case
     * degrades to a single segment with an explicit incomplete context, exactly as §8.5
     * requires; the original PCAP and every segment are never modified.
     */
    private suspend fun resolveSavedCaptureOpen(savedCapture: File): SavedCaptureOpenResolution =
        withContext(Dispatchers.IO) {
            // Retain THIS operation's cancellation state even after cancelOpen clears
            // openJob or another open replaces it.
            val opening = currentCoroutineContext()
            val captureId = CaptureOpenPlanner.captureIdFor(savedCapture)
                ?: return@withContext SavedCaptureOpenResolution.DirectOpen
            // Close before regenerating merged-analysis.pcap. Transient-key teardown
            // must never delete the newly merged file of a subsequent open.
            repository.closeFile()
            _currentFile.value = null
            val manifest = (captureArtifactRepository.read(captureId) as? CaptureArtifactState.Present)?.manifest
            val source = try {
                captureArtifactRepository.openForAnalysis(captureId, isCancelled = { !opening.isActive })
            } catch (error: TlsAssetException) {
                return@withContext diskFullFallback(captureId, manifest, error) { !opening.isActive }
            } catch (_: Exception) {
                return@withContext SavedCaptureOpenResolution.Unavailable(CaptureOpenFailure.IO_ERROR)
            }
            when (source) {
                is CaptureAnalysisSource.Cancelled -> SavedCaptureOpenResolution.None
                else -> {
                    val secrets = resolveOpenSecrets(captureId, manifest, source)
                    when (val plan = CaptureOpenPlanner.plan(captureId, source, secrets, manifest)) {
                        is CaptureOpenPlan.Open -> SavedCaptureOpenResolution.Open(plan)
                        is CaptureOpenPlan.Unavailable -> SavedCaptureOpenResolution.Unavailable(plan.failure)
                        is CaptureOpenPlan.Cancelled -> SavedCaptureOpenResolution.None
                    }
                }
            }
        }

    /** The §8.5 no-space degradation: open one segment, marked explicitly incomplete. */
    private fun diskFullFallback(
        captureId: String,
        manifest: CaptureArtifactManifest?,
        error: TlsAssetException,
        isCancelled: () -> Boolean
    ): SavedCaptureOpenResolution {
        val failure = CaptureOpenPlanner.failureFor(error.code)
        if (failure != CaptureOpenFailure.NO_SPACE || manifest == null) {
            return SavedCaptureOpenResolution.Unavailable(failure)
        }
        val firstSegment = manifest.segments.firstOrNull()?.file
            ?: return SavedCaptureOpenResolution.Unavailable(CaptureOpenFailure.NO_SPACE)
        val single = try {
            captureArtifactRepository.openSingleSegmentForAnalysis(
                captureId,
                firstSegment,
                isCancelled = isCancelled
            )
        } catch (fallbackError: TlsAssetException) {
            return SavedCaptureOpenResolution.Unavailable(CaptureOpenPlanner.failureFor(fallbackError.code))
        } catch (_: Exception) {
            return SavedCaptureOpenResolution.Unavailable(CaptureOpenFailure.IO_ERROR)
        }
        if (single is CaptureAnalysisSource.Cancelled) return SavedCaptureOpenResolution.None
        val secrets = resolveOpenSecrets(captureId, manifest, single)
        return when (val plan = CaptureOpenPlanner.singleSegmentFallback(captureId, single, secrets, manifest)) {
            is CaptureOpenPlan.Open -> SavedCaptureOpenResolution.Open(plan)
            is CaptureOpenPlan.Unavailable -> SavedCaptureOpenResolution.Unavailable(plan.failure)
            is CaptureOpenPlan.Cancelled -> SavedCaptureOpenResolution.None
        }
    }

    /**
     * Resolves the capture's retained secrets strictly through the manifest and the
     * capture's own asset directory (C08). The decision itself is [CaptureOpenPlanner]'s;
     * this only supplies the store facts. No manifest, TLS off, or a manifest that names a
     * superseded asset resolves to [CaptureOpenSecrets.Absent] — never a guess.
     */
    private fun resolveOpenSecrets(
        captureId: String,
        manifest: CaptureArtifactManifest?,
        source: CaptureAnalysisSource
    ): CaptureOpenSecrets {
        val expected = manifest?.tls?.secretsAssetId
        if (manifest == null || !manifest.tls.enabled ||
            source !is CaptureAnalysisSource.Merged || expected == null
        ) {
            return CaptureOpenPlanner.resolveSecrets(manifest, source, expected, null)
        }
        return try {
            val current = tlsSecretStore.currentAsset(captureId)?.assetId
            CaptureOpenPlanner.resolveSecrets(manifest, source, expected, current)
        } catch (error: TlsAssetException) {
            CaptureOpenPlanner.resolveSecrets(manifest, source, expected, null, error.code)
        } catch (_: Exception) {
            CaptureOpenPlanner.resolveSecrets(manifest, source, expected, null, TlsAssetErrorCode.IO_ERROR)
        }
    }

    @StringRes
    private fun openFailureMessage(failure: CaptureOpenFailure): Int = when (failure) {
        CaptureOpenFailure.NOT_FOUND -> R.string.error_saved_capture_missing
        CaptureOpenFailure.CORRUPT -> R.string.error_saved_capture_corrupt
        CaptureOpenFailure.NO_SPACE -> R.string.error_saved_capture_no_space
        CaptureOpenFailure.IO_ERROR -> R.string.error_open_live_capture
    }

    fun clearLiveCaptureError() {
        LiveCaptureStore.clearError()
    }

    fun preparePacketContextActions(frameNumber: Long) {
        val expected = repository.currentAnalysisRevision()
        packetContextJob?.cancel()
        _packetContextActions.value = PacketContextActionsState(
            frameNumber = frameNumber,
            isLoading = true
        )
        packetContextJob = viewModelScope.launch {
            val result = runCatching {
                withContext(Dispatchers.IO) { repository.getPacketFollowFilters(frameNumber) }
            }
            if (result.exceptionOrNull() is CancellationException) return@launch
            if (!repository.isAnalysisCurrent(expected) || _packetContextActions.value.frameNumber != frameNumber) return@launch
            _packetContextActions.value = result.fold(
                onSuccess = { PacketContextActionsState(frameNumber = frameNumber, followFilters = it) },
                onFailure = {
                    PacketContextActionsState(
                        frameNumber = frameNumber,
                        error = it.message ?: text(R.string.error_inspect_packet)
                    )
                }
            )
            val filters = result.getOrNull() ?: return@launch
            if (filters.tcpStream == null) {
                _packetContextActions.value = _packetContextActions.value.copy(tlsFollow = PacketTlsFollowAction(
                    dissectionGeneration = expected.dissectionGeneration,
                    unavailableReason = TlsFollowUnavailableReason.NotTls
                ))
                return@launch
            }
            // Preserve immediate access to existing filters while checking the entire TLS connection.
            _packetContextActions.value = _packetContextActions.value.copy(tlsFollow = PacketTlsFollowAction(isLoading = true))
            val tls = runCatching {
                withContext(Dispatchers.IO) { repository.getPacketTlsFollowAction(frameNumber, expected) }
            }
            if (tls.exceptionOrNull() is CancellationException) return@launch
            if (!repository.isAnalysisCurrent(expected) || _packetContextActions.value.frameNumber != frameNumber) return@launch
            _packetContextActions.value = _packetContextActions.value.copy(tlsFollow = tls.getOrElse { error ->
                PacketTlsFollowAction(
                    dissectionGeneration = expected.dissectionGeneration,
                    errorCode = (error as? TlsFollowException)?.errorCode?.let(TlsErrorCode::fromWire)
                        ?: TlsErrorCode.IO_ERROR
                )
            })
        }
    }

    /**
     * TLS-308: load the dedicated TLS follow preview for [frameNumber] and show the viewer. Only the
     * bounded 1 MiB preview is read; the full stream is a separate streaming export. A changed
     * analysis, a stale coroutine or a quick frame switch never publishes an old body: the previous
     * viewer is cleared first, and a request generation plus the analysis revision are re-checked
     * before publishing.
     */
    fun openTlsFollow(frameNumber: Long) {
        val expected = repository.currentAnalysisRevision()
        val generation = ++tlsFollowGeneration
        tlsFollowJob?.cancel()
        _tlsFollowViewer.value = null
        _tlsFollowExportState.value = ExportUiState()
        tlsFollowJob = viewModelScope.launch {
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    repository.followTlsStream(frameNumber, expected, TLS_FOLLOW_PREVIEW_LIMIT)
                }
            }
            if (result.exceptionOrNull() is CancellationException) return@launch
            if (generation != tlsFollowGeneration || !repository.isAnalysisCurrent(expected)) return@launch
            result.fold(
                onSuccess = { preview -> _tlsFollowViewer.value = TlsFollowViewerState(frameNumber, preview) },
                onFailure = {
                    // Malformed or otherwise unusable responses are surfaced honestly; no body is shown.
                    _tlsFollowExportState.value = ExportUiState(error = text(R.string.error_tls_follow_open))
                }
            )
        }
    }

    fun closeTlsFollow() {
        tlsFollowJob?.cancel()
        tlsFollowExportJob?.cancel()
        tlsFollowExportJob = null
        _tlsFollowViewer.value = null
        _tlsFollowExportState.value = ExportUiState()
    }

    fun clearTlsFollowExportState() {
        _tlsFollowExportState.value = ExportUiState()
    }

    /**
     * TLS-308 bounded full-stream export. Holds the analysis read gate through [PacketRepository],
     * writes to an app-private file, and only keeps the file when the native report is a genuine
     * success with a digest. A cancelled or failed export deletes the partial file so a half file is
     * never shared as a completed export.
     */
    fun exportTlsFollowForShare() {
        val viewer = _tlsFollowViewer.value ?: return
        val expected = repository.currentAnalysisRevision()
        tlsFollowExportJob?.cancel()
        tlsFollowExportJob = viewModelScope.launch {
            val owner = coroutineContext[Job]
            _tlsFollowExportState.value = ExportUiState(isExporting = true)
            try {
                val exported = try {
                    withContext(Dispatchers.IO) {
                        repository.withCaptureExport(expected) {
                            val file = createExportFile(
                                TlsFollowUiState.defaultExportFileName(viewer.frameNumber, viewer.result.streamId)
                            )
                            try {
                                val report = repository.exportTlsFollowStream(viewer.frameNumber, expected, file.absolutePath)
                                when (val outcome = TlsFollowUiState.exportOutcome(report)) {
                                    is TlsFollowExportOutcome.Success -> ExportResult(
                                        filePath = file.absolutePath,
                                        displayName = file.name,
                                        mimeType = "application/octet-stream"
                                    ) to text(
                                        if (outcome.truncated) R.string.tls_follow_export_truncated
                                        else R.string.tls_follow_exported,
                                        outcome.byteLength
                                    )
                                    TlsFollowExportOutcome.Cancelled -> {
                                        file.delete()
                                        null
                                    }
                                    is TlsFollowExportOutcome.Failed -> {
                                        file.delete()
                                        throw TlsFollowException(outcome.errorCode.wireName)
                                    }
                                }
                            } catch (error: Throwable) {
                                file.delete()
                                throw error
                            }
                        }
                    }
                } catch (e: CancellationException) {
                    if (tlsFollowExportJob === owner && repository.isAnalysisCurrent(expected)) {
                        _tlsFollowExportState.value = ExportUiState(error = text(R.string.tls_follow_export_cancelled))
                    }
                    throw e
                } catch (e: Exception) {
                    if (tlsFollowExportJob === owner && repository.isAnalysisCurrent(expected)) {
                        _tlsFollowExportState.value = ExportUiState(error = text(R.string.error_tls_follow_export))
                    }
                    return@launch
                }
                if (tlsFollowExportJob !== owner || !repository.isAnalysisCurrent(expected)) return@launch
                _tlsFollowExportState.value = if (exported == null) {
                    ExportUiState(error = text(R.string.tls_follow_export_cancelled))
                } else {
                    ExportUiState(message = exported.second, shareResult = exported.first)
                }
            } finally {
                if (tlsFollowExportJob === owner) tlsFollowExportJob = null
            }
        }
    }

    /** Cancel an in-flight export: ask native to stop and delete the partial file. */
    fun cancelTlsFollowExport() {
        repository.cancelLongRunningOperations()
        tlsFollowExportJob?.cancel()
        if (repository.isAnalysisCurrent(repository.currentAnalysisRevision())) {
            _tlsFollowExportState.value = ExportUiState(error = text(R.string.tls_follow_export_cancelled))
        }
    }

    fun togglePacketHighlight(frameNumber: Long) {
        _highlightedFrames.value = _highlightedFrames.value.toMutableSet().apply {
            if (!add(frameNumber)) remove(frameNumber)
        }
    }

    fun setPacketHighlights(frames: Set<Long>, highlighted: Boolean) {
        _highlightedFrames.value = if (highlighted) {
            _highlightedFrames.value + frames
        } else {
            _highlightedFrames.value - frames
        }
    }

    fun loadHttpObjects() {
        if (_currentFile.value == null || _httpObjectsState.value.isLoading) return
        httpObjectsJob?.cancel()
        val generation = analysisGeneration
        val analysisRevision = repository.currentAnalysisRevision()
        httpObjectsJob = viewModelScope.launch {
            _httpObjectsState.value = _httpObjectsState.value.copy(isLoading = true, error = null)
            val result = runCatching {
                withContext(Dispatchers.IO) { repository.scanHttp() }
            }
            if (result.exceptionOrNull() is CancellationException) return@launch
            if ((generation != analysisGeneration || !repository.isAnalysisCurrent(analysisRevision))) return@launch
            _httpObjectsState.value = result.fold(
                onSuccess = { response ->
                    HttpObjectsState(
                        analyzed = true,
                        objects = response.objects,
                        error = response.error,
                        exchanges = response.exchanges,
                        webLimited = response.webLimited,
                        http2Present = response.http2Present,
                        http2Supported = response.http2Supported,
                        incomplete = response.incomplete
                    )
                },
                onFailure = {
                    HttpObjectsState(error = it.message ?: text(R.string.error_find_http_objects))
                }
            )
        }
    }

    fun exportHttpObjectForShare(entry: HttpObjectEntry) {
        val expected = repository.currentAnalysisRevision()
        httpObjectExportJob?.cancel()
        httpObjectExportJob = viewModelScope.launch {
            val owner = coroutineContext[Job]
            _exportState.value = ExportUiState(isExporting = true)
            try {
                val result = runCatching {
                    withContext(Dispatchers.IO) {
                        repository.withCaptureExport(expected) {
                            val payload = repository.getHttpObjectPayload(entry.id, expected)
                            check(payload.isNotEmpty() || entry.size == 0L) {
                                text(R.string.error_http_object_payload)
                            }
                            val displayName = sanitizeFileName(entry.filename)
                            val file = createExportFile("${System.currentTimeMillis()}-$displayName")
                            file.outputStream().use { it.write(payload) }
                            ExportResult(file.absolutePath, displayName, entry.contentType)
                        }
                    }
                }
                result.exceptionOrNull()?.let { if (it is CancellationException) throw it }
                if (httpObjectExportJob === owner) {
                    _exportState.value = result.fold(
                        onSuccess = { if (repository.isAnalysisCurrent(expected)) ExportUiState(message = text(R.string.http_object_exported), shareResult = it) else ExportUiState() },
                        onFailure = { ExportUiState(error = it.message ?: text(R.string.error_export_http_object)) }
                    )
                }
            } finally {
                if (httpObjectExportJob === owner) httpObjectExportJob = null
            }
        }
    }

    fun exportAllHttpObjectsForShare() {
        val expected = repository.currentAnalysisRevision()
        val objects = _httpObjectsState.value.objects
        if (objects.isEmpty()) return
        httpObjectExportJob?.cancel()
        httpObjectExportJob = viewModelScope.launch {
            val owner = coroutineContext[Job]
            _exportState.value = ExportUiState(isExporting = true)
            try {
                val result = runCatching {
                    withContext(Dispatchers.IO) {
                        repository.withCaptureExport(expected) {
                            val displayName = "http-objects-${System.currentTimeMillis()}.zip"
                            val file = createExportFile(displayName)
                            val usedNames = mutableSetOf<String>()
                            ZipOutputStream(file.outputStream()).use { zip ->
                                objects.forEach { entry ->
                                    val payload = repository.getHttpObjectPayload(entry.id, expected)
                                    check(payload.isNotEmpty() || entry.size == 0L) {
                                        text(R.string.error_http_object_payload)
                                    }
                                    val baseName = sanitizeFileName(entry.filename)
                                    var name = baseName
                                    var suffix = 2
                                    while (!usedNames.add(name)) {
                                        val extension = baseName.substringAfterLast('.', "")
                                        val stem = baseName.substringBeforeLast('.', baseName)
                                        name = if (extension.isBlank()) "$stem-$suffix" else "$stem-$suffix.$extension"
                                        suffix++
                                    }
                                    zip.putNextEntry(ZipEntry(name))
                                    zip.write(payload)
                                    zip.closeEntry()
                                }
                            }
                            ExportResult(file.absolutePath, displayName, "application/zip")
                        }
                    }
                }
                result.exceptionOrNull()?.let { if (it is CancellationException) throw it }
                if (httpObjectExportJob === owner) {
                    _exportState.value = result.fold(
                        onSuccess = { if (repository.isAnalysisCurrent(expected)) ExportUiState(message = text(R.string.http_objects_exported), shareResult = it) else ExportUiState() },
                        onFailure = { ExportUiState(error = it.message ?: text(R.string.error_export_http_objects)) }
                    )
                }
            } finally {
                if (httpObjectExportJob === owner) httpObjectExportJob = null
            }
        }
    }

    fun addDecodeAsRule(
        scope: DecodeAsScope,
        transport: DecodeAsTransport,
        source: String,
        destination: String,
        sourcePort: Int?,
        destinationPort: Int?,
        protocol: String
    ) {
        val rule = DecodeAsRule(
            id = UUID.randomUUID().toString(),
            scope = scope,
            transport = transport,
            source = source.trim(),
            destination = destination.trim(),
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            protocol = protocol.trim()
        )
        val conflicts = _decodeAsRules.value.any { existing ->
            existing.transport == rule.transport && existing.ports.any(rule.ports::contains)
        }
        if (conflicts) {
            _exportState.value = ExportUiState(
                error = text(R.string.error_decode_as_conflict)
            )
            return
        }
        val expectedSessionHandle = repository.currentSessionHandle()
        val expectedSession = sessionCoordinator.currentToken()
        val targetSessionGeneration = sessionGeneration
        decodeAsJob = viewModelScope.launch {
            decodeAsMutex.withLock {
                if (!isActive || targetSessionGeneration != sessionGeneration) return@withLock
                val lockedConflicts = _decodeAsRules.value.any { existing ->
                    existing.transport == rule.transport && existing.ports.any(rule.ports::contains)
                }
                if (lockedConflicts) {
                    _exportState.value = ExportUiState(
                        error = text(R.string.error_decode_as_conflict)
                    )
                    return@withLock
                }
                markAnalysisStale()
                val result = withContext(Dispatchers.IO) {
                    repository.applyDecodeAsRule(rule, expectedSessionHandle)
                }
                if (!isActive || targetSessionGeneration != sessionGeneration) return@withLock
                if (result.success) {
                    // A Decode As rule changes what the engine reports for the same
                    // frames, so every Agent tool result cached for this capture is
                    // now describing the previous dissection.
                    sessionCoordinator.bumpAnalysisConfigVersion()
                    val filterToReapply = _displayFilterUiState.value.appliedExpression
                    val refreshedFilter = withContext(Dispatchers.IO) {
                        sessionCoordinator.applyUserFilter(filterToReapply, expectedSession)
                    }
                    if (!isActive || targetSessionGeneration != sessionGeneration) return@withLock
                    _decodeAsRules.value = _decodeAsRules.value + rule
                    if (refreshedFilter.success) {
                        _filterResult.value = refreshedFilter
                    }
                    pagerGeneration.value += 1
            if (pendingOpenCellularRrc) {
                pendingOpenCellularRrc = false
                showCellularRrc()
            }
                } else {
                    _exportState.value = ExportUiState(error = result.error ?: text(R.string.error_apply_decode_as))
                }
            }
        }
    }

    fun removeDecodeAsRule(rule: DecodeAsRule) {
        val expectedSessionHandle = repository.currentSessionHandle()
        val expectedSession = sessionCoordinator.currentToken()
        val targetSessionGeneration = sessionGeneration
        decodeAsJob = viewModelScope.launch {
            decodeAsMutex.withLock {
                if (!isActive || targetSessionGeneration != sessionGeneration) return@withLock
                markAnalysisStale()
                withContext(Dispatchers.IO) {
                    repository.resetDecodeAsRule(rule, expectedSessionHandle)
                }
                if (!isActive || targetSessionGeneration != sessionGeneration) return@withLock
                sessionCoordinator.bumpAnalysisConfigVersion()
                val filterToReapply = _displayFilterUiState.value.appliedExpression
                val refreshedFilter = withContext(Dispatchers.IO) {
                    sessionCoordinator.applyUserFilter(filterToReapply, expectedSession)
                }
                if (!isActive || targetSessionGeneration != sessionGeneration) return@withLock
                _decodeAsRules.value = _decodeAsRules.value.filterNot { it.id == rule.id }
                if (refreshedFilter.success) {
                    _filterResult.value = refreshedFilter
                }
                pagerGeneration.value += 1
            if (pendingOpenCellularRrc) {
                pendingOpenCellularRrc = false
                showCellularRrc()
            }
            }
        }
    }

    fun refreshExpertSummary() {
        if (_currentFile.value == null) {
            _expertSummary.value = ExpertInfoSummary()
            return
        }
        if (!repository.usesScopedReads()) expertBanner = null // Legacy registration can fail before onStart.
        expertUseCase.refresh(Unit, onStart = {
            beginAnalysisJob(currentScope(), text(R.string.job_analyzing_expert), sessionCoordinator.state.value.visibleFrameCount.toLong())
            expertBanner = _analysisJob.value
            _expertSummary.value = _expertSummary.value.copy(isLoading = true, error = null)
        }) { result ->
            _expertSummary.value = result.fold(
                onSuccess = {
                    val next = it.copy(isLoading = false, analyzed = true, error = null)
                    updateReadBanner(expertBanner) { copy(phase = AnalysisJobPhase.Completed, processed = next.totalItems.toLong(), message = text(R.string.job_expert_ready)) }
                    _statisticsState.value.statistics?.let { statistics ->
                        val file = _currentFile.value
                        if (file != null) _healthSummary.value = CaptureHealthAnalyzer.summarize(file, statistics, next, currentScope(), healthCardLabels())
                    }
                    next
                },
                onFailure = {
                    _healthSummary.value = _healthSummary.value.copy(
                        isLoading = false,
                        error = it.message ?: text(R.string.error_build_expert)
                    )
                    val code = (it as? com.example.layanalyzer.data.ExpertFailure)?.code ?: "EXPERT_FAILED"
                    val phase = if (code == "CANCELLED") AnalysisJobPhase.Cancelled else AnalysisJobPhase.Failed
                    updateReadBanner(expertBanner) { copy(phase = phase, errorCode = code, message = it.message) }
                    _expertSummary.value.copy(
                        isLoading = false,
                        analyzed = false,
                        error = it.message ?: text(R.string.error_build_expert)
                    )
                }
            )
        }
    }

    fun cancelExpertSummary() {
        val legacy = !repository.usesScopedReads()
        if (legacy) analysisGeneration++
        expertUseCase.cancel()
        if (legacy) repository.cancelLongRunningOperations()
        _expertSummary.value = _expertSummary.value.copy(isLoading = false)
        updateReadBanner(expertBanner) { copy(phase = AnalysisJobPhase.Cancelled, message = text(R.string.job_cancelled)) }
    }

    internal fun showFlowGraph(request: FlowRequest) {
        _flowGraph.value = FlowGraphState(request, failed = true)
        flowGraphUseCase.refresh(request, onStart = { _flowGraph.value = FlowGraphState(request) }) { result ->
            _flowGraph.value = FlowGraphState(request, result.getOrNull(), result.isFailure)
        }
    }

    internal fun closeFlowGraph() {
        flowGraphUseCase.cancel()
        _flowGraph.value = null
    }

    internal fun showTcpStreamGraph(request: TcpGraphRequest) {
        if (_currentFile.value == null) return
        _tcpStreamGraph.value = TcpStreamGraphState(request, failed = true)
        tcpStreamGraphUseCase.refresh(
            request,
            onStart = { _tcpStreamGraph.value = TcpStreamGraphState(request) }
        ) { result ->
            _tcpStreamGraph.value = result.fold(
                onSuccess = { graph ->
                    TcpStreamGraphState(request = request, graph = graph)
                },
                onFailure = { error ->
                    TcpStreamGraphState(
                        request = request,
                        failed = true,
                        errorMessage = error.message
                    )
                }
            )
        }
    }

    internal fun closeTcpStreamGraph() {
        tcpStreamGraphUseCase.cancel()
        _tcpStreamGraph.value = null
    }

    fun refreshSrt() {
        if (_currentFile.value == null) {
            _srtState.value = SrtUiState()
            return
        }
        srtUseCase.refresh(
            Unit,
            onStart = { _srtState.value = _srtState.value.copy(isLoading = true, error = null) }
        ) { result ->
            _srtState.value = result.fold(
                onSuccess = { report -> SrtUiState(isLoading = false, report = report, error = null) },
                onFailure = { error ->
                    SrtUiState(
                        isLoading = false,
                        report = _srtState.value.report,
                        error = error.message ?: text(R.string.srt_load_error)
                    )
                }
            )
        }
    }

    fun cancelSrt() {
        srtUseCase.cancel()
        _srtState.value = _srtState.value.copy(isLoading = false)
    }

    fun showCellularRrc() {
        if (_currentFile.value == null) return
        _showCellularRrcScreen.value = true
        refreshCellularRrc()
    }

    fun refreshCellularRrc() {
        if (_currentFile.value == null) {
            _cellularRrcState.value = CellularRrcState()
            return
        }
        cellularRrcUseCase.refresh(
            Unit,
            onStart = {
                _cellularRrcState.value = _cellularRrcState.value.copy(
                    isLoading = true,
                    failed = false,
                    errorMessage = null
                )
            }
        ) { result ->
            _cellularRrcState.value = result.fold(
                onSuccess = { report ->
                    CellularRrcState(isLoading = false, report = report, failed = false, errorMessage = null)
                },
                onFailure = { error ->
                    CellularRrcState(
                        isLoading = false,
                        report = _cellularRrcState.value.report,
                        failed = true,
                        errorMessage = error.message
                    )
                }
            )
        }
    }

    fun closeCellularRrc() {
        cellularRrcUseCase.cancel()
        _showCellularRrcScreen.value = false
        _cellularRrcState.value = _cellularRrcState.value.copy(isLoading = false)
    }

    fun refreshStatistics() {
        if (_currentFile.value == null) {
            _statisticsState.value = StatisticsUiState(bucketSeconds = _statisticsState.value.bucketSeconds)
            return
        }
        val bucketSeconds = _statisticsState.value.bucketSeconds
        if (!repository.usesScopedReads()) statisticsBanner = null
        statisticsUseCase.refresh(bucketSeconds, onStart = {
            val scope = currentScope()
            val total = sessionCoordinator.state.value.visibleFrameCount.toLong()
            val message = text(R.string.job_building_statistics)
            beginAnalysisJob(scope, message, total)
            statisticsBanner = _analysisJob.value
            _statisticsState.value = _statisticsState.value.copy(
                isLoading = true, error = null,
                job = AnalysisJobState(phase = AnalysisJobPhase.Running, total = total, scope = scope, message = message)
            )
        }) { result ->
            _statisticsState.value = result.fold(
                onSuccess = {
                    val next = StatisticsUiState(statistics = it, bucketSeconds = bucketSeconds)
                    refreshHealthSummary(it)
                    updateReadBanner(statisticsBanner) { copy(phase = AnalysisJobPhase.Completed, processed = it.packetCount.toLong(), message = text(R.string.job_statistics_ready)) }
                    next.copy(job = _statisticsState.value.job.copy(phase = AnalysisJobPhase.Completed, processed = it.packetCount.toLong(), message = text(R.string.job_statistics_ready)))
                },
                onFailure = {
                    _healthSummary.value = _healthSummary.value.copy(
                        isLoading = false,
                        error = it.message ?: text(R.string.error_build_statistics)
                    )
                    val failure = it as? com.example.layanalyzer.data.StatisticsFailure
                    val code = failure?.code ?: "STATISTICS_FAILED"
                    val phase = if (code == "CANCELLED") AnalysisJobPhase.Cancelled else AnalysisJobPhase.Failed
                    updateReadBanner(statisticsBanner) { copy(phase = phase, errorCode = code, message = it.message) }
                    StatisticsUiState(error = it.message ?: text(R.string.error_build_statistics), bucketSeconds = bucketSeconds, job = AnalysisJobState(phase = phase, scope = currentScope(), errorCode = code, message = it.message))
                }
            )
        }
    }

    private fun refreshHealthSummary(statistics: com.example.layanalyzer.model.CaptureStatistics) {
        val file = _currentFile.value ?: return
        val expert = _expertSummary.value.takeIf { it.analyzed } ?: ExpertInfoSummary()
        _healthSummary.value = CaptureHealthAnalyzer.summarize(
            file, statistics, expert, currentScope(), healthCardLabels()
        )
    }

    /**
     * 体检卡片的界面文案，跟随当前界面语言。
     *
     * 与喂给模型的 [CaptureHealthAnalyzer.DEFAULT_LABELS] 分开：那份必须保持
     * 英文（模型输入），这份必须跟随用户所选语言，两者混用会让其中一边泄漏。
     */
    private fun healthCardLabels(): CaptureHealthAnalyzer.Labels = CaptureHealthAnalyzer.Labels(
        fileHealth = text(R.string.health_card_file),
        noDnsEvents = text(R.string.health_card_no_dns),
        noTlsEvents = text(R.string.health_card_no_tls),
        noHttpEvents = text(R.string.health_card_no_http),
        noExpertInfo = text(R.string.health_card_no_expert),
        tapToViewFrames = text(R.string.health_card_tap_frames)
    )

    private fun currentScope(): AnalysisScope = if (_displayFilterUiState.value.appliedExpression.isBlank()) AnalysisScope.CompleteFile else AnalysisScope.CurrentFilter

    private fun validateAgentReport(report: AgentReport): AgentError? {
        val currentFingerprint = sessionCoordinator.state.value.fileFingerprint
        if (currentFingerprint.isBlank() ||
            report.provenance.captureFingerprint.isBlank() ||
            report.provenance.captureFingerprint != currentFingerprint
        ) {
            return sessionChangedAgentError()
        }
        return null
    }

    private fun sessionChangedAgentError() = AgentError(
        code = AgentErrorCode.SESSION_CHANGED,
        userMessage = "The capture changed, so this Agent evidence is no longer available.",
        retryable = true
    )

    fun refreshDashboard() {
        if (_currentFile.value == null) return
        val needsStatistics = !_statisticsState.value.isLoading && _statisticsState.value.statistics == null
        val needsExpert = !_expertSummary.value.isLoading && !_expertSummary.value.analyzed
        if (!needsStatistics && !needsExpert) return
        _healthSummary.value = _healthSummary.value.copy(isLoading = true, error = null)
        if (needsStatistics) refreshStatistics()
        if (needsExpert) refreshExpertSummary()
    }

    fun applyScenarioStep(stepFilter: String) {
        addFilterHistory(stepFilter)
        applyDisplayFilter(stepFilter)
    }

    fun saveWorkspaceNote(frameNumber: Long, text: String) {
        val current = _workspace.value ?: return
        val notes = current.notes.filterNot { it.frameNumber == frameNumber } + WorkspaceNote(frameNumber, text.trim(), System.currentTimeMillis())
        updateWorkspace(current.copy(notes = notes.filter { it.text.isNotBlank() }.takeLast(100)))
    }

    fun toggleEvidence(frameNumber: Long) {
        val current = _workspace.value ?: return
        val next = WorkspaceEvidenceOps.toggle(
            items = current.evidenceItems,
            frameNumber = frameNumber,
            nowMillis = System.currentTimeMillis()
        )
        updateWorkspace(current.copy(evidenceItems = next))
    }

    /**
     * Drop a frame from the evidence set. The frame's note (if any) is left
     * untouched — notes are independent of evidence membership, so removing
     * evidence never silently discards a note.
     */
    fun removeEvidence(frameNumber: Long) {
        val current = _workspace.value ?: return
        updateWorkspace(
            current.copy(
                evidenceItems = WorkspaceEvidenceOps.remove(current.evidenceItems, frameNumber)
            )
        )
    }

    /**
     * Batch-remove the given evidence frames. Routes through [updateWorkspace] so
     * the workspace and its persisted copy stay consistent. An empty collection is
     * a deliberate no-op: it returns before touching the workspace, so it never
     * triggers a redundant persistence write. Notes, bookmarks, findings, and
     * filter history are left untouched — only [AnalysisWorkspace.evidenceItems]
     * changes.
     */
    fun removeEvidenceFrames(frameNumbers: Collection<Long>) {
        if (frameNumbers.isEmpty()) return
        val current = _workspace.value ?: return
        updateWorkspace(
            current.copy(
                evidenceItems = WorkspaceEvidenceOps.removeAll(current.evidenceItems, frameNumbers)
            )
        )
    }

    /**
     * Clear every evidence frame in the workspace (all groups, all selections).
     * Routes through [updateWorkspace] for persistence. When the evidence set is
     * already empty this is a no-op that does not write. Notes, bookmarks,
     * findings, and filter history are intentionally left untouched.
     */
    fun clearEvidence() {
        val current = _workspace.value ?: return
        if (current.evidenceItems.isEmpty()) return
        updateWorkspace(current.copy(evidenceItems = emptyList()))
    }

    /**
     * Re-check a model citation against the active capture before navigation or
     * workspace writes. A source call id must come from this validated report.
     */
    fun validateAgentEvidence(evidence: AgentEvidence, report: AgentReport): AgentError? {
        validateAgentReport(report)?.let { return it }
        if (evidence.sourceToolCallId.isBlank() || evidence.sourceToolCallId !in report.provenance.toolCallIds) {
            return AgentError(
                code = AgentErrorCode.INVALID_TOOL_ARGUMENTS,
                userMessage = "This evidence is not linked to a completed analysis step."
            )
        }
        evidence.frameNumber?.let { frame ->
            val frameCount = _currentFile.value?.frameCount ?: 0
            if (frame !in 1L..frameCount.toLong()) {
                return AgentError(
                    code = AgentErrorCode.INVALID_TOOL_ARGUMENTS,
                    userMessage = "This evidence frame is outside the current capture."
                )
            }
        }
        return null
    }

    /** Add a confirmed Agent frame without the toggle behavior used by manual evidence. */
    fun addAgentEvidence(evidence: AgentEvidence, report: AgentReport): Boolean {
        if (validateAgentEvidence(evidence, report) != null) return false
        val frame = evidence.frameNumber ?: return false
        val current = _workspace.value ?: return false
        if (current.evidenceItems.none { it.frameNumber == frame }) {
            updateWorkspace(
                current.copy(
                    evidenceItems = WorkspaceEvidenceOps.add(
                        items = current.evidenceItems,
                        frameNumber = frame,
                        source = EvidenceSource.Manual,
                        sourceFindingId = null,
                        nowMillis = System.currentTimeMillis()
                    )
                )
            )
        }
        return true
    }

    /** Save an explicitly selected Finding and its verified frame evidence. */
    fun saveAgentFinding(finding: AgentFinding, report: AgentReport): Boolean {
        if (validateAgentReport(report) != null || finding.evidence.isEmpty()) return false
        if (finding.evidence.any { validateAgentEvidence(it, report) != null }) return false
        val current = _workspace.value ?: return false
        val sourceId = finding.id.ifBlank { finding.evidence.first().sourceToolCallId }
        val evidenceFrames = finding.evidence.mapNotNull { it.frameNumber }.toSet()
        val saved = AgentSavedFinding(
            findingId = finding.id,
            title = finding.title,
            summary = finding.conclusion,
            sourceId = sourceId,
            sourceToolCallIds = finding.evidence.map { it.sourceToolCallId }.distinct(),
            evidenceFrames = evidenceFrames,
            savedAtMillis = System.currentTimeMillis()
        )
        val findings = (current.agentFindings.filterNot { it.sourceId == sourceId } + saved)
            .takeLast(MAX_SAVED_AGENT_FINDINGS)
        val newEvidenceItems = WorkspaceEvidenceOps.addAll(
            items = current.evidenceItems,
            frameNumbers = evidenceFrames,
            source = EvidenceSource.AgentFinding,
            sourceFindingId = sourceId,
            nowMillis = System.currentTimeMillis()
        )
        updateWorkspace(
            current.copy(
                evidenceItems = newEvidenceItems,
                agentFindings = findings
            )
        )
        return true
    }

    /** Validate first, then show a proposal. This function never changes the filter. */
    fun prepareAgentFilterPreview(evidence: AgentEvidence, report: AgentReport) {
        val filter = evidence.displayFilter?.trim().orEmpty()
        val error = validateAgentEvidence(evidence, report) ?: when {
            filter.isBlank() -> AgentError(
                code = AgentErrorCode.INVALID_DISPLAY_FILTER,
                userMessage = "The evidence does not contain a display filter."
            )
            else -> null
        }
        val session = sessionCoordinator.state.value
        val preview = AgentFilterPreviewState(
            evidence = evidence,
            captureFingerprint = report.provenance.captureFingerprint,
            currentFilter = session.appliedDisplayFilter,
            suggestedFilter = filter,
            currentScope = currentScope(),
            suggestedScope = if (filter.isBlank()) AnalysisScope.CompleteFile else AnalysisScope.CurrentFilter,
            isValidating = error == null,
            error = error
        )
        _agentFilterPreview.value = preview
        if (error != null) return

        val token = sessionCoordinator.currentToken()
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                sessionCoordinator.validateDisplayFilter(filter, token)
            }
            val current = _agentFilterPreview.value
            if (current?.evidence != evidence) return@launch
            val stillCurrent = sessionCoordinator.state.value.fileFingerprint == report.provenance.captureFingerprint
            _agentFilterPreview.value = current.copy(
                isValidating = false,
                error = when {
                    !stillCurrent -> sessionChangedAgentError()
                    result.isFailure -> AgentError(
                        code = AgentErrorCode.INVALID_DISPLAY_FILTER,
                        userMessage = "The suggested display filter is invalid."
                    )
                    else -> null
                }
            )
        }
    }

    fun dismissAgentFilterPreview() {
        _agentFilterPreview.value = null
    }

    /** Only the preview confirmation reaches the shared user-filter coordinator. */
    fun applyAgentFilterPreview() {
        val preview = _agentFilterPreview.value ?: return
        if (!preview.canApply) return
        if (sessionCoordinator.state.value.fileFingerprint != preview.captureFingerprint) {
            _agentFilterPreview.value = preview.copy(error = sessionChangedAgentError())
            return
        }
        _agentFilterPreview.value = null
        applyDisplayFilter(preview.suggestedFilter)
    }

    fun selectWorkspaceFrame(frameNumber: Long?) {
        val current = _workspace.value ?: return
        if (current.selectedFrame == frameNumber) return
        updateWorkspace(current.copy(selectedFrame = frameNumber))
    }

    fun addFilterHistory(filter: String) {
        val normalized = filter.trim()
        if (normalized.isBlank()) return
        val current = _workspace.value ?: return
        val history = (listOf(normalized) + current.filterHistory.filterNot { it == normalized }).take(20)
        updateWorkspace(current.copy(filterHistory = history))
    }

    fun toggleFavoriteFilter(filter: String) {
        val normalized = filter.trim()
        val current = _workspace.value ?: return
        if (normalized.isBlank()) return
        val favorites = current.favoriteFilters.toMutableSet().apply { if (!add(normalized)) remove(normalized) }
        updatePreferences(_preferences.value.copy(favoriteFilters = favorites))
    }

    val timeShift = MutableStateFlow(TimeShift())
    val timeReferences = MutableStateFlow(emptySet<Long>())
    private val clockMutex = Mutex()

    fun changeClock(frame: Long? = null, shift: TimeShift? = null, restore: Set<Long>? = null) {
        val file = _currentFile.value ?: return
        viewModelScope.launch {
            clockMutex.withLock {
                if (_currentFile.value !== file) return@withLock
                val current = timeReferences.value
                val refs = when {
                    frame != null -> if (frame in current) current - frame else current + frame
                    restore != null -> current + restore.filter { it in 1L..file.frameCount.toLong() }
                    else -> current
                }
                val next = shift ?: timeShift.value
                val ok = withContext(Dispatchers.IO) { repository.setClock(file, refs, next) }
                if (_currentFile.value !== file) return@withLock
                if (!ok) {
                    _exportState.value = ExportUiState(error = text(R.string.time_invalid))
                    return@withLock
                }
                timeReferences.value = refs
                timeShift.value = next
                _workspace.value?.let { if (it.timeReferences != refs) updateWorkspace(it.copy(timeReferences = refs)) }
                pagerGeneration.value += 1
            if (pendingOpenCellularRrc) {
                pendingOpenCellularRrc = false
                showCellularRrc()
            }
            }
        }
    }

    fun updateWorkspace(workspace: AnalysisWorkspace) {
        _workspace.value = workspace
        val hasSavedState = workspace.timeReferences.isNotEmpty() || workspace.displayFilter.isNotBlank() ||
            workspace.selectedFrame != null || workspace.bookmarks.isNotEmpty() ||
            workspace.notes.isNotEmpty() || workspace.evidenceFrames.isNotEmpty() ||
            workspace.agentFindings.isNotEmpty()
        _currentFile.value?.localPath?.let { path ->
            _recentFiles.value = _recentFiles.value.map { recent ->
                if (recent.localPath == path) recent.copy(hasSavedWorkspace = hasSavedState) else recent
            }
            persistRecentFiles(_recentFiles.value)
        }
        val expected = repository.currentAnalysisRevision()
        viewModelScope.launch(Dispatchers.IO) {
            workspaceSaveMutex.withLock {
                val latest = _workspace.value?.takeIf { it.fileFingerprint == workspace.fileFingerprint } ?: workspace
                if (repository.isAnalysisCurrent(expected)) {
                    runCatching { repository.withCaptureExport(expected) { workspaceStore.save(latest) } }
                }
            }
        }
    }

    fun setStatisticsBucket(seconds: Double) {
        _statisticsState.value = _statisticsState.value.copy(bucketSeconds = seconds)
        refreshStatistics()
    }

    fun cancelStatistics() {
        // Explicit legacy UI cancellation is engine-wide even without a running job.
        val legacy = !repository.usesScopedReads()
        if (legacy) analysisGeneration++
        statisticsUseCase.cancel()
        if (legacy) repository.cancelLongRunningOperations()
        _statisticsState.value = _statisticsState.value.copy(isLoading = false, job = _statisticsState.value.job.copy(phase = AnalysisJobPhase.Cancelled, message = text(R.string.job_cancelled)))
        updateReadBanner(statisticsBanner) { copy(phase = AnalysisJobPhase.Cancelled, message = text(R.string.job_cancelled)) }
    }

    fun refreshCommunicationAnalysis() {
        if (_currentFile.value == null) {
            _communicationAnalysis.value = CommunicationAnalysis()
            return
        }
        communicationJob?.cancel()
        val generation = analysisGeneration
        val analysisRevision = repository.currentAnalysisRevision()
        communicationJob = viewModelScope.launch {
            beginAnalysisJob(currentScope(), text(R.string.job_analyzing_communication), _displayFilterUiState.value.visibleCount.toLong())
            _communicationAnalysis.value = _communicationAnalysis.value.copy(isLoading = true, error = null)
            val result = runCatching {
                withContext(Dispatchers.IO) { repository.buildCommunicationAnalysis() }
            }
            if (result.exceptionOrNull() is CancellationException || (generation != analysisGeneration || !repository.isAnalysisCurrent(analysisRevision))) return@launch
            _communicationAnalysis.value = result.fold(
                onSuccess = { _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Completed, processed = it.sipTotal.toLong() + it.rtpTotal + it.rtcpTotal + it.coreTotal + it.sctpTotal, message = text(R.string.job_communication_ready)); it.copy(isLoading = false, error = null) },
                onFailure = { _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Failed, errorCode = "COMMUNICATION_FAILED", message = it.message); CommunicationAnalysis(isLoading = false, error = it.message ?: text(R.string.error_analyze_communication)) }
            )
        }
    }

    fun cancelCommunicationAnalysis() {
        analysisGeneration++
        communicationJob?.cancel()
        communicationJob = null
        repository.cancelLongRunningOperations()
        _communicationAnalysis.value = _communicationAnalysis.value.copy(isLoading = false, error = text(R.string.analysis_cancelled))
        _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Cancelled, message = text(R.string.job_cancelled))
    }

    fun cancelActiveAnalysis() {
        analysisGeneration++
        filterJob?.cancel(); searchJob?.cancel(); expertUseCase.cancel(); statisticsUseCase.cancel(); srtUseCase.cancel(); communicationJob?.cancel()
        closeFlowGraph()
        closeTcpStreamGraph()
        cellularRrcUseCase.cancel()
        filterJob = null; searchJob = null; communicationJob = null
        repository.cancelLongRunningOperations()
        _isFiltering.value = false
        _searchState.value = _searchState.value.copy(isSearching = false)
        _expertSummary.value = _expertSummary.value.copy(isLoading = false)
        _statisticsState.value = _statisticsState.value.copy(isLoading = false)
        _srtState.value = _srtState.value.copy(isLoading = false)
        _cellularRrcState.value = _cellularRrcState.value.copy(isLoading = false)
        _healthSummary.value = _healthSummary.value.copy(isLoading = false)
        _communicationAnalysis.value = _communicationAnalysis.value.copy(isLoading = false)
        _analysisJob.value = _analysisJob.value.copy(phase = AnalysisJobPhase.Cancelled, message = text(R.string.job_cancelled))
    }

    /**
     * Opens [prepared] into the native session. When [plan] is present (TLS-310's saved
     * live capture), the retained secrets are loaded through the coordinator transaction
     * after the file is open, and a failed or cancelled open deletes the derived merged
     * file it owns — never the original PCAP or a segment.
     */
    private suspend fun openPreparedFile(prepared: PreparedCapture, plan: CaptureOpenPlan.Open? = null,
                                         openGenerationToken: Long = openGeneration,
                                         ephemeral: Boolean = false,
                                         onNativeOpened: () -> Unit = {}) {
        val opening = currentCoroutineContext()
        if (!prepared.file.exists()) {
            plan?.derivedAnalysisFile?.delete()
            throw IllegalStateException(text(R.string.error_file_missing, prepared.displayName))
        }
        if (plan == null) _savedCaptureOpenInfo.value = null

        var sessionOpened = false
        try {
            val result = withContext(Dispatchers.IO) {
                @Suppress("ApplySharedPref")
                sessionPrefs.edit().clear().commit()
                repository.openFile(
                    path = prepared.file.absolutePath,
                    displayName = prepared.displayName,
                    sizeBytes = prepared.sizeBytes
                ) { framesIndexed, bytesRead, totalBytes ->
                    if (!opening.isActive || openGenerationToken != openGeneration) return@openFile false
                    _openProgress.value = OpenProgress(
                        message = text(R.string.progress_indexing_file, prepared.displayName),
                        framesIndexed = framesIndexed,
                        bytesRead = bytesRead,
                        totalBytes = totalBytes
                    )
                    opening.isActive && openGenerationToken == openGeneration
                }.onSuccess { onNativeOpened() }
            }

            val info = result.getOrThrow()
            sessionOpened = true
            val coordinatorToken = preferencesMutex.withLock {
                val prefs = _preferences.value
                _protocolKeysActive.value = false
                val outcome = withContext(Dispatchers.IO) {
                    repository.initializeProfile(prefs, protobufFolders.resolve(prefs.protobufFolder))
                }
                reportEspDecryptionOutcome(outcome)
                sessionCoordinator.onSessionOpened(info, prefs.decodersChanged(AnalyzerPreferences()))
            }
            timeReferences.value = emptySet()
            timeShift.value = TimeShift()
            _currentFile.value = info
            activeArtifactId = plan?.takeIf { it.scope == CaptureOpenScope.WholeCapture &&
                it.captureMode != com.example.layanalyzer.model.CaptureMode.CellularSignaling }?.captureId
            _workspacePage.value = WorkspacePage.Packets
            if (openGenerationToken == openGeneration) _openProgress.value = null
            _displayFilter.value = ""
            _filterResult.value = DisplayFilterResult(success = true, filteredCount = info.frameCount)
            _displayFilterUiState.value = DisplayFilterUiState(
                syntaxStatus = FilterSyntaxStatus.Valid,
                visibleCount = info.frameCount,
                totalCount = info.frameCount
            )
            _searchState.value = PacketSearchState()
            _decodeAsRules.value = emptyList()
            _healthSummary.value = CaptureHealthSummary()
            if (ephemeral) {
                pagerGeneration.value += 1
                _workspace.value = null
                return
            }
            rememberRecent(info)
            sessionPrefs.edit()
                .putString("path", info.localPath)
                .putString("displayName", info.displayName)
                .putLong("sizeBytes", info.sizeBytes)
                .putString("displayFilter", "")
                .remove("selectedFrame")
                .apply()
            pagerGeneration.value += 1
            if (pendingOpenCellularRrc) {
                pendingOpenCellularRrc = false
                showCellularRrc()
            }
            if (plan != null) {
                _savedCaptureOpenInfo.value = describeOpenPlan(plan)
                if (plan.requiresSecretLease) applyRetainedSecrets(plan, openGenerationToken)
            }
            if (com.example.layanalyzer.data.CellularRawRepository.captureIdForFile(prepared.file) != null) {
                _workspace.value = null
                return
            }
            viewModelScope.launch(Dispatchers.IO) {
                val fingerprint = sessionCoordinator.prepareFingerprint(coordinatorToken, prepared.file)
                    .getOrNull() ?: return@launch
                val restored = workspaceStore.load(fingerprint) ?: AnalysisWorkspace(fingerprint, info.displayName)
                withContext(Dispatchers.Main) {
                    if (sessionCoordinator.isCurrent(coordinatorToken) &&
                        repository.currentFile()?.localPath == info.localPath
                    ) {
                        val favorites = _preferences.value.favoriteFilters
                        _workspace.value = restored.copy(favoriteFilters = favorites)
                        if (restored.favoriteFilters.isNotEmpty() && !profileStore.hasSavedProfiles) {
                            updatePreferences(_preferences.value.copy(favoriteFilters = restored.favoriteFilters))
                        }
                        if (restored.timeReferences.isNotEmpty() || timeReferences.value.isNotEmpty()) {
                            changeClock(restore = restored.timeReferences)
                        }
                        val filterUi = _displayFilterUiState.value
                        if (restored.displayFilter.isNotBlank() &&
                            filterUi.draftExpression.isBlank() &&
                            filterUi.appliedExpression.isBlank() &&
                            !_isFiltering.value
                        ) {
                            updateDisplayFilter(restored.displayFilter)
                            applyDisplayFilter()
                        }
                    }
                }
            }
        } finally {
            // A failed or cancelled open must leave no derived merged file behind. The
            // reverse-of-acquisition teardown: native configuration and the secret lease
            // are already unwound by the transaction on the failure path, so only the
            // derived file remains here.
            if (!sessionOpened) plan?.derivedAnalysisFile?.delete()
        }
    }

    /**
     * Loads the capture's retained secrets inside the coordinator transaction, after the
     * file is open (TLS-310 step 1). The lease is consumed by the transaction whether the
     * configuration succeeds or rolls back; a failure leaves the capture open and
     * undecrypted and says so, rather than pretending the text is complete.
     */
    private suspend fun applyRetainedSecrets(
        plan: CaptureOpenPlan.Open,
        openGenerationToken: Long = openGeneration
    ) {
        val assetId = plan.secretAssetId ?: return
        if (openGenerationToken == openGeneration) {
            _openProgress.value = OpenProgress(text(R.string.progress_tls_loading_keys))
        }
        var acquired = false
        try {
            val result = com.example.layanalyzer.data.withTlsAnalysisLease(acquire = { checkCancelled ->
                tlsSecretStore.acquireLease(plan.captureId, assetId, checkCancelled).also { acquired = true }
            }) { lease ->
                configureTlsSecrets(lease, progress = { done, total ->
                    if (openGenerationToken == openGeneration) {
                        _openProgress.value = OpenProgress(
                            message = text(R.string.progress_tls_loading_keys),
                            framesIndexed = done,
                            totalBytes = total.toLong()
                        )
                    }
                })
            }
            _savedCaptureOpenInfo.value = _savedCaptureOpenInfo.value?.copy(
                decryptionComplete = plan.decryptionComplete && result.success
            )
            if (!result.success) _openError.value = text(R.string.error_tls_configure_capture)
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            if (acquired) throw error
            _openError.value = text(R.string.error_tls_configure_capture)
            _savedCaptureOpenInfo.value = _savedCaptureOpenInfo.value?.copy(decryptionComplete = false)
        } finally {
            if (openGenerationToken == openGeneration) _openProgress.value = null
        }
    }

    /** Renders the honest open summary: scope, drops, secret state and vantage (step 2). */
    private fun describeOpenPlan(plan: CaptureOpenPlan.Open): SavedCaptureOpenInfo {
        val parts = ArrayList<String>(4)
        parts += when (plan.scope) {
            CaptureOpenScope.WholeCapture ->
                text(R.string.saved_capture_open_scope_whole, plan.totalFrames.toInt())
            CaptureOpenScope.SingleSegment ->
                text(R.string.saved_capture_open_scope_single_segment)
            CaptureOpenScope.LegacySingleFile ->
                text(R.string.saved_capture_open_scope_legacy)
        }
        if (CaptureOpenNotice.DISK_FULL_FALLBACK in plan.notices) {
            parts += text(R.string.saved_capture_open_disk_full_fallback)
        }
        if (plan.packetDrops > 0L) parts += text(R.string.saved_capture_open_drops, plan.packetDrops)
        when {
            CaptureOpenNotice.SECRETS_UNAVAILABLE in plan.notices ->
                parts += text(R.string.saved_capture_open_secrets_unavailable)
            CaptureOpenNotice.SECRETS_INCOMPLETE in plan.notices ->
                parts += text(R.string.saved_capture_open_secrets_incomplete)
            CaptureOpenNotice.SECRETS_ABSENT in plan.notices ->
                parts += text(R.string.saved_capture_open_no_secrets)
        }
        if (CaptureOpenNotice.CAPTURE_INTERRUPTED in plan.notices) {
            parts += text(R.string.saved_capture_open_interrupted)
        }
        if (plan.contextIncomplete) parts += text(R.string.saved_capture_open_incomplete_context)
        if (plan.retention == com.example.layanalyzer.model.CaptureRetentionPolicy.KeepCaptureTransientSecrets)
            parts += text(R.string.saved_capture_open_transient_secrets)
        return SavedCaptureOpenInfo(
            captureId = plan.captureId,
            message = parts.joinToString(separator = " "),
            scope = plan.scope,
            totalFrames = plan.totalFrames,
            packetDrops = plan.packetDrops,
            decryptionComplete = plan.decryptionComplete,
            contextIncomplete = plan.contextIncomplete,
            captureMode = plan.captureMode,
            vantage = plan.vantage,
            notices = plan.notices
        )
    }

    private fun prepareForFileSwitch() {
        pendingOpenCellularRrc = false
        cancelCaptureExport()
        statisticsExportJob?.cancel()
        evidenceExportJob?.cancel()
        httpObjectExportJob?.cancel()
        decodeAsJob?.cancel()
        pendingCaptureExport = null
        activeArtifactId = null
        tlsImportController.invalidate()
        sessionGeneration++
        sessionCoordinator.invalidateSession()
        filterJob?.cancel()
        markAnalysisStale()
        _highlightedFrames.value = emptySet()
        _isFiltering.value = false
    }

    private suspend fun copyUriToPrivateStorage(
        uri: Uri,
        metadata: PreparedMetadata,
        openGenerationToken: Long = openGeneration
    ) {
        val message = text(R.string.progress_copying_file, metadata.displayName)
        var lastProgress = -1L
        OrdinaryCaptureImport(
            directory = File(appContext.filesDir, "captures"),
            remainingQuota = { captureLifecycle.remainingCaptureBytes(CAPTURE_QUOTA_BYTES) },
            availableBytes = { StatFs(appContext.filesDir.absolutePath).availableBytes },
            reserve = MIN_FREE_SPACE_BYTES,
            quotaError = text(R.string.error_capture_quota), spaceError = text(R.string.error_private_storage),
            formatError = text(R.string.error_unsupported_capture), publishError = text(R.string.error_finish_import)
        ).copyAndOpen(metadata.displayName,
            source = { checkNotNull(appContext.contentResolver.openInputStream(uri)) { text(R.string.error_read_selected_file) } },
            progress = { copied ->
                if (lastProgress < 0 || copied - lastProgress >= 1024 * 1024) {
                    withContext(Dispatchers.Main.immediate) {
                        if (openGenerationToken == openGeneration) {
                            _openProgress.value = OpenProgress(message, bytesRead = copied,
                                totalBytes = metadata.sizeBytes.takeIf { it >= copied } ?: -1L)
                        }
                    }
                    lastProgress = copied
                }
            }
        ) { file, actualBytes, adopted ->
            openPreparedFile(
                PreparedCapture(file, metadata.displayName, actualBytes),
                openGenerationToken = openGenerationToken,
                onNativeOpened = adopted
            )
        }
    }

    private fun queryMetadata(uri: Uri, fallbackName: String?): PreparedMetadata {
        var displayName = fallbackName ?: uri.lastPathSegment ?: "capture.pcap"
        var size = -1L
        try {
            appContext.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIndex >= 0) displayName = cursor.getString(nameIndex) ?: displayName
                    val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIndex >= 0) size = OrdinaryCaptureImport.sizeHint(cursor.getString(sizeIndex))
                }
            }
        } catch (cancel: CancellationException) {
            throw cancel
        } catch (_: RuntimeException) {
            // Query support is optional. Opening the actual stream is authoritative.
        }
        return PreparedMetadata(sanitizeFileName(displayName).takeUnless { it == "." || it == ".." } ?: "capture.pcap", size)
    }

    private fun sanitizeFileName(name: String): String {
        val sanitized = name.replace(Regex("[\\\\/:*?\"<>|]"), "_").trim()
        return sanitized.ifBlank { "capture.pcap" }
    }

    private fun createExportFile(fileName: String): File {
        val source = repository.currentFile() ?: error("No capture is open.")
        val dir = captureLifecycle.exportDirectory(File(source.localPath))
        val cached = com.example.layanalyzer.data.CaptureFiles.children(File(appContext.filesDir, "exports"))
            .flatMap { entry ->
                if (entry.isDirectory) com.example.layanalyzer.data.CaptureFiles.children(entry) else listOf(entry)
            }.filter { it.isFile }
        var totalBytes = cached.sumOf { it.length() }
        cached
            .sortedBy { it.lastModified() }
            .forEach { file ->
                val length = file.length()
                if (totalBytes > EXPORT_QUOTA_BYTES && file.delete()) {
                    totalBytes -= length
                }
            }
        return File(dir, sanitizeFileName(fileName))
    }

    private fun appVersion(): String = runCatching {
        @Suppress("DEPRECATION")
        appContext.packageManager.getPackageInfo(appContext.packageName, 0).versionName
    }.getOrNull().orEmpty().ifBlank { "unknown" }

    private fun csvCell(value: Any?): String {
        val text = value?.toString().orEmpty()
        return if (text.any { it == ',' || it == '"' || it == '\n' || it == '\r' }) "\"${text.replace("\"", "\"\"")}\"" else text
    }

    private inline fun updateReadBanner(start: AnalysisJobState?, update: AnalysisJobState.() -> AnalysisJobState) {
        val current = _analysisJob.value
        // A registration failure has no start banner. Never overwrite a different running job.
        if (!repository.usesScopedReads() || current === start || (start == null && current.phase != AnalysisJobPhase.Running)) {
            _analysisJob.value = current.update()
        }
    }

    private fun beginAnalysisJob(scope: AnalysisScope, message: String, total: Long) {
        _analysisJob.value = AnalysisJobState(phase = AnalysisJobPhase.Running, scope = scope, total = total, message = message)
    }

    private fun loadAnalyzerPreferences(): AnalyzerPreferences {
        return AnalyzerPreferences(
            timeDisplayFormat = runCatching {
                val stored = analyzerPrefs.getString("timeDisplayFormat", TimeDisplayFormat.Relative.name)!!
                if (stored == "Seconds") TimeDisplayFormat.Relative else TimeDisplayFormat.valueOf(stored)
            }.getOrDefault(TimeDisplayFormat.Relative),
            nameResolutionEnabled = analyzerPrefs.getBoolean("nameResolutionEnabled", false),
            colorRulesEnabled = analyzerPrefs.getBoolean("colorRulesEnabled", true),
            rules = analyzerPrefs.getString("colorRules", null)?.let { runCatching { PacketColorRule.decode(it) }.getOrNull() }
                ?: PacketColorRule.defaults(appContext),
            offlineFeatures = OfflineEvidenceFeatures(
                recipe = analyzerPrefs.getBoolean("offlineRecipeEntry", true),
                timeline = analyzerPrefs.getBoolean("offlineTimelineEntry", true)
            ),
            defaultTreeExpansionDepth = analyzerPrefs.getInt("defaultTreeExpansionDepth", 1),
            rtpHeuristicEnabled = analyzerPrefs.getBoolean(RtpHeuristicPreferenceOps.PREFERENCE_KEY, false),
            espDecryptionMode = EspDecryptionPreferenceOps.parse(
                analyzerPrefs.getString(EspDecryptionPreferenceOps.PREFERENCE_KEY, null)
            ),
            uiLanguage = UiLanguagePreferenceOps.parse(
                analyzerPrefs.getString(UiLanguagePreferenceOps.PREFERENCE_KEY, null)
            )
        )
    }

    private fun saveAnalyzerPreferences(preferences: AnalyzerPreferences) {
        analyzerPrefs.edit()
            .putString("timeDisplayFormat", preferences.timeDisplayFormat.name)
            .putBoolean("nameResolutionEnabled", preferences.nameResolutionEnabled)
            .putBoolean("colorRulesEnabled", preferences.colorRulesEnabled)
            .putString("colorRules", PacketColorRule.encode(preferences.rules))
            .putBoolean("offlineRecipeEntry", preferences.offlineFeatures.recipe)
            .putBoolean("offlineTimelineEntry", preferences.offlineFeatures.timeline)
            .putInt("defaultTreeExpansionDepth", preferences.defaultTreeExpansionDepth)
            .putBoolean(RtpHeuristicPreferenceOps.PREFERENCE_KEY, preferences.rtpHeuristicEnabled)
            .putString(
                EspDecryptionPreferenceOps.PREFERENCE_KEY,
                preferences.espDecryptionMode.name
            )
            .putString(
                UiLanguagePreferenceOps.PREFERENCE_KEY,
                UiLanguagePreferenceOps.persistValue(preferences.uiLanguage)
            )
            .apply()
    }

    private fun rememberRecent(info: FileSessionInfo) {
        if (com.example.layanalyzer.data.CellularRawRepository.captureIdForFile(File(info.localPath)) != null) return
        val previous = _recentFiles.value.firstOrNull { it.localPath == info.localPath }
        val next = listOf(
            RecentCapture(
                displayName = info.displayName,
                sizeBytes = info.sizeBytes,
                localPath = info.localPath,
                openedAtMillis = System.currentTimeMillis(),
                frameCount = info.frameCount,
                hasSavedWorkspace = previous?.hasSavedWorkspace == true
            )
        ).plus(
            _recentFiles.value.filter {
                it.localPath != info.localPath && File(it.localPath).exists()
            }
        )

        _recentFiles.value = next
        persistRecentFiles(next)
    }

    private fun persistRecentFiles(items: List<RecentCapture>) {
        val json = JSONArray()
        items.forEach { recent ->
            json.put(
                JSONObject()
                    .put("displayName", recent.displayName)
                    .put("sizeBytes", recent.sizeBytes)
                    .put("localPath", recent.localPath)
                    .put("openedAtMillis", recent.openedAtMillis)
                    .put("frameCount", recent.frameCount)
                    .put("hasSavedWorkspace", recent.hasSavedWorkspace)
            )
        }
        prefs.edit().putString("items", json.toString()).apply()
    }

    private fun loadRecentFiles(): List<RecentCapture> {
        val raw = prefs.getString("items", null) ?: return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            buildList {
                for (i in 0 until array.length()) {
                    val item = array.getJSONObject(i)
                    val path = item.getString("localPath")
                    if (File(path).exists() || captureArtifactRepository.captureIdForAnalysisFile(File(path)) != null) {
                        add(
                            RecentCapture(
                                displayName = item.getString("displayName"),
                                sizeBytes = item.optLong("sizeBytes", File(path).length()),
                                localPath = path,
                                openedAtMillis = item.optLong("openedAtMillis"),
                                frameCount = item.optInt("frameCount", 0),
                                hasSavedWorkspace = item.optBoolean("hasSavedWorkspace", false)
                            )
                        )
                    }
                }
            }
        }.getOrDefault(emptyList())
    }

    override fun onCleared() {
        closeFlowGraph()
        closeTcpStreamGraph()
        closeCellularRrc()
        srtUseCase.cancel()
        tlsImportController.invalidate()
        sessionGeneration++
        openJob?.cancel()
        closeJob?.cancel()
        filterJob?.cancel()
        filterValidationJob?.cancel()
        searchJob?.cancel()
        expertUseCase.cancel()
        statisticsUseCase.cancel()
        httpObjectsJob?.cancel()
        packetContextJob?.cancel()
        statisticsExportJob?.cancel()
        evidenceExportJob?.cancel()
        httpObjectExportJob?.cancel()
        decodeAsJob?.cancel()
        captureInspectJob?.cancel()
        captureMergeJob?.cancel()
        repository.cancelLongRunningOperations()
        super.onCleared()
    }

    private data class PreparedMetadata(
        val displayName: String,
        val sizeBytes: Long
    )

    private data class PreparedCapture(
        val file: File,
        val displayName: String,
        val sizeBytes: Long
    )
}

private const val EXPORT_QUOTA_BYTES = 256L * 1024L * 1024L
private const val LARGE_FILE_WARNING_BYTES = 500L * 1024L * 1024L
private const val MIN_FREE_SPACE_BYTES = 16L * 1024L * 1024L
private const val FILTER_VALIDATION_DEBOUNCE_MS = 275L
private const val MAX_SAVED_AGENT_FINDINGS = 100

private fun Int.floorMod(modulus: Int): Int = ((this % modulus) + modulus) % modulus

fun Long.formatFileSize(): String {
    if (this < 0L) return "Unknown size"
    if (this < 1024L) return "$this B"
    val units = arrayOf("KB", "MB", "GB", "TB")
    var value = this.toDouble() / 1024.0
    var unitIndex = 0
    while (value >= 1024.0 && unitIndex < units.lastIndex) {
        value /= 1024.0
        unitIndex++
    }
    return String.format(Locale.US, "%.1f %s", value, units[unitIndex])
}
