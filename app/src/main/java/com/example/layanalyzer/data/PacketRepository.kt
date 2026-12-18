// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.data

import com.example.layanalyzer.model.CellularRat
import com.example.layanalyzer.model.CellularRrcReport
import com.example.layanalyzer.model.FlowEvent
import com.example.layanalyzer.model.FlowGraph
import com.example.layanalyzer.model.FlowRequest
import com.example.layanalyzer.model.RrcMeasurementSample
import com.example.layanalyzer.model.RrcMetricKind
import com.example.layanalyzer.model.RrcMobilityEvent
import com.example.layanalyzer.model.RrcMobilityEventType
import com.example.layanalyzer.model.SrtHistogramBucket
import com.example.layanalyzer.model.SrtProcedureStat
import com.example.layanalyzer.model.SrtProtocolTable
import com.example.layanalyzer.model.SrtReport
import com.example.layanalyzer.model.TcpAnomalyPoint
import com.example.layanalyzer.model.TcpGraphRequest
import com.example.layanalyzer.model.TcpRttPoint
import com.example.layanalyzer.model.TcpRttSummary
import com.example.layanalyzer.model.TcpStreamGraph
import com.example.layanalyzer.model.TcpStreamPoint
import com.example.layanalyzer.model.TcpThroughputPoint
import com.example.layanalyzer.model.TcpWindowPoint

import android.util.Log
import com.example.layanalyzer.NativeEngine
import com.example.layanalyzer.model.CaptureStatistics
import com.example.layanalyzer.model.ConversationStat
import com.example.layanalyzer.model.CommunicationAnalysis
import com.example.layanalyzer.model.CoreSignalMessage
import com.example.layanalyzer.model.RtpHeuristicResult
import com.example.layanalyzer.model.RtpPacketMetric
import com.example.layanalyzer.model.RtcpPacketMetric
import com.example.layanalyzer.model.SdpMediaDirection
import com.example.layanalyzer.model.SdpMediaSummary
import com.example.layanalyzer.model.SdpOfferAnswerRole
import com.example.layanalyzer.model.SdpPayloadMapping
import com.example.layanalyzer.model.SipMessage
import com.example.layanalyzer.model.SipMessageFieldPresence
import com.example.layanalyzer.model.SctpAssociationSummary
import com.example.layanalyzer.model.SctpEndpoint
import com.example.layanalyzer.model.DecodeAsRule
import com.example.layanalyzer.model.DisplayFilterResult
import com.example.layanalyzer.model.EndpointStat
import com.example.layanalyzer.model.EspDecryptionMode
import com.example.layanalyzer.model.EspDecryptionResult
import com.example.layanalyzer.model.ExpertInfoItem
import com.example.layanalyzer.model.ExpertInfoSummary
import com.example.layanalyzer.model.FileSessionInfo
import com.example.layanalyzer.model.FollowStreamRecord
import com.example.layanalyzer.model.FollowStreamResult
import com.example.layanalyzer.model.HttpObjectEntry
import com.example.layanalyzer.model.HttpObjectsResult
import com.example.layanalyzer.model.IoBucket
import com.example.layanalyzer.model.PacketSearchMode
import com.example.layanalyzer.model.PacketLengthBucket
import com.example.layanalyzer.model.PacketLengthStats
import com.example.layanalyzer.model.PacketFollowFilters
import com.example.layanalyzer.model.PacketTlsFollowAction
import com.example.layanalyzer.model.TlsFollowResult
import com.example.layanalyzer.model.TlsFollowExportResult
import com.example.layanalyzer.model.TLS_FOLLOW_EXPORT_LIMIT
import com.example.layanalyzer.model.TLS_FOLLOW_PREVIEW_LIMIT
import com.example.layanalyzer.model.PacketSummary
import com.example.layanalyzer.model.ProtocolStat
import com.example.layanalyzer.model.ProtocolNode
import com.example.layanalyzer.model.PacketDataSnapshotRef
import com.example.layanalyzer.model.PacketDataSourceChunk
import com.example.layanalyzer.model.PacketDataSourceDescriptor
import com.example.layanalyzer.model.PacketDataSourceException
import com.example.layanalyzer.model.PacketDetailSnapshot
import com.example.layanalyzer.model.ProtocolSummaryItem
import com.example.layanalyzer.model.RequestResponseTransaction
import com.example.layanalyzer.model.SummaryCacheStats
import com.example.layanalyzer.model.AnalyzerPreferences
import com.example.layanalyzer.model.ruleExpressions
import com.example.layanalyzer.model.TimeDisplayFormat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.OutputStream
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/** Diagnostics for the TLS plaintext observation: counts and verdicts, never payload. */
private const val TLS_OBSERVATION_TAG = "LayAnalyzer-TLS"

// Wire statuses shared with AnalysisJni.cpp. Success carries the unchanged legacy JSON.
internal sealed class VisibleReadFailure(val status: Int, label: String, fallbackCode: String) : IllegalStateException(when (status) {
    -1 -> "The capture or visible set changed."
    -2 -> "Unsupported $label scope."
    -3 -> "Invalid $label operation."
    -4 -> "${label.replaceFirstChar { it.uppercaseChar() }} cancelled."
    else -> "Unable to read capture $label."
}) {
    val code = when (status) {
        -1 -> "STALE_SNAPSHOT"
        -2 -> "UNSUPPORTED_SCOPE"
        -3 -> "INVALID_OPERATION"
        -4 -> "CANCELLED"
        else -> fallbackCode
    }
}

/** Optional, per-registration instrumentation. Never installed on normal reads. */
internal interface StatisticsJniProbe {
    fun beforeCall()
    fun afterReturn()
    fun onResponse(json: JSONObject)
}

internal inline fun StatisticsJniProbe?.statisticsResponse(call: () -> String): JSONObject {
    this?.beforeCall()
    val raw = call()
    this?.afterReturn() // Not finally: a missing return must never acquire a timestamp.
    return JSONObject(raw).also { this?.onResponse(it) }
}

internal class StatisticsFailure(status: Int) : VisibleReadFailure(status, "statistics", "STATISTICS_FAILED")
internal class ExpertFailure(status: Int) : VisibleReadFailure(status, "expert info", "EXPERT_FAILED")

class PacketRepository(
    private val rtpMediaCacheProvider: () -> RtpMediaCache? = { null }
) : CaptureSessionDataSource, AgentReadSession, PacketPageReader {
    private val analysisGate = CaptureAnalysisGate()
    var artifactLifecycle: CaptureArtifactLifecycle? = null
    private var analysisFileUse: AutoCloseable? = null
    private var ownedAnalysisFile: File? = null
    /** Invalidation stream for details, paging, Follow, HTTP objects and TLS-313 AI caches. */
    val analysisRevisions = analysisGate.revisions
    override fun currentAnalysisRevision(): CaptureAnalysisRevision = analysisRevisions.value

    /** Keep the source and its generation alive until derived bytes finish writing. */
    fun <T> withCaptureExport(expected: CaptureAnalysisRevision, block: () -> T): T = analysisGate.read {
        check(isAnalysisCurrent(expected)) { "Analysis changed before export." }
        block()
    }

    private val tlsTransaction = TlsAnalysisTransaction(analysisGate, object : TlsAnalysisBackend {
        // One tally for the whole scan: per-frame counts folded into per-connection
        // totals, so a log line describes the analysis and not its first hit.
        private val plaintext = TlsPlaintextTally()
        private var countersResetNanos = 0L
        override fun configure(path: String?, revision: Long) = NativeTlsConfiguration.parse(
            NativeEngine.configureTlsSecrets(sessionPtr, path, revision)
        )
        override fun frameCount(): Int = NativeEngine.getFrameCount(sessionPtr)
        override fun dissectFrame(packetIndex: Int): Boolean {
            // P2-2: the scan still dissects every frame, in order -- that pass is what
            // rebuilds the cross-frame reassembly state a later single-frame read needs,
            // so frames must never be skipped once plaintext has been seen. What it no
            // longer does is serialise each frame's protocol tree and then ask a second
            // time which data sources it produced: one probe per frame answers both.
            //
            // P2-3: every frame is classified, including the ones after the first hit.
            // Stopping there made the counters a single frame's worth and left the scan
            // unable to say how many connections decrypted or under which version.
            val probe = NativePlaintextProbe.parse(
                NativeEngine.probeTlsPlaintext(sessionPtr, packetIndex)
            ) ?: return false
            // The frame's own data sources decide, never a configured keylog, a protocol
            // label or successful HTTP dissection.
            plaintext.record(probe)
            return true
        }
        override fun plaintextStats(): TlsPlaintextStats {
            val stats = plaintext.stats()
            // One line per analysis: counts, the verdict and how long the scan took, so
            // an unlit flag can be attributed to native (zero decrypted connections) or to
            // the UI wiring, and a slow scan is visible without a profiler. Counts and the
            // verdict only -- never a label, offset, byte or path.
            val elapsedMs = if (countersResetNanos == 0L) 0L
                else (System.nanoTime() - countersResetNanos) / 1_000_000L
            Log.i(TLS_OBSERVATION_TAG, "tls observation frames=${stats.scannedFrames} " +
                "decryptedConnections=${stats.connections} tls13=${stats.tls13Connections} " +
                "tls12=${stats.tls12Connections} other=${stats.otherConnections} " +
                "decryptedRecords=${stats.decryptedRecords} " +
                "decryptedBytes=${stats.decryptedBytes} observed=${stats.observed} " +
                "ms=$elapsedMs")
            return stats
        }
        override fun restoreFilter(filter: String): Int {
            val result = applyDisplayFilter(filter, sessionPtr)
            check(result.success)
            return result.filteredCount
        }
        override fun closeSession() = closeNativeSession()
        override fun onClosed() {
            analysisFileUse?.close()
            analysisFileUse = null
            ownedAnalysisFile?.let { artifactLifecycle?.analysisClosed(it) }
            ownedAnalysisFile = null
        }
        override fun invalidateCaches() {
            plaintext.reset()
            // The scan reports how long it ran; the counters and the clock start together.
            countersResetNanos = System.nanoTime()
            // Native configure/reset clears summaries, scoped queries and HTTP objects.
            if (sessionPtr != 0L) rtpMediaCacheProvider()?.deleteSession(sessionPtr)
        }
    })

    override fun configureTlsAnalysis(
        lease: TlsAnalysisSecretLease?, expected: CaptureAnalysisRevision, filter: String,
        checkCancelled: () -> Unit, progress: (Int, Int) -> Unit
    ): TlsAnalysisResult = tlsTransaction.configure(lease, expected, filter, checkCancelled, progress)

    @Volatile
    private var sessionPtr: Long = 0
    // Both UI scans opt in together: legacy explicit cancel is engine-wide.
    internal var scopedReadsForNextSession = com.example.layanalyzer.BuildConfig.STATISTICS_V2
    @Volatile private var scopedReadsHandle = 0L

    internal fun usesScopedReads(handle: Long = sessionPtr): Boolean =
        handle != 0L && handle == scopedReadsHandle
    @Volatile
    private var currentFile: FileSessionInfo? = null
    @Volatile
    private var firstPacketTimestamp: Double = 0.0
    @Volatile
    private var timeDisplayFormat: TimeDisplayFormat = TimeDisplayFormat.Relative
    @Volatile
    private var activeDisplayFilter: String = ""
    private val appliedDecodeAsEntries = mutableSetOf<Pair<String, Int>>()

    fun openFile(
        path: String,
        displayName: String = File(path).name,
        sizeBytes: Long = File(path).length(),
        onProgress: ((framesIndexed: Int, bytesRead: Long, totalBytes: Long) -> Boolean)? = null
    ): Result<FileSessionInfo> = analysisGate.exclusive {
        closeFile()
        val use = CaptureFileAccess.retain(File(path))
        val ptr = try {
            NativeEngine.openFile(path) { framesIndexed, bytesRead, totalBytes ->
                onProgress?.invoke(framesIndexed, bytesRead, totalBytes) ?: true
            }
        } catch (error: Throwable) {
            use.close()
            artifactLifecycle?.analysisClosed(File(path))
            throw error
        }

        if (ptr == 0L) {
            use.close()
            artifactLifecycle?.analysisClosed(File(path))
            return Result.failure(
                IllegalStateException(NativeEngine.getLastError().ifBlank { "Failed to open capture file." })
            )
        }

        scopedReadsHandle = if (scopedReadsForNextSession) ptr else 0L
        sessionPtr = ptr
        analysisFileUse = use
        ownedAnalysisFile = File(path)
        val info = FileSessionInfo(
            displayName = displayName,
            sizeBytes = sizeBytes,
            fileType = detectFileType(path),
            frameCount = NativeEngine.getFrameCount(ptr),
            localPath = path,
            encapsulation = NativeEngine.getCaptureEncapsulation(ptr),
            cellularTimeline = CellularTimeline.isTimeline(File(path))
        )
        currentFile = info
        activeDisplayFilter = ""
        firstPacketTimestamp = getRawPacketSummaries(0, 1).firstOrNull()?.time?.toDoubleOrNull() ?: 0.0
        tlsTransaction.opened(ptr)
        return Result.success(info)
    }

    fun closeFile() {
        NativeEngine.cancelLongRunningOperations()
        tlsTransaction.close()
    }

    private fun closeNativeSession() {
        // Cancellation is lock-free on the native side. Signal it before
        // closeFile waits for the session lifetime write lock.
        NativeEngine.cancelLongRunningOperations()
        // 会话即将由 NativeEngine.closeFile 销毁，直接清空本地记录，避免在关闭路径反复重建解析状态。
        appliedDecodeAsEntries.clear()
        val closingSession = sessionPtr
        if (closingSession != 0L) {
            NativeEngine.closeFile(closingSession)
            sessionPtr = 0
            rtpMediaCacheProvider()?.deleteSession(closingSession)
        }
        protocolKeysActive = false
        currentFile = null
        firstPacketTimestamp = 0.0
        activeDisplayFilter = ""
    }

    override fun currentFile(): FileSessionInfo? = currentFile

    override fun currentSessionHandle(): Long = sessionPtr

    /**
     * 在分析读锁保护下执行同步原生读取，禁止在 [block] 内存在挂起点。
     */
    fun <T> withAnalysisRead(block: (Long) -> T): T = analysisGate.read { block(sessionPtr) }

    override fun cancelLongRunningOperations() {
        NativeEngine.cancelLongRunningOperations()
    }

    fun cancelSearch() {
        if (sessionPtr != 0L) NativeEngine.cancelSearch(sessionPtr)
    }

    override fun getFrameCount(): Int = analysisGate.read { if (sessionPtr == 0L) 0 else NativeEngine.getFrameCount(sessionPtr) }

    override fun getVisibleFrameCount(): Int = analysisGate.read { if (sessionPtr == 0L) 0 else NativeEngine.getFilteredFrameCount(sessionPtr) }

    override fun getAppliedDisplayFilter(): String = activeDisplayFilter

    fun getVisiblePacketSummary(index: Int): PacketSummary? {
        return analysisGate.read {
            if (index !in 0 until getVisibleFrameCount()) return@read null
            return@read getPacketSummaries(index, 1).firstOrNull()
        }
    }

    fun findVisibleFramePosition(frameNumber: Long): Int? {
        return analysisGate.read {
            var low = 0
            var high = getVisibleFrameCount() - 1
            while (low <= high) {
                val middle = low + (high - low) / 2
                val middleFrame = getVisiblePacketSummary(middle)?.frameNumber ?: return@read null
                when {
                    middleFrame < frameNumber -> low = middle + 1
                    middleFrame > frameNumber -> high = middle - 1
                    else -> return@read middle
                }
            }
            return@read null
        }
    }

    override fun getPacketSummaries(start: Int, count: Int): List<PacketSummary> {
        return analysisGate.read {
            val extra = if (timeDisplayFormat == TimeDisplayFormat.Delta && start > 0) 1 else 0
            val raw = getRawPacketSummaries(start - extra, count + extra)
            raw.drop(extra).mapIndexed { i, row ->
                val previous = raw.getOrNull(i + extra - 1)?.displayNanos ?: row.displayNanos
                val time = if (row.timeReference) "*REF*" else when (timeDisplayFormat) {
                    TimeDisplayFormat.Relative -> formatInterval(row.displayNanos, row.referenceNanos)
                    TimeDisplayFormat.Delta -> formatInterval(row.displayNanos, previous)
                    else -> formatPacketTime(row.displayNanos / 1e9)
                }
                row.copy(time = time)
            }
        }
    }

    private fun formatInterval(now: Long, base: Long): String =
        String.format(Locale.US, "%+.6f", (now / 1_000_000_000 - base / 1_000_000_000) +
            (now % 1_000_000_000 - base % 1_000_000_000) / 1e9)

    fun setClock(expected: FileSessionInfo, refs: Set<Long>, shift: com.example.layanalyzer.model.TimeShift) =
        analysisGate.exclusive {
            expected === currentFile && NativeEngine.setDisplayClock(sessionPtr, refs.map { it.toInt() }.toIntArray(),
                shift.offset, shift.first, shift.start, shift.last, shift.end, shift.exportShift)
        }

    @Volatile private var protocolKeysActive = false

    internal fun applyProtocolKeys(
        handle: Long, rows: List<List<String>>, enable: Boolean, store: ProtocolKeyStore
    ) = analysisGate.exclusive {
        check(handle == sessionPtr && (!enable || handle != 0L))
        val previouslyActive = protocolKeysActive
        val previous = if (previouslyActive) store.read() else emptyList()
        fun install(table: List<List<String>>) {
            check(tlsTransaction.changeDissectionSettings {
                NativeEngine.setProtocolKeys(handle, ProtocolKeyStore.encode(table))
            })
            protocolKeysActive = table.isNotEmpty()
        }
        try {
            if (enable || previouslyActive) install(if (enable) rows else emptyList())
            store.save(rows)
        } catch (failure: Exception) {
            if (handle != 0L && sessionPtr == handle && (enable || previouslyActive)) {
                try { install(previous) } catch (_: Exception) { closeFile() }
            }
            throw failure
        }
    }

    private fun installDecoders(p: AnalyzerPreferences, directory: String) {
        check(tlsTransaction.changeDissectionSettings {
            NativeEngine.setProtocolSettings(sessionPtr, JSONObject(p.protocolFlags).toString(),
                p.tcp.relativeSequence, p.tcp.verifyChecksum, p.tcp.reassemble, directory)
        })
    }

    private fun setColumns(p: AnalyzerPreferences) =
        NativeEngine.setColumns(sessionPtr, p.columns.filterNot(p.hiddenColumns::contains).toTypedArray())

    // Global heuristics need to be synchronized for each capture, including ESP Probe.
    fun initializeProfile(p: AnalyzerPreferences, directory: String = "") = analysisGate.exclusive {
        installDecoders(p, directory)
        check(setColumns(p) && setColors(p.ruleExpressions()))
        setTimeDisplayFormat(p.timeDisplayFormat)
        setNameResolutionEnabled(p.nameResolutionEnabled)
        check(setRtpHeuristicEnabled(p.rtpHeuristicEnabled).isSuccess)
        setEspDecryptionMode(p.espDecryptionMode)
    }

    // Keep readers outside the transaction until both the engine and file are committed.
    fun applyProfile(
        previous: AnalyzerPreferences,
        next: AnalyzerPreferences,
        expectedHandle: Long = sessionPtr,
        resolveDirectory: (String) -> String = { require(it.isEmpty()); "" },
        commit: () -> Unit
    ) = analysisGate.exclusive {
        check(sessionPtr == expectedHandle)
        val decodersChanged = previous.decodersChanged(next)
        fun install(p: AnalyzerPreferences) {
            if (decodersChanged && sessionPtr != 0L) installDecoders(p, resolveDirectory(p.protobufFolder))
            if (decodersChanged || previous.columns != next.columns || previous.hiddenColumns != next.hiddenColumns) {
                check(setColumns(p))
            }
            if (decodersChanged || previous.rules != next.rules || previous.colorRulesEnabled != next.colorRulesEnabled) {
                check(NativeEngine.setColorRules(sessionPtr, p.ruleExpressions()))
            }
            if (sessionPtr != 0L) {
                if (previous.nameResolutionEnabled != next.nameResolutionEnabled) {
                    setNameResolutionEnabled(p.nameResolutionEnabled)
                }
                if (previous.rtpHeuristicEnabled != next.rtpHeuristicEnabled) {
                    check(setRtpHeuristicEnabled(p.rtpHeuristicEnabled).isSuccess)
                }
                if (previous.espDecryptionMode != next.espDecryptionMode ||
                    (decodersChanged && p.espDecryptionMode == EspDecryptionMode.Probe)) {
                    check(setEspDecryptionMode(p.espDecryptionMode).isSuccess)
                }
            }
            setTimeDisplayFormat(p.timeDisplayFormat)
        }
        try {
            install(next)
            commit()
        } catch (failure: Exception) {
            try { install(previous) } catch (_: Exception) { closeFile() }
            throw failure
        }
    }

    fun setColors(expressions: String) = analysisGate.exclusive {
        sessionPtr == 0L || NativeEngine.setColorRules(sessionPtr, expressions)
    }

    fun getSummaryCacheStats(): SummaryCacheStats {
        return analysisGate.read {
            if (sessionPtr == 0L) return@read SummaryCacheStats()
            val json = JSONObject(NativeEngine.getSummaryCacheStats(sessionPtr))
            return@read SummaryCacheStats(
                frames = json.optInt("frames", 0),
                valid = json.optInt("valid", 0),
                hits = json.optLong("hits", 0L),
                misses = json.optLong("misses", 0L)
            )
        }
    }

    override fun getFirstPacketTimestamp(): Double = firstPacketTimestamp

    override fun getRawPacketSummaries(start: Int, count: Int): List<PacketSummary> {
        return analysisGate.read {
            if (sessionPtr == 0L || start < 0 || count <= 0) return@read emptyList()
            val coreSummaries = NativeEngine.getPacketSummaries(sessionPtr, start, count)
            return@read coreSummaries.filterNotNull().map { core ->
                PacketSummary(
                    frameNumber = core.num.toLong(),
                    time = String.format(Locale.US, "%.6f", core.time),
                    source = core.source,
                    destination = core.destination,
                    protocol = core.protocol,
                    length = core.length,
                    sourcePort = core.sourcePort.takeIf { it >= 0 },
                    destinationPort = core.destinationPort.takeIf { it >= 0 },
                    info = core.info,
                    interfaceId = core.interfaceId.takeIf { it >= 0 },
                    interfaceName = core.interfaceName.takeIf { it.isNotBlank() },
                    ruleId = core.ruleId,
                    displayNanos = core.displayNanos,
                    referenceNanos = core.referenceNanos,
                    timeReference = core.timeReference,
                    columnText = core.columnText
                )
            }
        }
    }

    /**
     * Read a page through the Native Scoped Query API when the loaded JNI
     * library provides it.  A null result means the symbol is unavailable or
     * the response could not be decoded, which lets the Agent repository use
     * its Filter Lease compatibility path.
     */
    override fun queryPacketSummariesScoped(
        filter: String,
        start: Int,
        count: Int
    ): ScopedPacketSummaryQuery? {
        return analysisGate.read {
            if (sessionPtr == 0L || start < 0 || count <= 0) return@read null
            val boundedCount = count.coerceIn(1, 100)
            val response = runCatching {
                NativeEngine.queryPacketSummaries(
                    sessionPtr = sessionPtr,
                    displayFilter = filter.trim(),
                    start = start,
                    count = boundedCount
                )
            }.getOrNull() ?: return@read null
            return@read runCatching { parseScopedPacketSummaryQuery(JSONObject(response), start) }
                .getOrNull()
        }
    }

    /** Kept internal so the Native/Kotlin JSON contract can be tested without JNI. */
    internal fun parseScopedPacketSummaryQuery(
        json: JSONObject,
        requestedOffset: Int = 0
    ): ScopedPacketSummaryQuery {
        val itemsJson = json.optJSONArray("items")
        val items = buildList {
            if (itemsJson != null) {
                for (index in 0 until itemsJson.length()) {
                    val item = itemsJson.optJSONObject(index) ?: continue
                    add(
                        PacketSummary(
                            frameNumber = item.optLong("frameNumber", item.optLong("num")),
                            time = String.format(
                                Locale.US,
                                "%.6f",
                                item.optDouble("time", item.optDouble("timestamp", 0.0))
                            ),
                            source = item.optString("source"),
                            destination = item.optString("destination"),
                            protocol = item.optString("protocol"),
                            length = item.optInt("length", 0),
                            sourcePort = item.optInt("sourcePort", -1).takeIf { it >= 0 },
                            destinationPort = item.optInt("destinationPort", -1)
                                .takeIf { it >= 0 },
                            info = item.optString("info"),
                            interfaceId = item.optInt("interfaceId", -1).takeIf { it >= 0 },
                            interfaceName = item.optString("interfaceName")
                                .takeIf { it.isNotBlank() }
                        )
                    )
                }
            }
        }
        val offset = json.optInt("offset", requestedOffset).coerceAtLeast(0)
        return ScopedPacketSummaryQuery(
            success = json.optBoolean("success", false),
            error = json.optString("error").ifBlank { null },
            items = items,
            offset = offset,
            returned = json.optInt("returned", items.size).coerceAtLeast(0),
            total = json.optInt("total", items.size).coerceAtLeast(0),
            truncated = json.optBoolean("truncated", false),
            cancelled = json.optBoolean("cancelled", false),
            queryVersion = json.optString("queryVersion")
        )
    }

    fun setTimeDisplayFormat(format: TimeDisplayFormat) {
        timeDisplayFormat = format
    }

    override fun getPacketDetails(frameNumber: Long): ProtocolNode? {
        return analysisGate.read {
            if (sessionPtr == 0L) return@read null
            val index = packetIndex(frameNumber)
            val jsonString = NativeEngine.getPacketDetails(sessionPtr, index)
            if (jsonString.isEmpty()) return@read null

            return@read try {
                val json = JSONObject(jsonString)
                // JNI returns an empty object when the frame cannot be dissected.
                if (json.length() == 0) null else parseProtocolNode(json)
            } catch (e: Exception) {
                null
            }
        }
    }

    /**
     * TLS-313: the frame's tree and data sources from one dissection, or null
     * when the snapshot cannot be produced.  A stale or unavailable analysis is
     * "unknown", not "no decrypted sources", so the caller falls back to the
     * plain tree and the ordinary field policy.
     */
    override fun currentPacketDetailSnapshot(frameNumber: Long): PacketDetailSnapshot? =
        try {
            getPacketDetailSnapshot(frameNumber)
        } catch (_: StaleCaptureAnalysisException) {
            null
        } catch (_: PacketDataSourceException) {
            null
        } catch (_: IllegalStateException) {
            null
        }

    override fun tlsDecryptionConfigured(): Boolean = currentAnalysisRevision().configured || protocolKeysActive

    /** Tree and descriptors always refer to the same dissection. No implicit range recovery here. */
    fun getPacketDetailSnapshot(
        frameNumber: Long,
        expectedAnalysis: CaptureAnalysisRevision = currentAnalysisRevision()
    ): PacketDetailSnapshot = analysisGate.read {
        if (!isAnalysisCurrent(expectedAnalysis)) throw StaleCaptureAnalysisException()
        // Other readers may evict between the two JNI calls. Retry the entire detail once.
        repeat(2) { attempt ->
            try {
                val json = try { JSONObject(NativeEngine.getPacketDetails(sessionPtr, packetIndex(frameNumber))) }
                catch (_: Exception) { throw PacketDataSourceException("INVALID_RESPONSE") }
                if (json.length() == 0) throw PacketDataSourceException("NOT_READY")
                val snapshot = PacketDataSourceParser.detailRef(json, frameNumber, expectedAnalysis.dissectionGeneration)
                val sources = snapshot?.let { getPacketDataSources(it, expectedAnalysis) }.orEmpty()
                return@read PacketDetailSnapshot(frameNumber, parseProtocolNode(json), snapshot, sources)
            } catch (e: PacketDataSourceException) {
                if (e.errorCode != "STALE_GENERATION" || attempt != 0) throw e
            }
        }
        throw PacketDataSourceException("STALE_GENERATION")
    }

    fun getPacketDataSources(
        snapshot: PacketDataSnapshotRef, expectedAnalysis: CaptureAnalysisRevision
    ): List<PacketDataSourceDescriptor> = analysisGate.read {
        checkDataSnapshot(snapshot, expectedAnalysis)
        PacketDataSourceParser.sources(
            NativeEngine.getPacketDataSources(sessionPtr, snapshot.snapshotId, snapshot.dissectionGeneration), snapshot
        )
    }

    fun readPacketDataSource(
        snapshot: PacketDataSnapshotRef, source: PacketDataSourceDescriptor, offset: Int, length: Int,
        expectedAnalysis: CaptureAnalysisRevision
    ): PacketDataSourceChunk = analysisGate.read {
        checkDataSnapshot(snapshot, expectedAnalysis)
        PacketDataSourceParser.validateRange(source, offset, length)
        PacketDataSourceParser.chunk(
            NativeEngine.readPacketDataSource(
                sessionPtr, snapshot.snapshotId, source.id, offset, length, snapshot.dissectionGeneration
            ), snapshot, source, offset, length
        )
    }

    private fun checkDataSnapshot(snapshot: PacketDataSnapshotRef, expected: CaptureAnalysisRevision) {
        if (!isAnalysisCurrent(expected)) throw StaleCaptureAnalysisException()
        if (snapshot.dissectionGeneration != expected.dissectionGeneration) {
            throw PacketDataSourceException("STALE_GENERATION")
        }
    }

    /** User frame numbers are 1-based; callers never convert before entering the repository. */
    internal fun packetIndex(frameNumber: Long): Int {
        require(frameNumber in 1..Int.MAX_VALUE.toLong()) { "Invalid frame number." }
        return (frameNumber - 1).toInt()
    }

    fun getPacketFollowFilters(frameNumber: Long): PacketFollowFilters {
        return analysisGate.read {
            val root = getPacketDetails(frameNumber)
                ?: throw IllegalStateException("Packet details are not available.")
            return@read PacketFollowFilters(
                sipCall = root.findDisplayFilter("sip.Call-ID"),
                udpStream = root.findDisplayFilter("udp.stream"),
                tcpStream = root.findDisplayFilter("tcp.stream")
            )
        }
    }

    fun getPacketBytes(frameNumber: Long): ByteArray {
        return analysisGate.read {
            if (sessionPtr == 0L) return@read ByteArray(0)
            return@read NativeEngine.getPacketBytes(sessionPtr, packetIndex(frameNumber))
        }
    }

    fun getHttpObjects(): List<HttpObjectEntry> = scanHttp().objects

    fun scanHttp(): HttpObjectsResult {
        return analysisGate.read {
            if (sessionPtr == 0L) throw IllegalStateException("No capture is open.")
            val json = JSONObject(NativeEngine.getHttpObjects(sessionPtr))
            val objects = json.optJSONArray("objects")
            val entries = buildList {
                if (objects == null) return@buildList
                for (index in 0 until objects.length()) {
                    val item = objects.getJSONObject(index)
                    add(
                        HttpObjectEntry(
                            id = item.optInt("id", index),
                            frameNumber = item.optLong("frameNumber"),
                            hostname = item.optString("hostname"),
                            contentType = item.optString("contentType")
                                .substringBefore(';')
                                .trim()
                                .ifBlank { "application/octet-stream" },
                            filename = item.optString("filename")
                                .ifBlank { "http-object-${item.optLong("frameNumber")}-${index + 1}" },
                            size = item.optLong("size")
                        )
                    )
                }
            }
            val http2Present = json.optBoolean("http2Present")
            val http2Supported = json.optBoolean("http2Supported")
            val nativeError = json.optString("error").takeIf { it.isNotBlank() }
            return@read HttpObjectsResult(
                objects = entries,
                error = nativeError.takeUnless {
                    json.optString("errorCode") == "UNSUPPORTED" && http2Present && !http2Supported
                },
                exchanges = WebExchange.parse(json.optJSONArray("webFrames")),
                webLimited = json.optBoolean("webLimited"),
                http2Present = http2Present,
                http2Supported = http2Supported,
                incomplete = json.optBoolean("incomplete")
            )
        }
    }

    fun getHttpObjectPayload(
        objectId: Int,
        expectedAnalysis: CaptureAnalysisRevision = currentAnalysisRevision()
    ): ByteArray {
        return analysisGate.read {
            if (!isAnalysisCurrent(expectedAnalysis)) throw StaleCaptureAnalysisException()
            if (sessionPtr == 0L) throw IllegalStateException("No capture is open.")
            return@read NativeEngine.getHttpObjectPayload(sessionPtr, objectId)
        }
    }

    override fun applyDisplayFilter(
        filter: String,
        expectedSessionHandle: Long
    ): DisplayFilterResult {
        return analysisGate.read {
            if (sessionPtr == 0L || sessionPtr != expectedSessionHandle) {
                return@read DisplayFilterResult(success = false, filteredCount = 0, error = "No capture is open.")
            }
            val json = JSONObject(NativeEngine.applyDisplayFilter(sessionPtr, filter.trim()))
            val success = json.optBoolean("success", false)
            val error = json.optString("error").ifBlank { null }
            val count = json.optInt("count", getVisibleFrameCount())
            if (success) activeDisplayFilter = filter.trim()
            return@read DisplayFilterResult(success = success, filteredCount = count, error = error)
        }
    }

    /** Backward-compatible entry point for non-coordinated legacy callers. */
    fun applyDisplayFilter(filter: String): DisplayFilterResult =
        applyDisplayFilter(filter, sessionPtr)

    override fun validateDisplayFilter(filter: String): Result<Unit> {
        return analysisGate.read {
            if (sessionPtr == 0L) return@read Result.failure(IllegalStateException("No capture is open."))
            val json = JSONObject(NativeEngine.validateDisplayFilter(sessionPtr, filter.trim()))
            return@read if (json.optBoolean("success", false)) {
                Result.success(Unit)
            } else {
                Result.failure(IllegalArgumentException(json.optString("error").ifBlank { "Invalid display filter." }))
            }
        }
    }

    fun searchPackets(mode: PacketSearchMode, query: String): List<Long> {
        return analysisGate.read {
            if (sessionPtr == 0L || query.isBlank()) return@read emptyList()
            return@read NativeEngine.searchPackets(sessionPtr, mode.nativeName, query.trim()).map { it.toLong() }
        }
    }

    override fun searchPacketFrames(mode: PacketSearchMode, query: String): List<Long> =
        searchPackets(mode, query)

    override fun getExpertInfoSummary(): ExpertInfoSummary = analysisGate.read {
        if (sessionPtr == 0L) ExpertInfoSummary()
        else parseExpertSummary(JSONObject(NativeEngine.getExpertInfoSummary(sessionPtr)))
    }

    private fun parseExpertSummary(json: JSONObject): ExpertInfoSummary {
        val items = json.optJSONArray("items").toExpertItems()
        return ExpertInfoSummary(
            warningPackets = json.optInt("warnings", 0), errorPackets = json.optInt("errors", 0),
            items = items, totalItems = json.optInt("totalItems", items.size),
            truncated = json.optBoolean("truncated", false)
        )
    }

    internal fun registerExpert(snapshot: VisibleReadSnapshot): ExpertRead {
        val handle = snapshot.session.sessionHandle
        fun checkSnapshot() {
            if (handle != sessionPtr || !isAnalysisCurrent(snapshot.analysis)) throw ExpertFailure(-1)
        }
        val v2 = usesScopedReads(handle)
        val id = if (v2) analysisGate.read {
            checkSnapshot() // A waiting close bars registration, not just the later scan.
            NativeEngine.registerExpert(handle, NativeEngine.READ_VISIBLE, snapshot.filter)
                .also { if (it <= 0L) throw ExpertFailure(it.toInt()) }
        } else {
            checkSnapshot()
            0L
        }
        return object : ExpertRead {
            override suspend fun read(parameter: Unit) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                analysisGate.read {
                    checkSnapshot()
                    val json = JSONObject(if (v2) NativeEngine.getExpertInfoSummaryV2(handle, id, NativeEngine.READ_VISIBLE)
                        else NativeEngine.getExpertInfoSummary(handle))
                    if (json.has("expertStatus")) throw ExpertFailure(json.getInt("expertStatus"))
                    if (json.optBoolean("cancelled")) throw ExpertFailure(-4)
                    val result = parseExpertSummary(json)
                    if (v2) {
                        val status = NativeEngine.expertStatus(handle, id)
                        if (status < 0) throw ExpertFailure(status)
                    }
                    result
                }
            }
            override fun cancel() { if (v2) NativeEngine.cancelExpertOperation(handle, id) }
            override fun finish() { if (v2) NativeEngine.finishExpertOperation(handle, id) }
        }
    }

    /**
     * Explicit plaintext access for the TLS UI. Not part of AgentReadSession.
     * Run on IO; cancel through cancelLongRunningOperations, then reject late results
     * with isAnalysisCurrent(expectedAnalysis) before publishing them to a UI.
     */
    fun followTlsStream(
        frameNumber: Long,
        expectedAnalysis: CaptureAnalysisRevision,
        maxBytes: Int = TLS_FOLLOW_PREVIEW_LIMIT
    ): TlsFollowResult = analysisGate.read {
        if (!isAnalysisCurrent(expectedAnalysis)) throw StaleCaptureAnalysisException()
        TlsFollowParser.validateRequest(expectedAnalysis.dissectionGeneration, maxBytes)
        val result = TlsFollowParser.parse(
            NativeEngine.followTlsStream(sessionPtr, packetIndex(frameNumber),
                expectedAnalysis.dissectionGeneration, maxBytes),
            expectedAnalysis.dissectionGeneration, maxBytes
        )
        if (!isAnalysisCurrent(expectedAnalysis)) throw StaleCaptureAnalysisException()
        result
    }

    /**
     * A one-byte probe validates the connection and actual follower readiness, including
     * when an ACK/response contains no TLS tree. It still scans complete context on IO.
     * Do not retain that preview or equate configured secrets with decrypted data.
     */
    fun getPacketTlsFollowAction(
        frameNumber: Long, expectedAnalysis: CaptureAnalysisRevision
    ): PacketTlsFollowAction {
        val preview = followTlsStream(frameNumber, expectedAnalysis, maxBytes = 1)
        return try { PacketTlsFollowAction.fromResult(preview) }
        finally { preview.records.forEach { it.bytes.fill(0) } }
    }

    /**
     * TLS-308: bounded full-stream export. Runs under the same analysis read gate as
     * [followTlsStream] so the session/generation lease is held for the whole native write, and
     * rejects a changed analysis before and after. It never grows the preview's JSON budget: the
     * native side streams the plaintext to [outputPath] in bounded chunks and, on cancellation or
     * failure, removes the partial file. Call on IO; on a thrown [TlsFollowException] or a failed
     * result the caller must not keep [outputPath].
     */
    fun exportTlsFollowStream(
        frameNumber: Long,
        expectedAnalysis: CaptureAnalysisRevision,
        outputPath: String
    ): TlsFollowExportResult = analysisGate.read {
        if (!isAnalysisCurrent(expectedAnalysis)) throw StaleCaptureAnalysisException()
        val result = TlsFollowParser.parseExport(
            NativeEngine.exportTlsFollowStream(sessionPtr, packetIndex(frameNumber),
                expectedAnalysis.dissectionGeneration, outputPath, TLS_FOLLOW_EXPORT_LIMIT),
            expectedAnalysis.dissectionGeneration, TLS_FOLLOW_EXPORT_LIMIT
        )
        if (!isAnalysisCurrent(expectedAnalysis)) throw StaleCaptureAnalysisException()
        result
    }

    override fun followStream(frameNumber: Long, protocol: String): FollowStreamResult {
        return analysisGate.read {
            if (sessionPtr == 0L) {
                return@read FollowStreamResult(protocol = protocol, streamId = -1, records = emptyList(), error = "No capture is open.")
            }
            val json = JSONObject(NativeEngine.followStream(sessionPtr, (frameNumber - 1).toInt(), protocol.lowercase()))
            val recordsJson = json.optJSONArray("records")
            val records = buildList {
                if (recordsJson != null) {
                    for (i in 0 until recordsJson.length()) {
                        val item = recordsJson.getJSONObject(i)
                        add(
                            FollowStreamRecord(
                                frameNumber = item.optLong("frameNumber"),
                                direction = item.optString("direction"),
                                source = item.optString("source"),
                                destination = item.optString("destination"),
                                length = item.optInt("length"),
                                payload = item.optBoolean("payload", false),
                                text = item.optString("text", item.optString("ascii")),
                                ascii = item.optString("ascii"),
                                hex = item.optString("hex")
                            )
                        )
                    }
                }
            }
            return@read FollowStreamResult(
                protocol = json.optString("protocol", protocol),
                streamId = json.optInt("streamId", -1),
                records = records,
                scope = json.optString("scope", "current filtered packet set"),
                directionKnown = json.optBoolean("directionKnown", false),
                error = json.optString("error").ifBlank { null }
            )
        }
    }

    fun setNameResolutionEnabled(enabled: Boolean) {
        return tlsTransaction.changeDissectionSettings {
            if (sessionPtr != 0L) NativeEngine.setNameResolutionEnabled(sessionPtr, enabled)
        }
    }

    /**
     * Enables/disables the process-wide RTP heuristics (RTP1-KT-03).
     *
     * Unlike name resolution this is not session-scoped: like Decode As it is a
     * process-wide native setting, so it must not be keyed on [sessionPtr].
     */
    fun setRtpHeuristicEnabled(enabled: Boolean): RtpHeuristicResult {
        return tlsTransaction.changeDissectionSettings {
            val root = runCatching { JSONObject(NativeEngine.setRtpHeuristicEnabled(enabled)) }.getOrNull()
                ?: return@changeDissectionSettings RtpHeuristicResult(enabled = enabled, error = "Malformed RTP heuristic response.")
            return@changeDissectionSettings RtpHeuristicResult(
                enabled = root.optBoolean("enabled", enabled),
                error = root.optString("error", "")
            )
        }
    }

    /**
     * Applies the process-wide ESP NULL-encryption decryption policy.
     *
     * `Probe` has to sample the open capture, so [sessionPtr] is handed in; with
     * no capture open the native side probes nothing and reports
     * `enabled = false`. Like the RTP heuristics this is a process-wide native
     * setting, so the reply — not the request — decides the effective state.
     */
    fun setEspDecryptionMode(mode: EspDecryptionMode): EspDecryptionResult {
        return tlsTransaction.changeDissectionSettings {
            val root = runCatching {
                JSONObject(NativeEngine.setEspDecryptionMode(sessionPtr, mode.nativeValue))
            }.getOrNull() ?: return@changeDissectionSettings EspDecryptionResult(
                mode = mode,
                enabled = false,
                decoded = false,
                framesScanned = 0,
                error = "Malformed ESP decryption response."
            )
            return@changeDissectionSettings EspDecryptionResult(
                mode = mode,
                enabled = root.optBoolean("enabled", false),
                decoded = root.optBoolean("decoded", false),
                framesScanned = root.optInt("framesScanned", 0),
                error = root.optString("error", "")
            )
        }
    }

    @Synchronized
    fun applyDecodeAsRule(
        rule: DecodeAsRule,
        expectedSessionHandle: Long = sessionPtr
    ): DisplayFilterResult {
        return tlsTransaction.changeDissectionSettings {
            if (sessionPtr == 0L || sessionPtr != expectedSessionHandle) {
                return@changeDissectionSettings DisplayFilterResult(success = false, filteredCount = 0, error = "No capture is open.")
            }
            if (rule.protocol.isBlank() || rule.ports.isEmpty()) {
                return@changeDissectionSettings DisplayFilterResult(success = false, filteredCount = getVisibleFrameCount(), error = "Protocol and port are required.")
            }

            for (port in rule.ports) {
                val json = JSONObject(NativeEngine.applyDecodeAs(sessionPtr, rule.transport.nativeTable, port, rule.protocol.trim()))
                if (!json.optBoolean("success", false)) {
                    return@changeDissectionSettings DisplayFilterResult(
                        success = false,
                        filteredCount = getVisibleFrameCount(),
                        error = json.optString("error").ifBlank { "Unable to apply Decode As rule." }
                    )
                }
                appliedDecodeAsEntries += rule.transport.nativeTable to port
            }
            return@changeDissectionSettings DisplayFilterResult(success = true, filteredCount = getVisibleFrameCount())
        }
    }

    @Synchronized
    fun resetDecodeAsRule(
        rule: DecodeAsRule,
        expectedSessionHandle: Long = sessionPtr
    ) {
        return tlsTransaction.changeDissectionSettings {
            if (sessionPtr == 0L || sessionPtr != expectedSessionHandle) return@changeDissectionSettings
            rule.ports.forEach { port ->
                NativeEngine.resetDecodeAs(sessionPtr, rule.transport.nativeTable, port)
                appliedDecodeAsEntries -= rule.transport.nativeTable to port
            }
        }
    }

    fun exportPacketDetailsText(frameNumber: Long, output: OutputStream) {
        return analysisGate.read {
            val root = getPacketDetails(frameNumber) ?: throw IllegalStateException("Packet details are not available.")
            output.writer(Charsets.UTF_8).use { writer ->
                writer.appendLine("Packet $frameNumber")
                writer.appendLine()
                renderProtocolNode(root, writer::appendLine)
            }
        }
    }

    fun exportPacketBytesHex(frameNumber: Long, range: IntRange?, output: OutputStream) {
        return analysisGate.read {
            val bytes = getPacketBytes(frameNumber).selectedRange(range)
            output.writer(Charsets.UTF_8).use { writer ->
                var offset = range?.first?.coerceAtLeast(0) ?: 0
                bytes.asIterable().chunked(16).forEach { row ->
                    val hex = row.joinToString(" ") { "%02X".format(it.toInt() and 0xff) }
                    val ascii = row.joinToString("") { byte ->
                        val value = byte.toInt() and 0xff
                        if (value in 32..126) value.toChar().toString() else "."
                    }
                    writer.appendLine("%08X  %-47s  %s".format(offset, hex, ascii))
                    offset += row.size
                }
            }
        }
    }

    fun exportFilteredCapture(outputFile: File) {
        return analysisGate.read {
            if (sessionPtr == 0L) throw IllegalStateException("No capture is open.")
            val result = JSONObject(NativeEngine.exportVisibleCapture(sessionPtr, outputFile.absolutePath))
            if (!result.optBoolean("success", false)) {
                throw IllegalStateException(result.optString("error").ifBlank { "Unable to export capture." })
            }
        }
    }

    internal fun exportFilteredTimeline(output: File, expected: FileSessionInfo, check: () -> Unit = {}) = analysisGate.read {
        check()
        kotlin.check(sessionPtr != 0L && currentFile === expected && expected.cellularTimeline) {
            "The open timeline has changed."
        }
        val indices = NativeEngine.timelineExportIndices(sessionPtr, CellularTimeline.MAX_FRAMES)
            ?: throw IllegalStateException("No timeline frames available to export, or selection was cancelled.")
        CellularTimeline.filter(File(expected.localPath), output, indices, expected.frameCount, check)
    }

    internal fun registerFlowGraph(snapshot: VisibleReadSnapshot): VisibleRead<FlowRequest, FlowGraph> {
        val handle = snapshot.session.sessionHandle
        val id = NativeEngine.registerFlowGraph(handle, snapshot.filter)
        check(id > 0)
        return object : VisibleRead<FlowRequest, FlowGraph> {
            override suspend fun read(parameter: FlowRequest) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                val result = analysisGate.read {
                    check(handle == sessionPtr && isAnalysisCurrent(snapshot.analysis))
                    NativeEngine.buildFlowGraph(handle, parameter.mode.key, selection = parameter.selection, id = id)
                }
                decodeFlowGraph(JSONObject(result))
            }

            override fun cancel() = NativeEngine.cancelFlowGraph(handle, id)
            override fun finish() = NativeEngine.finishFlowGraph(handle, id)
        }
    }

    private fun decodeFlowGraph(root: JSONObject): FlowGraph {
        check(!root.optBoolean("cancelled") && !root.has("error"))
        val labels = root.getJSONArray("nodes")
        val nodes = List(labels.length()) { labels.getString(it) }
        val events = root.getJSONArray("events")
        return FlowGraph(
            nodes = nodes,
            events = List(events.length()) { index ->
                val row = events.getJSONObject(index)
                FlowEvent(
                    frameNumber = row.getLong("frameNumber"),
                    relTimeSec = row.getDouble("relTimeSec"),
                    srcNode = row.getInt("srcNode").also { check(it in nodes.indices) },
                    dstNode = row.getInt("dstNode").also { check(it in nodes.indices) },
                    protocol = row.getString("protocol"),
                    summary = row.getString("summary"),
                    severity = row.getString("severity"),
                    peerFrame = row.optLong("peerFrame").takeIf { it > 0L },
                    latencyMs = row.optDouble("latencyMs").takeIf { it.isFinite() }
                )
            },
            nodesMerged = root.getBoolean("nodesMerged"),
            eventsTruncated = root.getBoolean("eventsTruncated")
        )
    }

    internal fun registerTcpStreamGraph(
        snapshot: VisibleReadSnapshot
    ): VisibleRead<TcpGraphRequest, TcpStreamGraph> {
        val handle = snapshot.session.sessionHandle
        val id = analysisGate.read {
            check(handle == sessionPtr && isAnalysisCurrent(snapshot.analysis))
            NativeEngine.registerTcpStreamGraph(handle, snapshot.filter).also { check(it > 0L) }
        }
        return object : VisibleRead<TcpGraphRequest, TcpStreamGraph> {
            override suspend fun read(parameter: TcpGraphRequest) =
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    val result = analysisGate.read {
                        check(handle == sessionPtr && isAnalysisCurrent(snapshot.analysis))
                        NativeEngine.buildTcpStreamGraph(
                            sessionPtr = handle,
                            streamIndex = parameter.streamIndex,
                            direction = parameter.direction,
                            maxPoints = parameter.maxPoints,
                            selection = parameter.selection,
                            id = id
                        )
                    }
                    decodeTcpStreamGraph(JSONObject(result))
                }

            override fun cancel() = NativeEngine.cancelTcpStreamGraph(handle, id)
            override fun finish() = NativeEngine.finishTcpStreamGraph(handle, id)
        }
    }

    internal fun decodeTcpStreamGraph(root: JSONObject): TcpStreamGraph {
        if (root.optBoolean("cancelled")) throw NativeOperationCancelledException()
        root.optString("error").takeIf { it.isNotBlank() }?.let { throw IllegalStateException(it) }
        val rttSummaryObj = root.optJSONObject("rttSummary") ?: JSONObject()
        return TcpStreamGraph(
            streamIndex = root.getInt("streamIndex"),
            direction = root.optInt("direction", 0),
            clientEndpoint = root.optString("clientEndpoint"),
            serverEndpoint = root.optString("serverEndpoint"),
            totalFrames = root.optInt("totalFrames", 0),
            directionFrames = root.optInt("directionFrames", 0),
            relativeSeqEnabled = root.optBoolean("relativeSeqEnabled", true),
            hasCapturedLoss = root.optBoolean("hasCapturedLoss", false),
            missingHandshake = root.optBoolean("missingHandshake", false),
            downsampled = root.optBoolean("downsampled", false),
            stevens = root.optJSONArray("stevens").mapObjects { item ->
                TcpStreamPoint(
                    frameNumber = item.getLong("frameNumber"),
                    relTimeSec = item.getDouble("relTimeSec"),
                    seq = item.getLong("seq"),
                    len = item.optInt("len", 0)
                )
            },
            anomalies = root.optJSONArray("anomalies").mapObjects { item ->
                TcpAnomalyPoint(
                    frameNumber = item.getLong("frameNumber"),
                    relTimeSec = item.getDouble("relTimeSec"),
                    seq = item.getLong("seq"),
                    kind = item.getString("kind")
                )
            },
            throughput = root.optJSONArray("throughput").mapObjects { item ->
                TcpThroughputPoint(
                    frameNumber = item.getLong("frameNumber"),
                    relTimeSec = item.getDouble("relTimeSec"),
                    bps = item.getDouble("bps"),
                    avgBps = item.getDouble("avgBps")
                )
            },
            rtt = root.optJSONArray("rtt").mapObjects { item ->
                TcpRttPoint(
                    frameNumber = item.getLong("frameNumber"),
                    relTimeSec = item.getDouble("relTimeSec"),
                    rttMs = item.getDouble("rttMs")
                )
            },
            rttSummary = TcpRttSummary(
                count = rttSummaryObj.optInt("count", 0),
                minMs = rttSummaryObj.optDouble("minMs", 0.0),
                maxMs = rttSummaryObj.optDouble("maxMs", 0.0),
                avgMs = rttSummaryObj.optDouble("avgMs", 0.0),
                p50Ms = rttSummaryObj.optDouble("p50Ms", 0.0),
                p95Ms = rttSummaryObj.optDouble("p95Ms", 0.0)
            ),
            window = root.optJSONArray("window").mapObjects { item ->
                TcpWindowPoint(
                    frameNumber = item.getLong("frameNumber"),
                    relTimeSec = item.getDouble("relTimeSec"),
                    windowBytes = item.getLong("windowBytes"),
                    bytesInFlight = item.optLong("bytesInFlight", 0L),
                    scaleFactor = item.optInt("scaleFactor", -1)
                )
            }
        )
    }

    internal fun registerSrt(snapshot: VisibleReadSnapshot): VisibleRead<Unit, SrtReport> {
        val handle = snapshot.session.sessionHandle
        val id = analysisGate.read {
            check(handle == sessionPtr && isAnalysisCurrent(snapshot.analysis))
            NativeEngine.registerSrt(handle, snapshot.filter).also { check(it > 0L) }
        }
        return object : VisibleRead<Unit, SrtReport> {
            override suspend fun read(parameter: Unit) =
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    val result = analysisGate.read {
                        check(handle == sessionPtr && isAnalysisCurrent(snapshot.analysis))
                        NativeEngine.buildServiceResponseTime(handle, id)
                    }
                    decodeSrtReport(JSONObject(result))
                }

            override fun cancel() = NativeEngine.cancelSrt(handle, id)
            override fun finish() = NativeEngine.finishSrt(handle, id)
        }
    }

    internal fun registerCellularRrc(snapshot: VisibleReadSnapshot): VisibleRead<Unit, CellularRrcReport> {
        val handle = snapshot.session.sessionHandle
        val id = analysisGate.read {
            check(handle == sessionPtr && isAnalysisCurrent(snapshot.analysis))
            NativeEngine.registerCellularRrc(handle, snapshot.filter).also { check(it > 0L) }
        }
        return object : VisibleRead<Unit, CellularRrcReport> {
            override suspend fun read(parameter: Unit) =
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    val result = analysisGate.read {
                        check(handle == sessionPtr && isAnalysisCurrent(snapshot.analysis))
                        NativeEngine.buildCellularRrcMetrics(sessionPtr = handle, id = id)
                    }
                    decodeCellularRrcReport(JSONObject(result))
                }

            override fun cancel() = NativeEngine.cancelCellularRrc(handle, id)
            override fun finish() = NativeEngine.finishCellularRrc(handle, id)
        }
    }

    internal fun decodeCellularRrcReport(root: JSONObject): CellularRrcReport {
        if (root.optBoolean("cancelled")) throw NativeOperationCancelledException()
        root.optString("error").takeIf { it.isNotBlank() }?.let { throw IllegalStateException(it) }

        val samplesArray = root.optJSONArray("samples")
        val samples = buildList {
            if (samplesArray != null) {
                for (index in 0 until samplesArray.length()) {
                    val item = samplesArray.optJSONObject(index) ?: continue
                    val rat = CellularRat.fromWire(item.optNullableString("rat")) ?: continue
                    val frameNumber = item.optLong("frameNumber", 0L)
                    if (frameNumber <= 0L) continue
                    val relTimeSec = item.optDouble("relTimeSec", Double.NaN)
                    if (!relTimeSec.isFinite()) continue
                    val rsrp = item.optNullableInt("rsrpIndex")
                        ?.let { CellularRrcRadioMath.convert(rat, RrcMetricKind.RSRP, it) }
                    val rsrq = item.optNullableInt("rsrqIndex")
                        ?.let { CellularRrcRadioMath.convert(rat, RrcMetricKind.RSRQ, it) }
                    val sinr = item.optNullableInt("sinrIndex")
                        ?.let { CellularRrcRadioMath.convert(rat, RrcMetricKind.SINR, it) }
                    if (rsrp == null && rsrq == null && sinr == null) continue
                    add(
                        RrcMeasurementSample(
                            frameNumber = frameNumber,
                            relTimeSec = relTimeSec,
                            rat = rat,
                            isServing = item.optBoolean("isServing", false),
                            pci = item.optNullableInt("pci"),
                            arfcn = item.optNullableInt("arfcn"),
                            rsrpIndex = rsrp?.rawIndex,
                            rsrpDbm = rsrp?.value,
                            rsrqIndex = rsrq?.rawIndex,
                            rsrqDb = rsrq?.value,
                            sinrIndex = sinr?.rawIndex,
                            sinrDb = sinr?.value,
                            fieldAbbrev = item.optString("fieldAbbrev")
                        )
                    )
                }
            }
        }

        val eventsArray = root.optJSONArray("events")
        val events = buildList {
            if (eventsArray != null) {
                for (index in 0 until eventsArray.length()) {
                    val item = eventsArray.optJSONObject(index) ?: continue
                    val rat = CellularRat.fromWire(item.optNullableString("rat")) ?: continue
                    val eventType = RrcMobilityEventType.fromWire(item.optNullableString("eventType")) ?: continue
                    val frameNumber = item.optLong("frameNumber", 0L)
                    if (frameNumber <= 0L) continue
                    val relTimeSec = item.optDouble("relTimeSec", Double.NaN)
                    if (!relTimeSec.isFinite()) continue
                    val rsrp = item.optNullableInt("rsrpIndex")
                        ?.let { CellularRrcRadioMath.convert(rat, RrcMetricKind.RSRP, it) }
                    val rsrq = item.optNullableInt("rsrqIndex")
                        ?.let { CellularRrcRadioMath.convert(rat, RrcMetricKind.RSRQ, it) }
                    val sinr = item.optNullableInt("sinrIndex")
                        ?.let { CellularRrcRadioMath.convert(rat, RrcMetricKind.SINR, it) }
                    add(
                        RrcMobilityEvent(
                            frameNumber = frameNumber,
                            relTimeSec = relTimeSec,
                            rat = rat,
                            eventType = eventType,
                            isHandover = item.optBoolean("isHandover", false),
                            isServing = item.optBoolean("isServing", true),
                            pci = item.optNullableInt("pci"),
                            arfcn = item.optNullableInt("arfcn"),
                            measId = item.optNullableInt("measId"),
                            eventTag = item.optNullableString("eventTag"),
                            summary = item.optString("summary"),
                            rsrpIndex = rsrp?.rawIndex,
                            rsrpDbm = rsrp?.value,
                            rsrqIndex = rsrq?.rawIndex,
                            rsrqDb = rsrq?.value,
                            sinrIndex = sinr?.rawIndex,
                            sinrDb = sinr?.value,
                            fieldAbbrev = item.optString("fieldAbbrev")
                        )
                    )
                }
            }
        }

        return CellularRrcReport(
            totalRrcFrames = root.optInt("totalRrcFrames", 0),
            samples = samples,
            events = events,
            samplesTruncated = root.optBoolean("samplesTruncated", false),
            eventsTruncated = root.optBoolean("eventsTruncated", false)
        )
    }

    internal fun decodeSrtReport(root: JSONObject): SrtReport {
        if (root.optBoolean("cancelled")) throw NativeOperationCancelledException()
        root.optString("error").takeIf { it.isNotBlank() }?.let { throw IllegalStateException(it) }
        val tables = root.optJSONArray("tables").mapObjects { tableObj ->
            SrtProtocolTable(
                protocol = tableObj.getString("protocol"),
                totalTransactions = tableObj.optInt("totalTransactions", 0),
                minMs = tableObj.optDouble("minMs", 0.0),
                maxMs = tableObj.optDouble("maxMs", 0.0),
                avgMs = tableObj.optDouble("avgMs", 0.0),
                p50Ms = tableObj.optDouble("p50Ms", 0.0),
                p95Ms = tableObj.optDouble("p95Ms", 0.0),
                histogram = tableObj.optJSONArray("histogram").mapObjects { bucketObj ->
                    SrtHistogramBucket(
                        label = bucketObj.getString("label"),
                        count = bucketObj.optInt("count", 0)
                    )
                },
                procedures = tableObj.optJSONArray("procedures").mapObjects { procObj ->
                    SrtProcedureStat(
                        procedure = procObj.getString("procedure"),
                        count = procObj.optInt("count", 0),
                        minMs = procObj.optDouble("minMs", 0.0),
                        maxMs = procObj.optDouble("maxMs", 0.0),
                        avgMs = procObj.optDouble("avgMs", 0.0),
                        p50Ms = procObj.optDouble("p50Ms", 0.0),
                        p95Ms = procObj.optDouble("p95Ms", 0.0),
                        maxFrameNumber = procObj.optLong("maxFrameNumber", 0L),
                        filter = procObj.optString("filter")
                    )
                }
            )
        }
        return SrtReport(
            totalTransactions = root.optInt("totalTransactions", tables.sumOf { it.totalTransactions }),
            tables = tables
        )
    }

    internal fun registerStatistics(snapshot: VisibleReadSnapshot): StatisticsRead = registerStatistics(snapshot, null)

    internal fun registerStatistics(snapshot: VisibleReadSnapshot, probe: StatisticsJniProbe?): StatisticsRead {
        val handle = snapshot.session.sessionHandle
        fun checkSnapshot() {
            if (handle != sessionPtr || !isAnalysisCurrent(snapshot.analysis)) throw StatisticsFailure(-1)
        }
        // Freeze the choice at openFile. Neither registration nor execution retries on the other backend.
        val v2 = usesScopedReads(handle)
        val id = if (v2) analysisGate.read {
            checkSnapshot()
            NativeEngine.registerStatistics(handle, NativeEngine.READ_VISIBLE, snapshot.filter)
                .also { if (it <= 0L) throw StatisticsFailure(it.toInt()) }
        } else {
            checkSnapshot()
            0L
        }
        return object : StatisticsRead {
            override suspend fun read(bucketSeconds: Double) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                analysisGate.read guarded@{
                    checkSnapshot()
                    if (!v2) return@guarded buildCaptureStatistics(bucketSeconds, probe)
                    val bucket = bucketSeconds.coerceAtLeast(0.001)
                    val json = probe.statisticsResponse { NativeEngine.buildStatisticsV2(handle, id, NativeEngine.READ_VISIBLE, bucket) }
                    decodeStatistics(json) {
                        val code = NativeEngine.statisticsStatus(handle, id)
                        if (code < 0) throw StatisticsFailure(code)
                    }
                }
            }
            override fun cancel() {
                if (v2) NativeEngine.cancelStatisticsOperation(handle, id)
            }
            override fun finish() { if (v2) NativeEngine.finishStatisticsOperation(handle, id) }
        }
    }

    override fun buildCaptureStatistics(bucketSeconds: Double): CaptureStatistics = buildCaptureStatistics(bucketSeconds, null)

    private fun buildCaptureStatistics(bucketSeconds: Double, probe: StatisticsJniProbe?): CaptureStatistics = analysisGate.read {
        val handle = sessionPtr
        if (handle == 0L) return@read CaptureStatistics()
        val bucket = bucketSeconds.coerceAtLeast(0.001)
        decodeStatistics(probe.statisticsResponse { NativeEngine.buildStatistics(handle, bucket) })
    }

    private fun decodeStatistics(json: JSONObject, checkOperation: (() -> Unit)? = null): CaptureStatistics {
        if (json.has("statisticsStatus")) throw StatisticsFailure(json.getInt("statisticsStatus"))
        if (json.optBoolean("cancelled")) throw NativeOperationCancelledException()
        json.optString("error").takeIf { it.isNotBlank() }?.let { throw IllegalStateException(it) }
        val statistics = parseCaptureStatistics(json)
        val summaries = loadVisibleSummaries(checkOperation)
        if (checkOperation != null && summaries.size != statistics.packetCount) {
            checkOperation() // Prefer stale/cancelled over an unexplained short read.
            throw StatisticsFailure(-5)
        }
        val transactions = buildRequestResponseTransactions(summaries)
        checkOperation?.invoke()
        return statistics.copy(dnsTransactions = transactions.first, httpTransactions = transactions.second)
    }

    fun buildCaptureStatistics(): CaptureStatistics = buildCaptureStatistics(1.0)

    /**
     * [PERF-export] T0 基线任务：G4 对拍结果导出（Debug 构建专用）。
     * 让 native 侧把过滤/搜索/统计/Expert/Follow Stream/HTTP 对象/可见帧 pcap
     * 一次性写到 [outputDir]。返回 native 结果 JSON；失败时 success=false。
     */
    fun exportPerfResults(outputDir: String): String {
        return analysisGate.read {
            if (sessionPtr == 0L) return@read """{"success":false,"error":"No capture is open."}"""
            return@read NativeEngine.exportPerfResults(sessionPtr, outputDir)
        }
    }

    override fun buildCommunicationAnalysis(): CommunicationAnalysis {
        return analysisGate.read {
            if (sessionPtr == 0L) return@read CommunicationAnalysis()
            val json = JSONObject(NativeEngine.buildCommunicationAnalysis(sessionPtr))
            if (json.optBoolean("cancelled", false)) {
                throw NativeOperationCancelledException()
            }
            json.optString("error").takeIf { it.isNotBlank() }?.let { throw IllegalStateException(it) }
            return@read parseCommunicationAnalysis(json)
        }
    }

    internal fun buildRecipeMetrics(recipeId: String): JSONObject {
        return analysisGate.read {
            if (sessionPtr == 0L) throw IllegalStateException("No capture is open.")
            val json = JSONObject(NativeEngine.buildRecipeMetrics(sessionPtr, recipeId))
            if (json.optBoolean("cancelled", false)) {
                throw NativeOperationCancelledException()
            }
            json.optString("error").takeIf { it.isNotBlank() }?.let { throw IllegalStateException(it) }
            json
        }
    }

    /** Kept internal so the Native/Kotlin contract can be verified without JNI. */
    internal fun parseCommunicationAnalysis(json: JSONObject): CommunicationAnalysis {
        val sipMessages = json.optJSONArray("sipMessages").mapObjects { item ->
            val cSeqNumber = item.optNullableLong("cSeqNumber")
            val cSeqMethod = item.optNullableString("cSeqMethod")
            val viaBranch = item.optNullableString("viaBranch")
            val fromTag = item.optNullableString("fromTag")
            val toTag = item.optNullableString("toTag")
            val requestUri = item.optNullableString("requestUri")
            val authorizationScheme = item.optNullableString("authorizationScheme")
            val contentType = item.optNullableString("contentType")
            SipMessage(
                frameNumber = item.optLong("frameNumber"),
                time = item.optDouble("time"),
                source = item.optString("source"),
                destination = item.optString("destination"),
                sourcePort = item.optInt("sourcePort").takeIf { it >= 0 },
                destinationPort = item.optInt("destinationPort").takeIf { it >= 0 },
                method = item.optString("method"),
                status = item.optString("status"),
                callId = item.optString("callId"),
                cSeqNumber = cSeqNumber,
                cSeqMethod = cSeqMethod,
                viaBranch = viaBranch,
                fromTag = fromTag,
                toTag = toTag,
                requestUri = requestUri,
                authorizationPresent = item.optBoolean("authorizationPresent", item.optBoolean("hasAuthorization")),
                authorizationScheme = authorizationScheme,
                contentType = contentType,
                fieldPresence = SipMessageFieldPresence(
                    cSeqNumber = item.optBoolean("hasCSeqNumber", cSeqNumber != null),
                    cSeqMethod = item.optBoolean("hasCSeqMethod", cSeqMethod != null),
                    viaBranch = item.optBoolean("hasViaBranch", viaBranch != null),
                    fromTag = item.optBoolean("hasFromTag", fromTag != null),
                    toTag = item.optBoolean("hasToTag", toTag != null),
                    requestUri = item.optBoolean("hasRequestUri", requestUri != null),
                    authorization = item.optBoolean("hasAuthorization", item.optBoolean("authorizationPresent")),
                    contentType = item.optBoolean("hasContentType", contentType != null),
                    sdpDirection = item.optBoolean("hasSdpDirection", item.has("sdpDirection") && !item.isNull("sdpDirection")),
                    sdpPayloadMappings = item.optBoolean(
                        "hasSdpPayloadMappings",
                        (item.optJSONArray("sdpPayloadMappings")?.length() ?: 0) > 0
                    ),
                    sdpOfferAnswerRole = item.optBoolean("hasSdpOfferAnswerRole", item.has("sdpOfferAnswerRole"))
                ),
                info = item.optString("info"),
                sdp = if (item.optBoolean("hasSdp")) {
                    SdpMediaSummary(
                        frameNumber = item.optLong("frameNumber"),
                        connectionAddress = item.optString("sdpConnectionAddress"),
                        mediaType = item.optString("sdpMediaType"),
                        mediaPort = item.optInt("sdpMediaPort").takeIf { it >= 0 },
                        mediaProtocol = item.optString("sdpMediaProtocol"),
                        formats = item.optJSONArray("sdpFormats").toStringList(),
                        codecs = item.optJSONArray("sdpCodecs").toStringList(),
                        direction = SdpMediaDirection.fromWire(item.optNullableString("sdpDirection")),
                        payloadMappings = item.optJSONArray("sdpPayloadMappings").mapObjects { mapping ->
                            SdpPayloadMapping(
                                payloadType = mapping.optNullableInt("payloadType"),
                                encodingName = mapping.optString("encodingName"),
                                clockRate = mapping.optNullableInt("clockRate"),
                                channels = mapping.optNullableInt("channels"),
                                fmtpParameters = mapping.optJSONArray("fmtpParameters").toStringList()
                            )
                        },
                        offerAnswerRole = SdpOfferAnswerRole.fromWire(
                            item.optNullableString("sdpOfferAnswerRole")
                        )
                    )
                } else null
            )
        }
        val rtpPackets = json.optJSONArray("rtpPackets").mapObjects { item ->
            RtpPacketMetric(
                frameNumber = item.optLong("frameNumber"),
                time = item.optDouble("time"),
                source = item.optString("source"),
                destination = item.optString("destination"),
                sourcePort = item.optInt("sourcePort").takeIf { it >= 0 },
                destinationPort = item.optInt("destinationPort").takeIf { it >= 0 },
                sequence = item.optInt("sequence").takeIf { it >= 0 },
                ssrc = item.optLong("ssrc").takeIf { it >= 0 },
                timestamp = item.optLong("timestamp").takeIf { it >= 0 },
                payloadType = item.optInt("payloadType").takeIf { it >= 0 }
            )
        }
        val rtcpPackets = json.optJSONArray("rtcpPackets").mapObjects { item ->
            RtcpPacketMetric(
                frameNumber = item.optLong("frameNumber"),
                time = item.optDouble("time"),
                source = item.optString("source"),
                destination = item.optString("destination"),
                sourcePort = item.optInt("sourcePort").takeIf { it >= 0 },
                destinationPort = item.optInt("destinationPort").takeIf { it >= 0 },
                packetType = item.optInt("packetType").takeIf { it >= 0 },
                senderSsrc = item.optLong("senderSsrc", -1).takeIf { it >= 0 },
                reportedSsrc = item.optLong("reportedSsrc", -1).takeIf { it >= 0 },
                fractionLost = item.optInt("fractionLost").takeIf { it >= 0 },
                cumulativeLost = item.optInt("cumulativeLost", Int.MIN_VALUE).takeIf { it != Int.MIN_VALUE },
                interarrivalJitter = item.optLong("interarrivalJitter").takeIf { it >= 0 }
            )
        }
        val coreMessages = json.optJSONArray("coreMessages").mapObjects { item ->
            val fields = linkedMapOf<String, String>().apply {
                putAll(item.optStringMap("fields"))
                putAll(item.optStringMap("identifiers"))
                putAll(item.optStringMap("identifierFields"))
            }
            CoreSignalMessage(
                frameNumber = item.optLong("frameNumber"),
                time = item.optDouble("time"),
                protocol = item.optString("protocol"),
                source = item.optString("source"),
                destination = item.optString("destination"),
                correlationField = item.optString("correlationField"),
                correlationValue = item.optString("correlationValue"),
                messageType = item.optString("messageType"),
                outcome = item.optString("outcome"),
                info = item.optString("info"),
                procedureType = item.optString("procedureType"),
                commandCode = item.optNullableInt("commandCode"),
                applicationId = item.optNullableLong("applicationId"),
                request = item.optNullableBoolean("request"),
                resultCode = item.optString("resultCode"),
                experimentalResult = item.optString("experimentalResult"),
                originRealm = item.optString("originRealm"),
                destinationRealm = item.optString("destinationRealm"),
                sessionId = item.optString("sessionId"),
                sequenceNumber = item.optNullableLong("sequenceNumber"),
                cause = item.optString("cause"),
                nodeId = item.optString("nodeId"),
                teid = item.optString("teid"),
                seid = item.optString("seid"),
                ueId = item.optString("ueId"),
                ueIdType = item.optString("ueIdType"),
                procedureCode = item.optString("procedureCode"),
                bearerId = item.optString("bearerId"),
                procedureTransactionIdentity = item.optNullableInt("procedureTransactionIdentity"),
                registrationState = item.optString("registrationState"),
                sessionState = item.optString("sessionState"),
                subscriberId = item.optString("subscriberId"),
                apnOrDnn = item.optString("apnOrDnn"),
                explicitReference = item.optString("explicitReference"),
                fields = fields,
                fieldPresence = item.optJSONArray("fieldPresence").toStringList().toSet()
            )
        }
        val sctpAssociations = json.optJSONArray("sctpAssociations").mapObjects { item ->
            val chunks = item.optJSONObject("chunks")
            SctpAssociationSummary(
                index = item.optInt("index", -1),
                firstFrame = item.optLong("firstFrame"),
                firstAbortFrame = item.optNullableLong("firstAbortFrame")?.takeIf { it > 0 },
                firstRetransmissionFrame = item.optNullableLong("firstRetransmissionFrame")?.takeIf { it > 0 },
                endpoints = item.optJSONArray("endpoints").mapObjects { side ->
                    SctpEndpoint(
                        addresses = side.optJSONArray("addresses").toStringList(),
                        port = side.optInt("port"),
                        inbound = side.optNullableInt("inbound")?.takeIf { it >= 0 },
                        outbound = side.optNullableInt("outbound")?.takeIf { it >= 0 },
                        observedStreams = side.optInt("observedStreams")
                    )
                },
                verificationTags = item.optJSONArray("verificationTags").toLongList(),
                chunks = chunks?.keys()?.asSequence()?.associateWith { chunks.optLong(it) }.orEmpty(),
                dataRetransmissions = item.optLong("dataRetransmissions"),
                tsnGapEvents = item.optLong("tsnGapEvents"),
                missingTsnEstimate = item.optLong("missingTsnEstimate"),
                heartbeatTimeouts = item.optLong("heartbeatTimeouts"),
                anomalyFrames = item.optJSONArray("anomalyFrames").toLongList().filter { it > 0 }
            )
        }.filter { it.index in 0..65535 && it.firstFrame > 0 }.distinctBy { it.index }
        return CommunicationAnalyzer.aggregate(
            CommunicationAnalysis(
                schemaVersion = json.optInt("schemaVersion", 1),
                sipMessages = sipMessages,
                sipTotal = json.optInt("sipTotal"),
                sipTruncated = json.optBoolean("sipTruncated"),
                rtpPackets = rtpPackets,
                rtpTotal = json.optInt("rtpTotal"),
                rtpTruncated = json.optBoolean("rtpTruncated"),
                rtcpPackets = rtcpPackets,
                rtcpTotal = json.optInt("rtcpTotal"),
                rtcpTruncated = json.optBoolean("rtcpTruncated"),
                coreMessages = coreMessages,
                coreTotal = json.optInt("coreTotal"),
                coreTruncated = json.optBoolean("coreTruncated"),
                sctpAssociations = sctpAssociations,
                sctpTotal = json.optInt("sctpTotal"),
                sctpTruncated = json.optBoolean("sctpTruncated")
            )
        )
    }

    private fun detectFileType(path: String): String {
        val name = File(path).name.lowercase()
        return when {
            name.endsWith(".pcapng") -> "pcapng"
            name.endsWith(".pcap") -> "pcap"
            else -> "capture"
        }
    }

    private fun formatPacketTime(timestamp: Double): String {
        return when (timeDisplayFormat) {
            TimeDisplayFormat.Relative -> String.format(Locale.US, "+%.6f", timestamp - firstPacketTimestamp)
            TimeDisplayFormat.Absolute -> runCatching {
                ABSOLUTE_TIME_FORMATTER.format(Instant.ofEpochSecond(timestamp.toLong(), ((timestamp % 1.0) * 1_000_000_000).toLong()))
            }.getOrDefault(String.format(Locale.US, "%.6f", timestamp))
            TimeDisplayFormat.Utc -> runCatching {
                UTC_TIME_FORMATTER.format(Instant.ofEpochSecond(timestamp.toLong(), ((timestamp % 1.0) * 1_000_000_000).toLong()))
            }.getOrDefault(String.format(Locale.US, "%.6f", timestamp))
            TimeDisplayFormat.Delta -> String.format(Locale.US, "+0.000000")
        }
    }

    private fun renderProtocolNode(node: ProtocolNode, appendLine: (String) -> Unit, level: Int = 0) {
        val indent = "  ".repeat(level)
        val metadata = buildList {
            node.filter?.takeIf { it.isNotBlank() }?.let { add(it) }
            if (node.length > 0) add("bytes ${node.start}-${node.start + node.length - 1}")
            if (node.generated) add("generated")
            if (node.hidden) add("hidden")
            if (node.severity != "none") add(node.severity)
        }.joinToString(", ")
        appendLine("$indent${node.label}${if (metadata.isBlank()) "" else " [$metadata]"}")
        node.children.forEach { renderProtocolNode(it, appendLine, level + 1) }
    }

    internal fun parseProtocolNode(json: JSONObject): ProtocolNode = ProtocolTreeJson.parse(json)

    private fun ProtocolNode.findDisplayFilter(fieldName: String): String? {
        if (filter.equals(fieldName, ignoreCase = true) && !filterValue.isNullOrBlank()) {
            return "$filter == $filterValue"
        }
        children.forEach { child ->
            child.findDisplayFilter(fieldName)?.let { return it }
        }
        return null
    }

    private fun loadVisibleSummaries(checkOperation: (() -> Unit)? = null): List<PacketSummary> {
        val total = getVisibleFrameCount()
        if (total <= 0) return emptyList()
        val summaries = ArrayList<PacketSummary>(total)
        var start = 0
        while (start < total) {
            checkOperation?.invoke()
            val chunk = getRawPacketSummaries(start, minOf(STATISTICS_BATCH_SIZE, total - start))
            if (chunk.isEmpty()) {
                checkOperation?.invoke()
                if (checkOperation != null) throw StatisticsFailure(-5)
                break
            }
            summaries.addAll(chunk)
            start += chunk.size
        }
        return summaries
    }

    private fun buildRequestResponseTransactions(
        summaries: List<PacketSummary>
    ): Pair<List<RequestResponseTransaction>, List<RequestResponseTransaction>> {
        val dnsMessages = mutableListOf<TransactionMessage>()
        val httpMessages = mutableListOf<TransactionMessage>()
        summaries.forEach { summary ->
            val protocol = summary.protocol.uppercase()
            val info = summary.info.uppercase()
            val mayBeDns = protocol.contains("DNS") || info.contains("STANDARD QUERY")
            val mayBeHttp = protocol.startsWith("HTTP") || HTTP_METHODS.any { info.startsWith(it) } || info.startsWith("HTTP/")
            if (!mayBeDns && !mayBeHttp) return@forEach
            val root = runCatching { getPacketDetails(summary.frameNumber) }.getOrNull() ?: return@forEach
            if (mayBeDns) buildDnsMessage(summary, root)?.let(dnsMessages::add)
            if (mayBeHttp) buildHttpMessage(summary, root)?.let(httpMessages::add)
        }
        return pairMessages(dnsMessages) to pairMessages(httpMessages)
    }

    private fun buildDnsMessage(summary: PacketSummary, root: ProtocolNode): TransactionMessage? {
        val transactionId = root.firstRawFieldValue("dns.id") ?: return null
        val responseFlag = root.firstRawFieldValue("dns.flags.response")
        val isResponse = when (responseFlag?.trim()?.lowercase()) {
            "1", "true" -> true
            "0", "false" -> false
            else -> summary.info.contains("response", ignoreCase = true)
        }
        val queryName = root.firstDisplayFieldValue("dns.qry.name")
        val queryType = root.firstDisplayFieldValue("dns.qry.type")
        val queryText = listOfNotNull(queryType, queryName).joinToString(" ").ifBlank {
            summary.info.ifBlank { "DNS query $transactionId" }
        }
        val responseCode = root.firstDisplayFieldValue("dns.flags.rcode")
        val answers = root.collectDisplayFieldValues(DNS_ANSWER_FIELDS).distinct().take(DNS_ANSWER_LIMIT)
        val responseText = buildList {
            responseCode?.let { add(it) }
            addAll(answers)
        }.joinToString("; ").ifBlank { summary.info.ifBlank { "DNS response $transactionId" } }
        val linkedFrame = root.firstFrameNumber(
            if (isResponse) "dns.response_to" else "dns.response_in"
        )
        return TransactionMessage(
            protocol = "DNS",
            frameNumber = summary.frameNumber,
            time = summary.timeAsDouble(),
            source = summary.sourceEndpoint(),
            destination = summary.destinationEndpoint(),
            key = "dns:$transactionId:${summary.normalizedFlowKey()}",
            isResponse = isResponse,
            linkedFrame = linkedFrame,
            text = if (isResponse) responseText else queryText
        )
    }

    private fun buildHttpMessage(summary: PacketSummary, root: ProtocolNode): TransactionMessage? {
        val method = root.firstDisplayFieldValue("http.request.method", "http2.headers.method")
        val status = root.firstDisplayFieldValue("http.response.code", "http2.headers.status")
        val hasRequest = method != null || root.hasAnyField("http.request")
        val hasResponse = status != null || root.hasAnyField("http.response")
        if (!hasRequest && !hasResponse) return null
        val isResponse = hasResponse && !hasRequest
        val isHttp2 = root.hasAnyField("http2.streamid", "http2.headers.method", "http2.headers.status")
        val stream = root.firstRawFieldValue("tcp.stream") ?: summary.normalizedFlowKey()
        val http2Stream = root.firstRawFieldValue("http2.streamid")
        val authority = root.firstDisplayFieldValue("http2.headers.authority", "http.host")
        val path = root.firstDisplayFieldValue("http.request.full_uri", "http2.headers.path", "http.request.uri")
        val requestTarget = when {
            path.isNullOrBlank() -> authority
            path.startsWith("http://", true) || path.startsWith("https://", true) -> path
            authority.isNullOrBlank() -> path
            else -> authority + path
        }
        val requestText = listOfNotNull(method, requestTarget).joinToString(" ").ifBlank {
            summary.info.ifBlank { "HTTP request" }
        }
        val phrase = root.firstDisplayFieldValue("http.response.phrase")
        val responseText = listOfNotNull(status, phrase).joinToString(" ").ifBlank {
            summary.info.ifBlank { "HTTP response" }
        }
        val linkedFrame = root.firstFrameNumber(
            if (isResponse) "http.request_in" else "http.response_in"
        )
        return TransactionMessage(
            protocol = if (isHttp2) "HTTP/2" else "HTTP",
            frameNumber = summary.frameNumber,
            time = summary.timeAsDouble(),
            source = summary.sourceEndpoint(),
            destination = summary.destinationEndpoint(),
            key = "http:$stream:${http2Stream.orEmpty()}",
            isResponse = isResponse,
            linkedFrame = linkedFrame,
            text = if (isResponse) responseText else requestText
        )
    }

    private fun pairMessages(messages: List<TransactionMessage>): List<RequestResponseTransaction> {
        val requests = messages.filterNot { it.isResponse }.sortedBy { it.frameNumber }
        val responses = messages.filter { it.isResponse }.sortedBy { it.frameNumber }
        val responsesByFrame = responses.associateBy { it.frameNumber }
        val responsesByRequestFrame = responses.filter { it.linkedFrame != null }.groupBy { it.linkedFrame }
        val usedResponses = mutableSetOf<Long>()
        return requests.map { request ->
            val directlyLinked = request.linkedFrame?.let(responsesByFrame::get)
            val response = if (request.linkedFrame != null) {
                directlyLinked?.takeIf { usedResponses.add(it.frameNumber) }
            } else {
                responsesByRequestFrame[request.frameNumber]
                    ?.firstOrNull { usedResponses.add(it.frameNumber) }
                    ?: responses.firstOrNull {
                        it.key == request.key && it.frameNumber > request.frameNumber && it.frameNumber !in usedResponses
                    }?.also { usedResponses.add(it.frameNumber) }
            }
            RequestResponseTransaction(
                protocol = request.protocol,
                requestFrame = request.frameNumber,
                responseFrame = response?.frameNumber,
                requestTime = request.time,
                responseTime = response?.time,
                client = request.source,
                server = request.destination,
                request = request.text,
                response = response?.text,
                responseTimeMillis = response?.let { ((it.time - request.time) * 1000.0).coerceAtLeast(0.0) }
            )
        }.take(TRANSACTION_LIMIT)
    }

    private fun ProtocolNode.hasAnyField(vararg names: String): Boolean {
        if (filter != null && names.any { filter.equals(it, ignoreCase = true) }) return true
        return children.any { it.hasAnyField(*names) }
    }

    private fun ProtocolNode.firstField(vararg names: String): ProtocolNode? {
        names.forEach { name -> findFirstField(name)?.let { return it } }
        return null
    }

    private fun ProtocolNode.findFirstField(name: String): ProtocolNode? {
        if (filter.equals(name, ignoreCase = true)) return this
        children.forEach { child -> child.findFirstField(name)?.let { return it } }
        return null
    }

    private fun ProtocolNode.firstRawFieldValue(vararg names: String): String? {
        val field = firstField(*names) ?: return null
        return field.filterValue?.takeIf { it.isNotBlank() }
            ?: field.value?.takeIf { it.isNotBlank() }
    }

    private fun ProtocolNode.firstDisplayFieldValue(vararg names: String): String? {
        val field = firstField(*names) ?: return null
        return field.value?.takeIf { it.isNotBlank() }
            ?: field.filterValue?.trim()?.removeSurrounding("\"")?.takeIf { it.isNotBlank() }
    }

    private fun ProtocolNode.firstFrameNumber(fieldName: String): Long? {
        val text = firstRawFieldValue(fieldName) ?: return null
        return FRAME_NUMBER_REGEX.find(text)?.value?.toLongOrNull()
    }

    private fun ProtocolNode.collectDisplayFieldValues(names: Set<String>): List<String> {
        val values = mutableListOf<String>()
        fun visit(node: ProtocolNode) {
            if (node.filter != null && names.any { node.filter.equals(it, ignoreCase = true) }) {
                node.value?.takeIf { it.isNotBlank() }
                    ?.let(values::add)
                    ?: node.filterValue?.trim()?.removeSurrounding("\"")?.takeIf { it.isNotBlank() }?.let(values::add)
            }
            node.children.forEach(::visit)
        }
        visit(this)
        return values
    }

    private fun PacketSummary.timeAsDouble(): Double = time.toDoubleOrNull() ?: 0.0

    private fun PacketSummary.sourceEndpoint(): String = formatEndpoint(source, sourcePort)

    private fun PacketSummary.destinationEndpoint(): String = formatEndpoint(destination, destinationPort)

    private fun PacketSummary.normalizedFlowKey(): String =
        listOf(sourceEndpoint().lowercase(), destinationEndpoint().lowercase()).sorted().joinToString("|")

    private fun formatEndpoint(address: String, port: Int?): String {
        if (port == null) return address
        return if (address.contains(':') && !address.startsWith("[")) "[$address]:$port" else "$address:$port"
    }

    private fun parseCaptureStatistics(json: JSONObject): CaptureStatistics {
        val lengths = json.optJSONObject("packetLengths") ?: JSONObject()
        return CaptureStatistics(
            packetCount = json.optInt("packetCount"),
            byteCount = json.optLong("byteCount"),
            capturedByteCount = json.optLong("capturedByteCount", json.optLong("byteCount")),
            truncatedPacketCount = json.optInt("truncatedPacketCount"),
            startTime = json.optDouble("startTime"),
            endTime = json.optDouble("endTime"),
            protocolHierarchy = json.optJSONArray("protocolHierarchy").mapObjects { item ->
                ProtocolStat(
                    name = item.optString("name", "Unknown"),
                    packetCount = item.optInt("packetCount"),
                    byteCount = item.optLong("byteCount"),
                    packetPercent = item.optDouble("packetPercent"),
                    bytePercent = item.optDouble("bytePercent")
                )
            },
            conversations = json.optJSONArray("conversations").mapObjects { item ->
                ConversationStat(
                    type = item.optString("type"),
                    endpointA = item.optString("endpointA"),
                    endpointB = item.optString("endpointB"),
                    portA = item.optNullableInt("portA"),
                    portB = item.optNullableInt("portB"),
                    packets = item.optInt("packets"),
                    bytes = item.optLong("bytes"),
                    startTime = item.optDouble("startTime"),
                    duration = item.optDouble("duration"),
                    aToBPackets = item.optInt("aToBPackets"),
                    bToAPackets = item.optInt("bToAPackets")
                )
            }.sortedWith(
                compareBy<ConversationStat> { conversationTypeOrder(it.type) }
                    .thenByDescending { it.packets }
            ),
            endpoints = json.optJSONArray("endpoints").mapObjects { item ->
                EndpointStat(
                    type = item.optString("type"),
                    address = item.optString("address"),
                    port = item.optNullableInt("port"),
                    packets = item.optInt("packets"),
                    bytes = item.optLong("bytes"),
                    sentPackets = item.optInt("sentPackets"),
                    receivedPackets = item.optInt("receivedPackets")
                )
            }.sortedWith(
                compareBy<EndpointStat> { endpointTypeOrder(it.type) }
                    .thenByDescending { it.packets }
            ),
            ioGraph = json.optJSONArray("ioGraph").mapObjects { item ->
                IoBucket(
                    startTime = item.optDouble("startTime"),
                    endTime = item.optDouble("endTime"),
                    packets = item.optInt("packets"),
                    bytes = item.optLong("bytes")
                )
            },
            packetLengths = PacketLengthStats(
                min = lengths.optInt("min"),
                max = lengths.optInt("max"),
                average = lengths.optDouble("average"),
                totalBytes = lengths.optLong("totalBytes"),
                buckets = lengths.optJSONArray("buckets").mapObjects { item ->
                    PacketLengthBucket(
                        label = item.optString("label"),
                        packets = item.optInt("packets"),
                        bytes = item.optLong("bytes")
                    )
                }
            ),
            dnsSummaries = json.optJSONArray("dnsSummaries").toProtocolSummaries(),
            dnsSummaryTotal = json.optInt("dnsSummaryTotal"),
            dnsQueries = json.optInt("dnsQueries"),
            dnsResponses = json.optInt("dnsResponses"),
            dnsAverageResponseMs = json.optDouble("dnsAverageResponseMs"),
            dnsTopDomains = json.optIntMap("dnsTopDomains"),
            httpSummaries = json.optJSONArray("httpSummaries").toProtocolSummaries(),
            httpSummaryTotal = json.optInt("httpSummaryTotal"),
            tlsSummaries = json.optJSONArray("tlsSummaries").toProtocolSummaries(),
            tlsSummaryTotal = json.optInt("tlsSummaryTotal"),
            tcpSummaries = json.optJSONArray("tcpSummaries").toProtocolSummaries(),
            tcpSummaryTotal = json.optInt("tcpSummaryTotal"),
            tcpSyn = json.optInt("tcpSyn"),
            tcpSynAck = json.optInt("tcpSynAck"),
            tcpRetransmissions = json.optInt("tcpRetransmissions"),
            tcpDuplicateAcks = json.optInt("tcpDuplicateAcks"),
            tcpResets = json.optInt("tcpResets"),
            tcpZeroWindows = json.optInt("tcpZeroWindows"),
            tcpAverageRttMs = json.optDouble("tcpAverageRttMs"),
            tcpRttSamples = json.optInt("tcpRttSamples"),
            tlsVersions = json.optIntMap("tlsVersions"),
            tlsSni = json.optIntMap("tlsSni"),
            httpStatusCodes = json.optIntMap("httpStatusCodes"),
            httpHosts = json.optIntMap("httpHosts"),
            dnsFailureTotal = json.optInt("dnsFailureTotal"),
            tlsAlertTotal = json.optInt("tlsAlertTotal"),
            httpErrorTotal = json.optInt("httpErrorTotal"),
            dnsFirstFailureFrame = json.optLong("dnsFirstFailureFrame").takeIf { it > 0 },
            tlsFirstAlertFrame = json.optLong("tlsFirstAlertFrame").takeIf { it > 0 },
            httpFirstErrorFrame = json.optLong("httpFirstErrorFrame").takeIf { it > 0 }
        )
    }

    private inline fun <T> JSONArray?.mapObjects(transform: (JSONObject) -> T): List<T> {
        if (this == null) return emptyList()
        return List(length()) { index -> transform(getJSONObject(index)) }
    }

    private fun JSONArray?.toStringList(): List<String> {
        if (this == null) return emptyList()
        return List(length(), ::optString).filter { it.isNotBlank() }.distinct()
    }

    private fun JSONArray?.toLongList(): List<Long> {
        if (this == null) return emptyList()
        return List(length()) { optLong(it) }.distinct()
    }

    private fun JSONArray?.toProtocolSummaries(): List<ProtocolSummaryItem> = mapObjects { item ->
        ProtocolSummaryItem(
            frameNumber = item.optLong("frameNumber"),
            time = item.optDouble("time"),
            source = item.optString("source"),
            destination = item.optString("destination"),
            protocol = item.optString("protocol"),
            summary = item.optString("summary")
        )
    }

    private fun JSONObject.optNullableInt(name: String): Int? =
        if (isNull(name) || !has(name)) null else optInt(name)

    private fun JSONObject.optNullableLong(name: String): Long? =
        if (isNull(name) || !has(name)) null else optLong(name)

    private fun JSONObject.optNullableString(name: String): String? =
        if (isNull(name) || !has(name)) null else optString(name).takeIf { it.isNotBlank() }

    private fun JSONObject.optNullableBoolean(name: String): Boolean? =
        if (isNull(name) || !has(name)) null else optBoolean(name)

    private fun JSONObject.optStringMap(name: String): Map<String, String> {
        val value = optJSONObject(name) ?: return emptyMap()
        return value.keys().asSequence().associateWith { key -> value.optString(key) }
            .filterValues { it.isNotBlank() }
    }

    private fun JSONObject.optIntMap(name: String): Map<String, Int> {
        val value = optJSONObject(name) ?: return emptyMap()
        return value.keys().asSequence().associateWith { value.optInt(it) }
    }

    private fun JSONArray?.toExpertItems(): List<ExpertInfoItem> {
        if (this == null) return emptyList()
        return buildList {
            for (i in 0 until length()) {
                val item = getJSONObject(i)
                add(
                    ExpertInfoItem(
                        frameNumber = item.optLong("frameNumber"),
                        label = item.optString("label"),
                        filter = item.optString("filter").ifBlank { null },
                        severity = item.optString("severity", "none"),
                        start = item.optInt("start", 0),
                        length = item.optInt("length", 0)
                    )
                )
            }
        }
    }

    private fun ByteArray.selectedRange(range: IntRange?): ByteArray {
        if (range == null || isEmpty()) return this
        val start = range.first.coerceIn(indices)
        val end = range.last.coerceIn(indices)
        if (end < start) return ByteArray(0)
        return copyOfRange(start, end + 1)
    }

    private fun conversationTypeOrder(type: String): Int = when (type) {
        "Ethernet" -> 0
        "IPv4" -> 1
        "IPv6" -> 2
        "TCP" -> 3
        "UDP" -> 4
        else -> 5
    }

    private fun endpointTypeOrder(type: String): Int = when (type) {
        "MAC" -> 0
        "IP" -> 1
        "TCP" -> 2
        "UDP" -> 3
        else -> 4
    }

    private data class TransactionMessage(
        val protocol: String,
        val frameNumber: Long,
        val time: Double,
        val source: String,
        val destination: String,
        val key: String,
        val isResponse: Boolean,
        val linkedFrame: Long?,
        val text: String
    )

    private companion object {
        const val STATISTICS_BATCH_SIZE = 250
        const val TRANSACTION_LIMIT = 500
        const val DNS_ANSWER_LIMIT = 8
        val FRAME_NUMBER_REGEX = Regex("\\d+")
        val HTTP_METHODS = listOf("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "CONNECT ", "TRACE ")
        val DNS_ANSWER_FIELDS = setOf(
            "dns.a",
            "dns.aaaa",
            "dns.cname",
            "dns.ptr.domain_name",
            "dns.resp.name",
            "dns.srv.target",
            "dns.txt"
        )
        val ABSOLUTE_TIME_FORMATTER: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS")
            .withZone(ZoneId.systemDefault())
        val UTC_TIME_FORMATTER: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS'Z'")
            .withZone(ZoneId.of("UTC"))
    }
}
