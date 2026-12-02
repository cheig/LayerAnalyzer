package com.example.layanalyzer.capture.cellular

import java.io.IOException
import java.util.UUID

internal enum class RawFailure { InvalidFormat, UnsupportedVersion, Binding, Corrupt, Truncated, Io, Quota, InUse, Cancelled }
internal class RawArchiveException(val reason: RawFailure) : IOException("Cellular archive: ${reason.name}")
internal fun rawRequire(value: Boolean, reason: RawFailure = RawFailure.InvalidFormat) {
    if (!value) throw RawArchiveException(reason)
}

internal object CellularRawLimits {
    const val SEGMENT = 8_388_608L
    const val SESSION = 268_435_456L
    const val HISTORY = 1_073_741_824L
    const val MANIFEST = 1_048_576
    const val REFERENCES = 128
    const val RESERVE = 2L * MANIFEST
}

internal data class RawClock(val wallStartMillis: Long, val boottimeStartNanos: Long)
internal data class RawSegment(
    val file: String, val segmentIndex: Int, val firstRecordId: Long?, val lastRecordId: Long?,
    val recordCount: Long, val lengthBytes: Long, val committedLengthBytes: Long,
    val sha256: String?, val state: String
)
internal data class RawAppCounters(val received: Long, val archived: Long, val storageFailed: Long, val uncommitted: Long)
internal data class RawCleanup(
    val unsubscribe: FullCleanup = FullCleanup.Unknown, val release: FullCleanup = FullCleanup.Unknown,
    val deinit: FullCleanup = FullCleanup.Unknown, val helperExited: Boolean? = null
) {
    val confirmed get() = helperExited == true && listOf(unsubscribe, release, deinit).all {
        it == FullCleanup.Ok || it == FullCleanup.NotNeeded
    }
}
internal data class RawMissingRanges(
    val ranges: List<List<Long>> = emptyList(), val rangeCount: Long = 0,
    val truncated: Boolean = false, val tailKnown: Boolean = false
)
internal class RawGapTracker {
    private val ranges = mutableListOf<List<Long>>()
    private var count = 0L
    var lastId = 0L; private set
    fun record(id: Long) {
        rawRequire(id > lastId)
        if (id - lastId > 1) gap(lastId + 1, id - 1)
        lastId = id
    }
    private fun gap(first: Long, last: Long) {
        count++
        if (ranges.size < 256) ranges += listOf(first, last)
    }
    fun snapshot(tail: Long? = null): RawMissingRanges {
        rawRequire(tail == null || tail >= lastId)
        val extra = if (tail != null && tail > lastId) listOf(listOf(lastId + 1, tail)) else emptyList()
        val total = count + extra.size
        return RawMissingRanges((ranges + extra).take(256), total, total > 256, tail != null)
    }
}
internal data class RawConversion(
    val state: String = "not_started", val parserVersion: String? = null, val inputRecordCount: Long = 0,
    val processedRecords: Long = 0, val convertedRecords: Long = 0, val pduCount: Long = 0, val frameCount: Long = 0,
    val subrecordCount: Long = 0, val structuredRecordCount: Long = 0
)
internal data class RawDecodedSegment(val file: String, val firstGlobalFrame: Long, val frameCount: Long, val lengthBytes: Long, val sha256: String)
internal data class RawDecodedArtifact(val id: String, val representation: String, val linkType: Int, val snaplen: Int, val segments: List<RawDecodedSegment>)
internal const val RAW_INDEX_V1 = "record_frame_jsonl_v1"
internal const val RAW_INDEX_V2 = "record_subrecord_pdu_frame_jsonl_v2"
internal data class RawConversionIndex(
    val file: String, val lengthBytes: Long, val sha256: String, val format: String = RAW_INDEX_V1
)
internal data class RawStructuredArtifact(val file: String, val entryCount: Long, val lengthBytes: Long, val sha256: String)

/** Immutable source definition captured with a v4 session; it remains meaningful if the APK catalog changes. */
internal data class RawSubscriptionSnapshot(
    val subscriptionId: String,
    val numericSourceId: Int,
    val name: String,
    val backend: String,
    val code: Int,
    val equipmentGroup: Int,
    val rat: String,
    val layer: String,
    val contentKinds: List<String>,
    val direction: String,
    val parserId: String,
    val catalogued: Boolean,
    val sourceResolved: Boolean,
    val requestable: Boolean,
    val parserState: String,
    val evidenceState: String,
    val rateClass: String,
    val dependencies: List<String>,
    val layouts: List<String>,
    val researchTasks: List<String>,
    val selected: Boolean
) {
    companion object {
        fun from(source: CellularSubscriptionDefinition, selected: Boolean) = RawSubscriptionSnapshot(
            source.subscriptionId, source.numericSourceId, source.name, source.backend, source.code,
            source.equipmentGroup, source.rat, source.layer, source.contentKinds.toList(), source.direction,
            source.parserId, source.catalogued, source.sourceResolved, source.requestable, source.parserState,
            source.evidenceState, source.rateClass.id, source.dependencies.toList(), source.layouts.toList(),
            source.researchTasks.toList(), selected
        )
    }
}

internal data class RawSourceSubscriptionResult(
    val numericSourceId: Int, val subscriptionId: String, val code: Int, val status: Int, val result: Int
)

internal data class RawDeviceMetadata(
    val osBuild: String = "unknown", val firmware: String = "unknown", val baseband: String = "unknown",
    val rat: String = "unknown", val source: String = "unknown"
)

internal data class CellularRawManifest(
    val captureId: String, val backend: Int, val selectedItems: List<CellularFullItem>, val clock: RawClock,
    val finalized: Boolean = false, val finalizedAtMillis: Long = 0, val interrupted: Boolean = false,
    val subscriptionResults: List<FullSubscription>? = null, val rawSegments: List<RawSegment> = emptyList(),
    val decodedArtifacts: List<RawDecodedArtifact> = emptyList(), val conversion: RawConversion = RawConversion(),
    val conversionIndex: RawConversionIndex? = null, val helperFinal: FullCounters? = null,
    val app: RawAppCounters? = RawAppCounters(0, 0, 0, 0), val stopReason: String? = null,
    val cleanup: RawCleanup = RawCleanup(), val rawComplete: Boolean? = null,
    val undecodedRecords: Long = 0, val missingRanges: RawMissingRanges = RawMissingRanges(),
    val schemaVersion: Int = 3, val catalogVersion: Long? = null, val catalogSha256: String? = null,
    val ipcVersion: Int? = null, val subscriptionSnapshot: List<RawSubscriptionSnapshot> = emptyList(),
    val sourceResults: List<RawSourceSubscriptionResult>? = null, val device: RawDeviceMetadata = RawDeviceMetadata(),
    val parserVersions: Map<String, String> = emptyMap(), val reassemblyPolicy: String = "disabled",
    val structuredArtifacts: List<RawStructuredArtifact> = emptyList()
) {
    val uuid: UUID get() = UUID.fromString(captureId.removePrefix("cell-full-"))
    val archived get() = rawSegments.sumOf { it.recordCount }
    val conversionComplete get() = conversion.state == "complete"
    val complete get() = finalized && rawComplete == true && !interrupted &&
        if (schemaVersion == 4) sourceResults?.all { it.status == 1 } == true
        else subscriptionResults?.all { it.status == 1 } == true
    val captureIsComplete get() = complete
    val activeNumericSourceIds get() = if (schemaVersion == 4) sourceResults.orEmpty().filter { it.status == 1 }.map { it.numericSourceId }.toSet()
        else emptySet()
    val activeCodes get() = if (schemaVersion == 4) sourceResults.orEmpty().filter { it.status == 1 }.map { it.code }.toSet()
        else subscriptionResults.orEmpty().filter { it.status == 1 }.map { it.code }.toSet()
    val sourceIdsByCode get() = subscriptionSnapshot.associate { it.code to it.numericSourceId }
    val selectedSourceIds get() = if (schemaVersion == 4) subscriptionSnapshot.filter { it.selected }.map { it.subscriptionId }
        else selectedItems.map { it.id }

    fun completeness(knownDamage: Boolean = false): Boolean? {
        val h = helperFinal
        if (knownDamage || rawComplete == false || missingRanges.rangeCount > 0 || (app?.storageFailed ?: 0) > 0 ||
            h?.byCode?.any { it.targetReceived != it.emitted } == true) return false
        if (h == null || app == null || !cleanup.confirmed || h.unassignable > 0 || app.uncommitted > 0 || activeCodes.isEmpty()) return null
        if (h.byCode.sumOf { it.emitted } != app.received || app.archived != app.received) return false
        return true
    }
}

internal val RAW_CAPTURE_ID = Regex("cell-full-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
internal val RAW_HASH = Regex("[0-9a-f]{64}")
internal val RAW_STOP_REASONS = listOf("user_stop", "parent_eof", "signal", "backend_error", "bad_control", "output_error",
    "time_limit", "storage_error", "quota", "app_shutdown", "invalid_ipc", "clock_error", "counter_overflow", "transport_lost", "process_death")
internal val RAW_CLEANUP_NAMES = listOf("not_needed", "ok", "failed", "unknown")
internal val RAW_SUBSCRIPTION_NAMES = listOf("not_attempted", "subscribed", "failed")


internal fun cellularRawManifestForV5(
    captureId: String,
    backend: Int,
    request: CellularSubscriptionRequest,
    clock: RawClock,
    device: RawDeviceMetadata = RawDeviceMetadata()
): CellularRawManifest {
    rawRequire(backend in 1..2)
    val requested = request.subscriptions.sortedBy { it.numericSourceId }
    rawRequire(requested.isNotEmpty())
    val selected = request.selectedSubscriptions.map { it.subscriptionId }.toSet()
    val snapshot = requested.map { RawSubscriptionSnapshot.from(it, it.subscriptionId in selected) }
    return CellularRawManifest(
        captureId = captureId, backend = backend, selectedItems = emptyList(), clock = clock,
        schemaVersion = 4, catalogVersion = request.catalogVersion,
        catalogSha256 = request.catalogSha256, ipcVersion = 5, subscriptionSnapshot = snapshot, device = device
    )
}
