package com.example.layanalyzer.model

import com.example.layanalyzer.capture.cellular.CellularItem
import com.example.layanalyzer.capture.cellular.CellularItem.ImsCallEvent
import com.example.layanalyzer.capture.cellular.CellularItem.LteBroadcast

/** Projection of validated v2 metadata. A missing final breakdown is not a zero count. */
data class CellularHistoryInfo(
    val savedBySelectedItem: Map<CellularItem, Long?>,
    val segments: List<CaptureSegmentRef>,
    val complete: Boolean,
    val interrupted: Boolean
) {
    companion object {
        internal fun from(manifest: CaptureArtifactManifest): CellularHistoryInfo {
            val info = requireNotNull(manifest.cellular)
            val total = manifest.segments.sumOf { it.frameCount }
            val sip = when {
                total == 0L || !info.summaryExport || 0x156E !in info.subscribedCodes -> 0L
                0xB0C0 !in info.subscribedCodes -> total
                else -> info.counters?.get("persistedSip")?.takeIf { it in 0..total }
            }
            val counts = buildMap {
                if (info.profile != "ims") put(LteBroadcast, sip?.let { total - it })
                if (info.profile != "lte") put(ImsCallEvent, sip)
            }
            return CellularHistoryInfo(counts, manifest.segments, manifest.captureIsComplete, manifest.interrupted)
        }
    }
}

data class CellularRawHistoryInfo(
    val captureId: String, val selectedItems: List<String>, val recordCount: Long, val rawComplete: Boolean?,
    val complete: Boolean, val interrupted: Boolean, val files: List<String>, val conversionState: String,
    val undecodedRecords: Long, val startedAtMillis: Long, val finalized: Boolean,
    /** Archived LACD lengths only; RecentCapture.sizeBytes includes the entire owned session. */
    val rawSizeBytes: Long = 0
)

internal fun RecentCapture.matchesHistory(item: CellularItem?, savedOnly: Boolean): Boolean {
    if (item == null && !savedOnly) return true
    cellularRaw?.let { return item == null && (!savedOnly || it.recordCount > 0) }
    val info = cellular ?: return false
    if (item == null) return frameCount > 0
    return item in info.savedBySelectedItem && (!savedOnly || (info.savedBySelectedItem[item] ?: 0) > 0)
}

internal val RecentCapture.isCellularCapture: Boolean get() = cellular != null || cellularRaw != null

/** A generic recent remembers workspace/last-open time, but must not shadow the manifest. */
internal fun mergeCaptureHistory(recent: List<RecentCapture>, stored: List<RecentCapture>): List<RecentCapture> {
    val indexed = stored.associateBy { it.localPath }
    return (recent.map { row -> indexed[row.localPath]?.let { entry ->
        entry.copy(
            displayName = if (entry.isCellularCapture) entry.displayName else row.displayName,
            frameCount = if (entry.cellular == null && entry.cellularRaw == null && entry.frameCount == 0) row.frameCount else entry.frameCount,
            openedAtMillis = maxOf(row.openedAtMillis, entry.openedAtMillis),
            hasSavedWorkspace = row.hasSavedWorkspace
        )
    } ?: row } + stored).distinctBy { it.localPath }.sortedByDescending { it.openedAtMillis }
}
