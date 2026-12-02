package com.example.layanalyzer.model

import java.text.Collator
import java.time.ZonedDateTime

internal enum class CaptureHistorySort { Time, Name, Size, RecordCount }
internal enum class CaptureHistoryPeriod(val days: Int) { All(0), Today(1), Week(7), Month(30) }

internal fun captureHistorySince(period: CaptureHistoryPeriod, now: ZonedDateTime): Long =
    if (period == CaptureHistoryPeriod.All) Long.MIN_VALUE
    else now.toLocalDate().minusDays((period.days - 1).toLong()).atStartOfDay(now.zone).toInstant().toEpochMilli()

internal fun filterCaptureHistory(
    captures: List<RecentCapture>,
    query: String,
    sort: CaptureHistorySort,
    ascending: Boolean,
    since: Long = Long.MIN_VALUE
): List<RecentCapture> {
    val keyword = query.trim()
    val filtered = captures.filter {
        it.displayName.contains(keyword, ignoreCase = true) && it.openedAtMillis >= since
    }
    val comparator = when (sort) {
        CaptureHistorySort.Time -> compareBy<RecentCapture> { it.openedAtMillis }
        CaptureHistorySort.Size -> compareBy { it.sizeBytes }
        CaptureHistorySort.RecordCount -> compareBy { it.cellularRaw?.recordCount ?: it.frameCount.toLong() }
        CaptureHistorySort.Name -> {
            val collator = Collator.getInstance().apply { strength = Collator.SECONDARY }
            Comparator<RecentCapture> { left, right -> collator.compare(left.displayName, right.displayName) }
        }
    }.thenBy { it.localPath }
    return filtered.sortedWith(if (ascending) comparator else comparator.reversed())
}

data class CaptureHistoryDeleteFailure(val capture: RecentCapture, val inUse: Boolean)

data class CaptureHistoryDeleteResult(
    val deletedPaths: Set<String>,
    val failures: List<CaptureHistoryDeleteFailure>
)
