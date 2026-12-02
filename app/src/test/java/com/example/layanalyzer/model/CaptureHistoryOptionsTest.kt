package com.example.layanalyzer.model

import java.time.Duration
import java.time.ZoneId
import java.time.ZonedDateTime
import org.junit.Assert.*
import org.junit.Test

class CaptureHistoryOptionsTest {
    private fun capture(name: String, time: Long, size: Long = 0, frames: Int = 0) =
        RecentCapture(name, size, "/$name", time, frames)

    @Test fun searchTrimsInputMatchesNamesIgnoringCaseAndCombinesWithDateFilter() {
        val now = ZonedDateTime.parse("2026-11-25T12:00:00+08:00[Asia/Shanghai]")
        val rows = listOf(capture("LTE trace.pcap", now.toInstant().toEpochMilli()),
            capture("lte older.pcap", 0), capture("VPN.pcap", now.toInstant().toEpochMilli()))
        assertEquals(listOf(rows[0]), filterCaptureHistory(rows, "  LtE  ", CaptureHistorySort.Time, false,
            captureHistorySince(CaptureHistoryPeriod.Today, now)))
        assertTrue(filterCaptureHistory(rows, "missing", CaptureHistorySort.Time, false).isEmpty())
        assertEquals(3, filterCaptureHistory(rows, "  ", CaptureHistorySort.Time, false).size)
    }

    @Test fun datePeriodsIncludeTheWholeFirstLocalDayAndExcludeThePreviousDay() {
        val now = ZonedDateTime.parse("2026-11-25T12:00:00+08:00[Asia/Shanghai]")
        val starts = mapOf(CaptureHistoryPeriod.Today to "2026-11-25", CaptureHistoryPeriod.Week to "2026-11-19",
            CaptureHistoryPeriod.Month to "2026-10-27")
        for ((period, date) in starts) {
            val start = ZonedDateTime.parse("${date}T00:00:00+08:00").toInstant().toEpochMilli()
            val rows = listOf(capture("before", start - 1), capture("start", start), capture("now", now.toInstant().toEpochMilli()))
            assertEquals(listOf("now", "start"), filterCaptureHistory(rows, "", CaptureHistorySort.Time, false,
                captureHistorySince(period, now)).map { it.displayName })
        }
    }

    @Test fun midnightMovesTheCutoffByCalendarDayEvenAcrossDst() {
        val before = ZonedDateTime.parse("2026-03-08T23:59:59-04:00[America/New_York]")
        val after = before.plusSeconds(1)
        val oldStart = captureHistorySince(CaptureHistoryPeriod.Today, before)
        val newStart = captureHistorySince(CaptureHistoryPeriod.Today, after)
        assertEquals(Duration.ofHours(23).toMillis(), newStart - oldStart)
        val rows = listOf(capture("before midnight", newStart - 1), capture("at midnight", newStart))
        assertEquals(rows.reversed(), filterCaptureHistory(rows, "", CaptureHistorySort.Time, false, oldStart))
        assertEquals(listOf(rows.last()), filterCaptureHistory(rows, "", CaptureHistorySort.Time, false, newStart))
    }

    @Test fun anUnchangedInstantCanHaveADifferentCutoffAfterAZoneChange() {
        val utc = ZonedDateTime.parse("2026-11-25T02:00:00Z")
        val losAngeles = utc.withZoneSameInstant(ZoneId.of("America/Los_Angeles"))
        assertEquals("2026-11-24", losAngeles.toLocalDate().toString())
        val row = capture("recent", utc.minusHours(3).toInstant().toEpochMilli())
        assertTrue(filterCaptureHistory(listOf(row), "", CaptureHistorySort.Time, false,
            captureHistorySince(CaptureHistoryPeriod.Today, utc)).isEmpty())
        assertEquals(listOf(row), filterCaptureHistory(listOf(row), "", CaptureHistorySort.Time, false,
            captureHistorySince(CaptureHistoryPeriod.Today, losAngeles)))
    }

    @Test fun eachSortSupportsBothDirectionsWithoutOverflowAndHasStableTies() {
        val rows = listOf(capture("bravo", 100, Long.MAX_VALUE, 2), capture("Alpha", 300, 1, 4), capture("charlie", 200, 2, 3))
        val ascending = mapOf(
            CaptureHistorySort.Time to listOf("bravo", "charlie", "Alpha"),
            CaptureHistorySort.Name to listOf("Alpha", "bravo", "charlie"),
            CaptureHistorySort.Size to listOf("Alpha", "charlie", "bravo"),
            CaptureHistorySort.RecordCount to listOf("bravo", "charlie", "Alpha")
        )
        ascending.forEach { (sort, names) ->
            assertEquals(names, filterCaptureHistory(rows, "", sort, true).map { it.displayName })
            assertEquals(names.reversed(), filterCaptureHistory(rows, "", sort, false).map { it.displayName })
        }
        val ties = rows.map { it.copy(sizeBytes = 1) }
        assertEquals(filterCaptureHistory(ties, "", CaptureHistorySort.Size, true),
            filterCaptureHistory(ties.reversed(), "", CaptureHistorySort.Size, true))
    }

    @Test fun rawRecordCountIsUsedWhenNoDecodedFramesExist() {
        val raw = capture("raw", 100).copy(cellularRaw = CellularRawHistoryInfo("raw", emptyList(), 80,
            true, true, false, emptyList(), "pending", 80, 100, true))
        val pcap = capture("pcap", 100, frames = 20)
        assertEquals(listOf(raw, pcap), filterCaptureHistory(listOf(pcap, raw), "", CaptureHistorySort.RecordCount, false))
    }
}
