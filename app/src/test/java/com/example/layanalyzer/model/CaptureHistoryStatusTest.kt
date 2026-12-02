package com.example.layanalyzer.model

import com.example.layanalyzer.model.CaptureHistoryStatus.*
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CaptureHistoryStatusTest {
    private val raw = CellularRawHistoryInfo("synthetic", emptyList(), 42_423, true, true, false,
        emptyList(), "not_started", 0, 0, true)
    private fun statuses(info: CellularRawHistoryInfo) = RecentCapture("session", 100, "/session", 0,
        cellularRaw = info).historyStatuses()

    @Test fun interruptedUnconvertedArchiveRetainsBothWarnings() {
        assertEquals(listOf(Interrupted, RawIncomplete, NotConverted),
            statuses(raw.copy(interrupted = true, complete = false, rawComplete = false)))
    }

    @Test fun completedConversionDoesNotHideUnknownOrDamagedInput() {
        assertEquals(listOf(RawIntegrityUnknown, Converted), statuses(raw.copy(rawComplete = null, conversionState = "complete")))
        assertEquals(listOf(RawIncomplete, Converted), statuses(raw.copy(rawComplete = false, conversionState = "complete")))
        assertEquals(listOf(CapturePartial, Converted), statuses(raw.copy(complete = false, conversionState = "complete")))
    }

    @Test fun emptyUnconvertedAndStructuredOnlyCapturesAreNotConversionFailures() {
        assertEquals(listOf(NoConversionInput), statuses(raw.copy(recordCount = 0)))
        assertEquals(listOf(NotConverted), statuses(raw))
        // A completed conversion can produce structured fields without producing PCAP frames.
        assertEquals(listOf(Converted), statuses(raw.copy(conversionState = "complete")))
        assertEquals(listOf(PartiallyDecoded), statuses(raw.copy(conversionState = "complete", undecodedRecords = 2)))
    }

    @Test fun conversionProgressCancellationFailureAndUnknownRemainDistinct() {
        mapOf("running" to Converting, "cancelled" to ConversionCancelled, "failed" to ConversionFailed,
            "future_state" to ConversionUnknown).forEach { (state, expected) ->
            assertEquals(listOf(expected), statuses(raw.copy(conversionState = state)))
        }
    }

    @Test fun unavailableCoverageCountsAreNeverTreatedAsZeroInput() {
        assertEquals(ConversionUnknown, cellularConversionStatus("not_started", null, null))
        assertEquals(NoConversionInput, cellularConversionStatus("not_started", 0, 0))
        assertEquals(NotConverted, cellularConversionStatus("not_started", 100, 0))
        assertEquals(RawComplete, cellularIntegrityStatus(true))
        assertEquals(RawIncomplete, cellularIntegrityStatus(false))
        assertEquals(RawIntegrityUnknown, cellularIntegrityStatus(null))
    }

    @Test fun legacyCellularUsesOnlyAvailableIntegrityMetadata() {
        val capture = RecentCapture("legacy.pcap", 100, "/legacy", 0,
            cellular = CellularHistoryInfo(emptyMap(), emptyList(), true, false))
        assertEquals(listOf(CaptureComplete), capture.historyStatuses())
        assertEquals(listOf(CapturePartial), capture.copy(cellular = capture.cellular!!.copy(complete = false)).historyStatuses())
        assertEquals(listOf(Interrupted), capture.copy(cellular = capture.cellular!!.copy(interrupted = true)).historyStatuses())
    }

    @Test fun ordinaryPcapDoesNotAcquireCellularStatuses() {
        assertTrue(RecentCapture("ordinary.pcap", 100, "/ordinary", 0).historyStatuses().isEmpty())
    }
}
