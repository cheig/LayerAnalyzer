package com.example.layanalyzer.data

import com.example.layanalyzer.capture.cellular.RawArchiveException
import com.example.layanalyzer.capture.cellular.RawFailure
import com.example.layanalyzer.capture.tls.TlsAssetErrorCode
import com.example.layanalyzer.capture.tls.TlsAssetException
import com.example.layanalyzer.model.RecentCapture
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class CaptureHistoryDeletionTest {
    private fun capture(n: Int) = RecentCapture("capture-$n", 100, "/synthetic/$n", n.toLong())

    @Test fun batchDeduplicatesAndContinuesPastBusyAndFailedRecords() = runBlocking {
        val rows = (1..6).map(::capture)
        val attempted = mutableListOf<RecentCapture>()
        val result = deleteCaptureHistory(rows + rows.last(), { rows.first().localPath }) {
            attempted += it
            when (it) {
                rows[1] -> throw TlsAssetException(TlsAssetErrorCode.IN_USE)
                rows[2] -> throw RawArchiveException(RawFailure.InUse)
                rows[3] -> throw IOException("synthetic failure")
            }
        }
        assertEquals(rows.drop(1), attempted)
        assertEquals(rows.takeLast(2).map { it.localPath }.toSet(), result.deletedPaths)
        assertEquals(rows.take(4), result.failures.map { it.capture })
        assertEquals(listOf(true, true, true, false), result.failures.map { it.inUse })
    }

    @Test fun activeRecordIsCheckedBeforeEachDeletion() = runBlocking {
        val rows = (1..3).map(::capture)
        var current: String? = null
        val result = deleteCaptureHistory(rows, { current }) { current = rows[1].localPath }
        assertEquals(setOf(rows[0].localPath, rows[2].localPath), result.deletedPaths)
        assertEquals(rows[1], result.failures.single().capture)
    }

    @Test fun cancellationStopsBeforeDeletingAnyRemainingRecords() = runBlocking {
        val rows = (1..3).map(::capture)
        val attempted = mutableListOf<RecentCapture>()
        try {
            deleteCaptureHistory(rows, { null }) {
                attempted += it
                throw CancellationException("screen closed")
            }
            fail("Cancellation must propagate")
        } catch (_: CancellationException) {
            assertEquals(listOf(rows.first()), attempted)
        }
    }
}
