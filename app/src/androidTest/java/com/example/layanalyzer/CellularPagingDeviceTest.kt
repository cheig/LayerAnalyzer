package com.example.layanalyzer

import android.os.Bundle
import android.os.Debug
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.*
import java.io.File
import java.nio.file.Files
import java.util.UUID
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test

class CellularPagingDeviceTest {
    @get:Rule val foreground = DeviceUiForegroundRule()
    @Test fun gappedPagesCancelReconvertAndRejectChangedArchive() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val temp = Files.createTempDirectory(context.cacheDir.toPath(), "cellular-paging-").toFile()
        val repository = CellularRawRepository(temp, File(temp, "captures").apply { mkdirs() })
        val id = "cell-full-${UUID.randomUUID()}"
        try {
            val expected = (0L..60L).map { it * 2 + 1 }
            repository.create(LteFullFixtures.manifest().copy(captureId = id), segmentLimit = 1024).use { writer ->
                expected.forEach { writer.append(CellularReadableFixtures.record(it, CellularReadableFixtures.samples.first())) }
                writer.finish(LteFullFixtures.result(expected.size.toLong(), expected.last()))
            }
            var checks = 0
            val cancelStarted = SystemClock.elapsedRealtime()
            assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
                repository.page(id) { ++checks > 8 }
            }.reason)
            val cancelMs = SystemClock.elapsedRealtime() - cancelStarted
            assertTrue("Cancelled read should return within one second", cancelMs < 1000)
            CaptureFileAccess.idle(listOf(repository.directory(id))) { }
            val first = repository.pageWithStatuses(id)
            assertEquals(expected.take(50), first.records.map { it.recordId })
            val validations = repository.pageIndexValidationCount
            assertEquals(expected.drop(50), repository.page(id, first.records.last().recordId).map { it.recordId })
            assertEquals(validations, repository.pageIndexValidationCount)
            assertTrue(first.statuses.isEmpty())
            CellularLteConversion(repository).convert(id)
            val converted = repository.pageWithStatuses(id)
            assertEquals(expected.take(50).toSet(), converted.statuses.keys)
            assertTrue(converted.statuses.values.all { it.first == RawRecordStatus.Converted })
            assertEquals(validations + 1, repository.pageIndexValidationCount)
            val last = repository.pageWithStatuses(id, expected[49])
            assertEquals(expected.drop(50), last.records.map { it.recordId })
            assertTrue(repository.page(id, expected.last()).isEmpty())
            val finalValidations = repository.pageIndexValidationCount
            repository.asset(id, repository.read(id).rawSegments.last().file).appendBytes(byteArrayOf(0))
            assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) {
                repository.page(id)
            }.reason)
            assertEquals(finalValidations + 1, repository.pageIndexValidationCount)
            CaptureFileAccess.idle(listOf(repository.directory(id))) { }
            InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
                putString("stream", "syntheticCancelMs=$cancelMs gapRecords=${expected.size} leaseReleased=true corruptionRejected=true\n")
            })
        } finally { temp.deleteRecursively() }
    }

    /** Read-only opt-in: no replay, recovery, export, rename or deletion of the existing archive. */
    @Test fun existingArchivePagesMatchIndependentScanAndReuseValidation() {
        val id = InstrumentationRegistry.getArguments().getString("CELLULAR_PAGING_CAPTURE_ID").orEmpty()
        assumeTrue("Supply a stopped archive for read-only acceptance", id.isNotEmpty())
        assertTrue(RAW_CAPTURE_ID.matches(id))
        val runner = InstrumentationRegistry.getInstrumentation()
        val repository = CellularRawRepository(runner.targetContext)
        val before = repository.read(id)
        assertTrue(before.finalized && before.archived > 50)
        fun report(message: String) = runner.sendStatus(2, Bundle().apply { putString("stream", "$message\n") })
        fun pss() = Debug.MemoryInfo().also(Debug::getMemoryInfo).totalPss
        val pssBefore = pss()
        val started = SystemClock.elapsedRealtime()
        val first = repository.pageWithStatuses(id)
        val coldMs = SystemClock.elapsedRealtime() - started
        assertEquals(1, repository.pageIndexValidationCount)
        val pssIndexed = pss()
        report("indexColdMs=$coldMs records=${before.archived} pssBeforeKiB=$pssBefore pssIndexedKiB=$pssIndexed")
        val expected = ArrayList<Long>()
        repository.forEachRecord(id) { expected += it.recordId }
        assertEquals(before.archived, expected.size.toLong())
        assertEquals(expected.take(50), first.records.map { it.recordId })
        val warmMs = ArrayList<Long>()
        var offset = first.records.size
        var after = first.records.last().recordId
        while (offset < expected.size) {
            val start = SystemClock.elapsedRealtime()
            val cpuStart = Debug.threadCpuTimeNanos()
            val page = repository.pageWithStatuses(id, after)
            val elapsed = SystemClock.elapsedRealtime() - start
            warmMs += elapsed
            if (elapsed >= 1_000) report("slowPage=${warmMs.size + 1} elapsedMs=$elapsed " +
                "threadCpuMs=${(Debug.threadCpuTimeNanos() - cpuStart) / 1_000_000}")
            assertEquals(expected.subList(offset, minOf(offset + 50, expected.size)), page.records.map { it.recordId })
            if (before.conversionIndex != null) assertEquals(page.records.map { it.recordId }.toSet(), page.statuses.keys)
            assertEquals("A warm page must not revalidate the complete archive", 1, repository.pageIndexValidationCount)
            offset += page.records.size
            after = page.records.last().recordId
            if (warmMs.size % 500 == 0) report("verifiedPages=${warmMs.size + 1} records=$offset")
        }
        assertTrue(repository.page(id, after).isEmpty())
        assertEquals(expected.take(50), repository.page(id).map { it.recordId })
        assertEquals(1, repository.pageIndexValidationCount)
        val coverage = repository.coverage(id)
        if (before.schemaVersion == 4) {
            assertEquals(before.subscriptionSnapshot, coverage.sources.map { it.source })
            assertEquals(before.archived, coverage.sources.sumOf { it.archived ?: 0 })
            if (before.helperFinal == null) assertTrue(coverage.sources.all { it.targetReceived == null })
        }
        assertEquals(before, repository.read(id))
        CaptureFileAccess.idle(listOf(repository.directory(id))) { }
        val sorted = warmMs.sorted()
        val p95 = sorted[(kotlin.math.ceil(sorted.size * 0.95).toInt() - 1).coerceAtLeast(0)]
        report("pages=${warmMs.size + 1} warmP50Ms=${sorted[sorted.size / 2]} warmP95Ms=$p95 warmMaxMs=${sorted.last()} pssFinalKiB=${pss()} validations=${repository.pageIndexValidationCount}")
        assertTrue("Warm page p95 must stay below one second", p95 < 1000)
    }
}
