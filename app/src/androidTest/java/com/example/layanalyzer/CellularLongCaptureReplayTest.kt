package com.example.layanalyzer

import android.os.Bundle
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.CellularRecordParser
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

class CellularLongCaptureReplayTest {
    @Test fun reprocessAuthorizedLongArchiveInPlace() {
        val runner = InstrumentationRegistry.getInstrumentation()
        val id = InstrumentationRegistry.getArguments().getString("CELLULAR_LONG_REPLAY_CAPTURE_ID").orEmpty()
        // Unlike standard instrumentation, this opt-in action replaces the derivatives of the named archive.
        assumeTrue(id.isNotEmpty())
        val repository = CellularRawRepository(runner.targetContext)
        val before = repository.read(id)
        assertEquals(4, before.schemaVersion)
        assertTrue(before.finalized && before.archived >= 100_000)
        val started = SystemClock.elapsedRealtime()
        fun report(message: String) = runner.sendStatus(2, Bundle().apply { putString("stream", "$message\n") })
        repository.acquireConversionWakeLock().use {
            val after = CellularLteConversion(repository).convert(id, onProgress = {
                if (it == null || it % 32768L == 0L) report("processed=$it elapsedMs=${SystemClock.elapsedRealtime() - started}")
            })
            assertEquals(before.rawSegments, after.rawSegments)
            assertEquals(before.rawComplete, after.rawComplete)
            assertEquals(before.archived, after.conversion.processedRecords)
            assertEquals(before.conversion.frameCount, after.conversion.frameCount)
            assertEquals(before.decodedArtifacts.flatMap { a -> a.segments.map { it.sha256 } },
                after.decodedArtifacts.flatMap { a -> a.segments.map { it.sha256 } })
            assertEquals(CellularRecordParser.VERSION, after.conversion.parserVersion)
            assertTrue(after.conversion.convertedRecords > before.archived * 95 / 100)
            report("elapsedMs=${SystemClock.elapsedRealtime() - started} conversion=${after.conversion}")
            repository.validateTransfer(after) { false }
            report("validatedMs=${SystemClock.elapsedRealtime() - started} structuredBytes=${after.structuredArtifacts.sumOf { it.lengthBytes }}")
            val byId = repository.coverage(id).sources.associateBy { it.source.numericSourceId }
            listOf(75, 76, 77).forEach { sourceId ->
                val source = byId.getValue(sourceId)
                val archived = checkNotNull(source.archived)
                assertTrue(archived > 0)
                assertEquals(mapOf("converted" to archived), source.recordStatuses)
            }
            byId.values.filter { it.archived!! > 0 }.forEach {
                report("source=${it.source.numericSourceId} code=${it.source.code.toString(16)} records=${it.archived} statuses=${it.recordStatuses}")
            }
        }
    }
}
