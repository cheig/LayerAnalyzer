package com.example.layanalyzer

import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.RAW_CAPTURE_ID
import com.example.layanalyzer.data.CellularRawRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Opt-in inspection of an already stopped acceptance session, without transferring its records. */
class CellularDeviceEvidenceTest {
    @Test fun reportFinalizedSourceEvidence() {
        val captureId = InstrumentationRegistry.getArguments().getString("CELLULAR_ACCEPTANCE_CAPTURE_ID").orEmpty()
        assumeTrue("Pass the ID of the authorized acceptance session", captureId.isNotEmpty())
        assertTrue(RAW_CAPTURE_ID.matches(captureId))
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val repository = CellularRawRepository(instrumentation.targetContext)
        val manifest = repository.read(captureId)
        assertEquals(4, manifest.schemaVersion)
        assertTrue(manifest.finalized)
        val coverage = repository.coverage(captureId)
        assertEquals(manifest.archived, coverage.sources.sumOf { it.archived ?: 0L })
        if (manifest.complete) {
            assertEquals(manifest.app?.received, manifest.archived)
            assertTrue(manifest.cleanup.confirmed)
        }
        instrumentation.sendStatus(2, Bundle().apply {
            putString("stream", buildString {
                appendLine("sourceId,status,result,helperReceived,archived,conversionStatuses")
                for (row in coverage.sources) {
                    val status = row.recordStatuses?.toSortedMap()?.entries?.joinToString(";") { "${it.key}=${it.value}" }
                    appendLine(listOf(row.source.numericSourceId, row.subscription?.status ?: "unknown",
                        row.subscription?.result ?: "unknown", row.targetReceived ?: "unknown",
                        row.archived, status ?: "unknown").joinToString(","))
                }
            })
        })
    }
}
