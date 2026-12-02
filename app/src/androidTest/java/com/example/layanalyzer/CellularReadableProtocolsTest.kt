package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import java.util.UUID
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

class CellularReadableProtocolsTest {
    private val repository get() = CellularRawRepository(InstrumentationRegistry.getInstrumentation().targetContext)

    @Test fun nativeEngineReadsAllFiveProtocolTreesFromOneFile() {
        val repo = repository
        val id = "cell-full-${UUID.randomUUID()}"
        val samples = CellularReadableFixtures.samples
        try {
            CellularReadableFixtures.write(repo, id, samples.mapIndexed { i, sample -> CellularReadableFixtures.record(i + 1L, sample) })
            verify(repo, id, samples.size) { count ->
                samples.forEachIndexed { index, sample ->
                    assertEquals(1, count("frame.number == ${index + 1} && (${sample.filter}) && !_ws.malformed"))
                }
            }
        } finally { repo.purge(id) }
    }

    /** Replays only the explicitly named stopped session; never prints decoded content. */
    @Test fun stoppedMixedSessionCanBeReconvertedInPlace() {
        val id = InstrumentationRegistry.getArguments().getString("CELLULAR_RECONVERT_MIXED_SESSION")
        assumeTrue(id != null)
        val repo = repository
        val before = repo.read(requireNotNull(id))
        assertTrue(before.finalized && before.rawComplete == true)
        assertEquals(59L, before.archived)
        verify(repo, id, 59) { count ->
            assertEquals(7, count("lte-rrc.paging_element && !_ws.malformed"))
            assertEquals(40, count("nr-rrc && !_ws.malformed"))
            assertEquals(12, count("sip && !_ws.malformed"))
        }
        assertEquals(before.rawSegments, repo.read(id).rawSegments)
    }

    private fun verify(repo: CellularRawRepository, id: String, frames: Int, check: ((String) -> Int) -> Unit) {
        val converted = CellularLteConversion(repo).convert(id)
        assertEquals(frames.toLong(), converted.conversion.frameCount)
        assertEquals(252, converted.decodedArtifacts.single().linkType)
        NativeTestSupport.awaitApplicationEngine()
        val handle = NativeEngine.openFile(repo.readable(id).path, null)
        assertTrue(handle != 0L)
        try {
            assertEquals(frames, NativeEngine.getFrameCount(handle))
            check { filter ->
                val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
                assertTrue(result.optString("error"), result.getBoolean("success"))
                result.getInt("count")
            }
        } finally { NativeEngine.closeFile(handle) }
    }
}
