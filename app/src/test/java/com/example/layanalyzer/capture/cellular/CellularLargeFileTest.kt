package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CaptureAnalysisSource
import com.example.layanalyzer.data.CaptureArtifactRepository
import com.example.layanalyzer.data.CaptureArtifactState
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Compatible with the CELL-06 writer: replay the same input using production size limits. */
class CellularLargeFileTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun mixedRecordsSurviveFullSizeRotation() {
        val repo = CaptureArtifactRepository(temp.root)
        val pdu = ByteArray(8192) { it.toByte() }
        val summary = SipSummary.fromWire(180)
        val pairs = 2048
        val frames = 2L * pairs
        CellularArtifactOutput(repo, CellularProfile.Both, true, 1000, 0).use { out ->
            out.subscribed(Capability(3, 1001, 1001))
            repeat(pairs) { n ->
                out.append(2L * n, pdu)
                out.append(2L * n + 1, summary)
            }
            val result = CellularSessionResult(ProbeState.Stopped, null,
                CellularCounters(frames, 0, 0, 0, 0, 0, 0, frames, pairs.toLong()), false)
            val stop = System.nanoTime()
            assertEquals(frames, out.finish(result, false))
            val finishMs = (System.nanoTime() - stop) / 1_000_000
            val manifest = (repo.read(out.id) as CaptureArtifactState.Present).manifest
            val bytes = manifest.segments.sumOf { repo.resolveSegment(out.id, it).length() }
            val mergeStart = System.nanoTime()
            val merged = repo.openForAnalysis(out.id) as CaptureAnalysisSource.Merged
            val mergeMs = (System.nanoTime() - mergeStart) / 1_000_000
            assertTrue(merged.captureIsComplete)
            assertEquals(3, merged.segments.size)
            assertEquals(frames, merged.totalFrames)
            assertEquals(frames, merged.segments.sumOf { it.localFrames })
            assertEquals(manifest.segments.map { it.frameCount }, merged.segments.map { it.localFrames })
            assertEquals(bytes - (merged.segments.size - 1) * 24L, merged.byteLength)
            println("mixed pairs=$pairs segmentBytes=$bytes mergedBytes=${merged.byteLength} finishMs=$finishMs mergeMs=$mergeMs")
        }
    }
}
