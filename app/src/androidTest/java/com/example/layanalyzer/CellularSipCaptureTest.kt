package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CaptureArtifactRepository
import com.example.layanalyzer.data.CaptureAnalysisSource
import java.io.File
import java.nio.file.Files
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class CellularSipCaptureTest {
    /** Synthetic independent observations only. No helper, permissions, or phone call. */
    @Test fun decodeSyntheticSipSummaries() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = Files.createTempDirectory(context.cacheDir.toPath(), "sip-summary-").toFile()
        val values = listOf(1, 180, 200, 2, 3)
        val fields = listOf("sip.Method" to "INVITE", "sip.Status-Code" to "180", "sip.Status-Code" to "200",
            "sip.Method" to "ACK", "sip.Method" to "BYE")
        try {
            val repo = CaptureArtifactRepository(dir)
            val id = CellularArtifactOutput(repo, CellularProfile.Ims, true, 1000, 0, segmentLimit = 180).use { out ->
                out.subscribed(Capability(2, 0, 1001))
                values.forEachIndexed { i, v -> out.append(i.toLong(), SipSummary.fromWire(v)) }
                val counts = CellularCounters(5, 0, 0, 0, 0, 0, 0, 5, 5)
                assertEquals(5L, out.finish(CellularSessionResult(ProbeState.Stopped, null, counts, false), false))
                out.id
            }
            val merged = repo.openForAnalysis(id) as CaptureAnalysisSource.Merged
            NativeTestSupport.awaitApplicationEngine()
            val handle = NativeEngine.openFile(merged.analysisFile.path, null)
            assertNotEquals(0L, handle)
            try {
                assertEquals(5, NativeEngine.getFrameCount(handle))
                fun matches(filter: String, expected: Int) {
                    val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
                    assertTrue(result.optString("error"), result.getBoolean("success"))
                    assertEquals(expected, result.getInt("count"))
                }
                matches("sip && !_ws.malformed", 5)
                for ((i, field) in fields.withIndex()) {
                    val tree = NativeEngine.getPacketDetails(handle, i)
                    assertTrue(tree.contains("\"${field.first}\""))
                }
                fields.forEach { (field, value) ->
                    matches(if (field == "sip.Method") "$field == \"$value\"" else "$field == $value", 1)
                }
            } finally { NativeEngine.closeFile(handle) }
        } finally { dir.deleteRecursively() }
    }
}
