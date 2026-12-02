// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CaptureArtifactRepository
import com.example.layanalyzer.data.CaptureAnalysisSource
import java.nio.file.Files
import com.example.layanalyzer.capture.cellular.LteRrcFrame
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

class CellularRrcCaptureTest {
    @Test fun syntheticMasterInformationBlock() = roundTrip(
        LteBroadcast.BcchBch, ByteArray(3), "lte-rrc.dl_Bandwidth")

    @Test fun syntheticSystemInformationBlock() = roundTrip(
        LteBroadcast.BcchDlSch, ByteArray(15).apply { this[0] = 0x40; this[1] = 0x40 }, SIB1)

    /** Opt-in replay of the documented single-frame SIB1, entirely inside the authorized device. */
    @Test fun decodeLocalFrame() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("cellularProbe") == "1")
        val input = File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "cellular-probe/one.pcap")
        assertTrue("Stage the private single-frame capture before running", input.isFile)
        val source = decode(input, SIB1)
        assertEquals(44 + 28, source.size)
        assertEquals(0x45, source[0].toInt())
        assertEquals(5, source[40].toInt()) // verified GSMTAP BCCH-DL-SCH
        roundTrip(LteBroadcast.BcchDlSch, source.copyOfRange(44, source.size), SIB1)
    }

    private fun roundTrip(channel: LteBroadcast, pdu: ByteArray, marker: String) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = Files.createTempDirectory(context.cacheDir.toPath(), "lte-test-").toFile()
        var input = File(dir, "lte-broadcast.pcap")
        try {
            if (channel == LteBroadcast.BcchDlSch) {
                val repo = CaptureArtifactRepository(dir)
                val id = CellularArtifactOutput(repo, CellularProfile.Lte, false, 1000L, 0L).use { capture ->
                    capture.subscribed(Capability(1, 1001, 0))
                    capture.append(1L, pdu)
                    val counts = CellularCounters(1, 0, 0, 0, 0, 0, 0, 1, 0)
                    assertEquals(1L, capture.finish(CellularSessionResult(ProbeState.Stopped, null, counts, false), false))
                    capture.id
                }
                input = (repo.openForAnalysis(id) as CaptureAnalysisSource.Merged).analysisFile
            } else { // BCH/MIB is an offline fixture, not admitted by the live helper.
                val frame = LteRrcFrame.encode(channel, pdu)
                RawPcapWriter(input.outputStream().buffered()).use { writer ->
                    writer.writeHeader()
                    writer.writePacket(1000L, frame, frame.size)
                }
            }
            val actual = decode(input, marker)
            // Use a boolean assertion: never print private broadcast bytes on failure.
            assertTrue("PDU changed", actual.copyOfRange(44, actual.size).contentEquals(pdu))
        } finally { dir.deleteRecursively() }
    }

    private fun decode(input: File, marker: String): ByteArray {
        NativeTestSupport.awaitApplicationEngine()
        val handle = NativeEngine.openFile(input.path, null)
        assertTrue("Cannot open capture", handle != 0L)
        try {
            assertEquals(1, NativeEngine.getFrameCount(handle))
            val fields = mutableSetOf<String>()
            fun visit(node: JSONObject) {
                fields += node.optString("filter")
                val children = node.optJSONArray("children") ?: return
                for (i in 0 until children.length()) visit(children.getJSONObject(i))
            }
            visit(JSONObject(NativeEngine.getPacketDetails(handle, 0)))
            assertFalse("Malformed frame", "_ws.malformed" in fields)
            assertTrue("Expected $marker", marker in fields)
            val result = JSONObject(NativeEngine.applyDisplayFilter(handle, "gsmtap.type == 0x0d"))
            assertTrue(result.optString("error"), result.getBoolean("success"))
            assertEquals(1, result.getInt("count"))
            return NativeEngine.getPacketBytes(handle, 0)
        } finally { NativeEngine.closeFile(handle) }
    }

    private companion object { const val SIB1 = "lte-rrc.systemInformationBlockType1_element" }
}
