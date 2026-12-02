package com.example.layanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.CellularTimelineFixture as Fixture
import com.example.layanalyzer.data.CellularTimeline
import com.example.layanalyzer.data.PacketRepository
import java.io.File
import java.nio.file.Files
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CellularTimelineDeviceTest {
    @Test fun mergedAndFilteredTimelineOpenIndependently() {
        NativeTestSupport.awaitApplicationEngine()
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val cache = instrumentation.targetContext.cacheDir
        val dir = Files.createTempDirectory(cache.toPath(), "cell-x08-test-").toFile()
        val merged = File(dir, "timeline.pcapng")
        val filtered = File(dir, "filtered.pcapng")
        val repository = PacketRepository()
        val frames = listOf(Fixture.invite, Fixture.rtp, Fixture.rtcp, Fixture.modem, Fixture.phone, Fixture.pfcp)
        try {
            val sources = Fixture.inputs(dir, aligned = true)
            assertEquals(CellularTimeline.Result(6, 4), CellularTimeline.merge(sources, merged, "synthetic-marker"))
            sources.forEach { assertTrue(it.file.delete()) }
            val capture = repository.openFile(merged.path).getOrThrow()
            assertTrue(capture.cellularTimeline)
            assertEquals(6, capture.frameCount)
            val session = repository.currentSessionHandle()
            val expected = listOf("sip.Method == \"INVITE\" && sdp.media.port == 4000",
                "rtp.seq == 42 && rtp.setup-frame == 1 && rtp.ssrc == 0x01020304",
                "rtcp.pt == 201 && rtcp.setup-frame == 1 && rtcp.senderssrc == 0x01020304",
                "sip.Method == \"OPTIONS\"", "udp.dstport == 12345 && frame.cap_len < frame.len", "pfcp.msg_type == 1")
            expected.forEachIndexed { index, filter ->
                val json = NativeEngine.queryPacketSummaries(session, "frame.number == ${index + 1} && ($filter) && !_ws.malformed", 0, 1)
                assertEquals(json, 1, org.json.JSONObject(json).getInt("total"))
                assertArrayEquals(frames[index], NativeEngine.getPacketBytes(session, index))
            }
            assertEquals(listOf(2, 2, 2, 0, 1, 3), NativeEngine.getPacketSummaries(session, 0, 6).map { it.interfaceId })
            val selected = org.json.JSONObject(NativeEngine.applyDisplayFilter(session, "sip || pfcp"))
            assertTrue(selected.toString(), selected.optBoolean("success"))
            repository.exportFilteredTimeline(filtered, capture)
            repository.closeFile()
            val keep = InstrumentationRegistry.getArguments().getString("CELL_X08_KEEP_SYNTHETIC") == "true"
            if (keep) merged.copyTo(File(cache, "cell-x08-timeline.pcapng"), overwrite = true)
            assertTrue(merged.delete())
            val reopened = repository.openFile(filtered.path).getOrThrow()
            assertTrue(reopened.cellularTimeline)
            assertEquals(3, reopened.frameCount)
            val reopenedSession = repository.currentSessionHandle()
            val summaries = NativeEngine.getPacketSummaries(reopenedSession, 0, 3)
            assertEquals(listOf(1, 2, 3), summaries.map { it.num })
            assertEquals(listOf(2, 0, 3), summaries.map { it.interfaceId })
            assertEquals(listOf("network s1/if0", "modem s0/if0", "network s2/if0"), summaries.map { it.interfaceName })
            assertEquals(listOf("1700000000.150000", "1700000000.175000", "1700000000.250000"), summaries.map {
                String.format(java.util.Locale.US, "%.6f", it.time)
            })
            listOf(0, 3, 5).forEachIndexed { index, original ->
                assertArrayEquals(frames[original], NativeEngine.getPacketBytes(reopenedSession, index))
            }
            if (keep) filtered.copyTo(File(cache, "cell-x08-filtered.pcapng"), overwrite = true)
        } finally {
            repository.closeFile()
            dir.deleteRecursively()
        }
    }
}
