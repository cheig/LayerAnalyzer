package com.example.layanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.CellularMessageFilter
import com.example.layanalyzer.capture.cellular.CellularS15Replay
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.data.CellularSessionExport
import com.example.layanalyzer.data.CellularSignalFormat
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.nio.file.Files

@RunWith(AndroidJUnit4::class)
class CellularS15NativeTest {
    @Test fun bundledEngineReopensStandaloneMixedFixture() {
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val temp = Files.createTempDirectory(cache.toPath(), "cell-s15-").toFile()
        try {
            val repo = CellularRawRepository(temp, File(temp, "readable"))
            val replay = CellularS15Replay()
            val manifest = replay.archive(repo)
            val file = File(temp, "mixed.pcapng")
            file.outputStream().use {
                CellularSessionExport(repo).signal(manifest.captureId, CellularSignalFormat.Mixed, CellularMessageFilter.selectAll(), it)
            }
            repo.purge(manifest.captureId)
            NativeTestSupport.awaitApplicationEngine()
            android.util.Log.i("CellularS15", "Engine ${NativeEngine.getVersion()}")
            val handle = NativeEngine.openFile(file.path, null)
            assertTrue("Wireshark ${NativeEngine.getVersion()} could not reopen mixed PCAPNG", handle > 0)
            try {
                assertEquals(replay.frameSamples.size, NativeEngine.getFrameCount(handle))
                replay.frameSamples.forEachIndexed { index, sample ->
                    val bytes = NativeEngine.getPacketBytes(handle, index)
                    val pdu = checkNotNull(sample.pdu)
                    assertArrayEquals("source ${sample.id}", pdu, bytes.takeLast(pdu.size).toByteArray())
                }
                replay.frameSamples.filter { it.nativeFilter != null }.forEach { sample ->
                    val n = replay.frameNumber(sample)
                    val filter = "frame.number == $n && frame.cap_len == frame.len && (${sample.nativeFilter})"
                    val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
                    assertTrue(result.toString(), result.getBoolean("success"))
                    assertEquals(filter, 1, result.getInt("count"))
                }
            } finally { NativeEngine.closeFile(handle) }
        } finally { temp.deleteRecursively() }
    }
}
