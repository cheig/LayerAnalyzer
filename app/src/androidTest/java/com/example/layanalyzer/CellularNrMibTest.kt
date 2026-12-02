package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.NrMibReplay
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

class CellularNrMibTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun syntheticBch() = replay(NrMibReplay.synthetic)

    /** Passive file replay only. Does not start a helper or request root. */
    @Test fun authorizedLocalBch() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("nrReplay") == "consented")
        replay(NrMibReplay.readPrivate(File(context.filesDir, "cellular-probe/nr-v23-bch.bin")))
    }

    private fun replay(record: ByteArray) {
        NativeTestSupport.awaitApplicationEngine()
        for (mixed in listOf(false, true)) {
            val file = File.createTempFile("nr-bch-", ".pcap", context.cacheDir)
            try {
                file.outputStream().use { NrMibReplay.write(it, record, mixed) }
                val handle = NativeEngine.openFile(file.path, null)
                assertTrue("Cannot open upper-PDU pcap", handle != 0L)
                try {
                    assertEquals(if (mixed) 2 else 1, NativeEngine.getFrameCount(handle))
                    fun checkPayload(index: Int, expected: ByteArray) {
                        val frame = NativeEngine.getPacketBytes(handle, index)
                        // Both names occupy 16 padded bytes; two TLV headers occupy another 8.
                        assertEquals(24 + expected.size, frame.size)
                        assertTrue("PDU mismatch", frame.copyOfRange(24, frame.size).contentEquals(expected))
                    }
                    checkPayload(0, record.copyOfRange(47, 50))
                    if (mixed) checkPayload(1, NrMibReplay.lte)
                    fun count(filter: String): Int {
                        val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
                        assertTrue(result.optString("error"), result.getBoolean("success"))
                        return result.getInt("count")
                    }
                    assertEquals(1, count("frame.number == 1 && " + NrMibReplay.NR_FILTER))
                    assertEquals(if (mixed) 1 else 0, count(NrMibReplay.LTE_FILTER))
                } finally { NativeEngine.closeFile(handle) }
            } finally { assertTrue("Could not remove temporary replay", file.delete()) }
        }
    }
}
