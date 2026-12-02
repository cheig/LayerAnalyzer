package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.FiveGsNasReplay
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

class CellularFiveGsNasTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun syntheticRegistrationComplete() = replay(FiveGsNasReplay.synthetic)

    @Test fun authorizedRegistrationComplete() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("fiveGsReplay") == "consented")
        replay(FiveGsNasReplay.readPrivate(File(context.filesDir, "cellular-probe/5gmm-ul-v1.bin")))
    }

    private fun replay(record: ByteArray) {
        NativeTestSupport.awaitApplicationEngine()
        val file = File.createTempFile("5gmm-", ".pcap", context.cacheDir)
        try {
            file.outputStream().use { FiveGsNasReplay.write(it, record) }
            val handle = NativeEngine.openFile(file.path, null)
            assertTrue("Cannot open 5GMM replay", handle != 0L)
            try {
                assertEquals(1, NativeEngine.getFrameCount(handle))
                val result = JSONObject(NativeEngine.applyDisplayFilter(handle, FiveGsNasReplay.FILTER))
                assertTrue(result.optString("error"), result.getBoolean("success"))
                assertEquals(1, result.getInt("count"))
                val frame = NativeEngine.getPacketBytes(handle, 0)
                assertEquals(19, frame.size) // name TLV + end TLV + 3-byte Registration complete
                assertTrue("PDU mismatch", frame.copyOfRange(16, 19).contentEquals(record.copyOfRange(19, 22)))
            } finally { NativeEngine.closeFile(handle) }
        } finally { assertTrue("Could not remove temporary replay", file.delete()) }
    }
}
