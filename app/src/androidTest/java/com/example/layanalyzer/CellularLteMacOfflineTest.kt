package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class CellularLteMacOfflineTest {
    @Test fun opensHostGeneratedLteMacAndReopensIndependentExports() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("CELLULAR_LTE_MAC_SYNTHETIC") == "true")
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val source = File(context.cacheDir, "cell-x05-synthetic.pcap")
        val original = source.readBytes()
        val header = original.copyOfRange(0, 24)
        assertEquals(252, ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).getInt(20))
        val downlink = "mac-lte.direction == 1 && exported_pdu.p2p_dir == 1 && mac-lte.rnti == 4660 && " +
            "mac-lte.radio-type == 1 && mac-lte.sfn == 512 && mac-lte.subframe == 7 && " +
            "mac-lte.control.timing-advance.command == 5"
        val uplink = "mac-lte.direction == 0 && exported_pdu.p2p_dir == 0 && mac-lte.rnti == 9029 && " +
            "mac-lte.radio-type == 2 && mac-lte.sfn == 513 && mac-lte.subframe == 2 && " +
            "mac-lte.control.power-headroom.level == 20"
        val full = File.createTempFile("lte-mac-full-", ".pcap", context.cacheDir)
        val selected = File.createTempFile("lte-mac-ul-", ".pcap", context.cacheDir)
        try {
            NativeTestSupport.awaitApplicationEngine()
            withCapture(source) { handle ->
                assertEquals(2, NativeEngine.getFrameCount(handle))
                export(handle, full, 2)
                verifyFields(handle, 1, downlink, 0x1d, 0x05)
                verifyFields(handle, 2, uplink, 0x1a, 0x14)
                assertEquals(0, filterCount(handle, "_ws.malformed"))
                assertEquals(1, filterCount(handle, uplink))
                export(handle, selected, 1)
            }
            assertArrayEquals(original, source.readBytes())
            assertArrayEquals(original, full.readBytes())
            val firstLength = ByteBuffer.wrap(original).order(ByteOrder.LITTLE_ENDIAN).getInt(24 + 8)
            assertArrayEquals(header + original.copyOfRange(24 + 16 + firstLength, original.size), selected.readBytes())
            assertTrue(source.delete()) // Remove the staged synthetic input before reopening the exports.
            withCapture(full) { handle ->
                assertEquals(2, NativeEngine.getFrameCount(handle))
                verifyFields(handle, 1, downlink, 0x1d, 0x05)
                verifyFields(handle, 2, uplink, 0x1a, 0x14)
            }
            withCapture(selected) { handle ->
                assertEquals(1, NativeEngine.getFrameCount(handle))
                verifyFields(handle, 1, uplink, 0x1a, 0x14)
            }
            selected.copyTo(File(context.cacheDir, "cell-x05-synthetic-ul.pcap"), overwrite = true)
        } finally {
            full.delete()
            selected.delete()
        }
    }

    private fun verifyFields(handle: Long, frame: Int, filter: String, first: Int, last: Int) {
        assertEquals(1, filterCount(handle, "frame.number == $frame && ($filter) && " +
            "mac-lte.crc-status == 1 && mac-lte.carrier-id == 0 && !_ws.malformed"))
        val bytes = NativeEngine.getPacketBytes(handle, frame - 1)
        assertArrayEquals(byteArrayOf(first.toByte(), last.toByte()), bytes.takeLast(2).toByteArray())
    }

    private fun export(handle: Long, file: File, count: Int) {
        val result = JSONObject(NativeEngine.exportVisibleCapture(handle, file.path))
        assertTrue(result.optString("error"), result.getBoolean("success"))
        assertEquals(count, result.getInt("count"))
    }

    private fun filterCount(handle: Long, filter: String): Int {
        val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
        assertTrue(result.optString("error"), result.getBoolean("success"))
        return result.getInt("count")
    }

    private fun withCapture(file: File, check: (Long) -> Unit) {
        val handle = NativeEngine.openFile(file.path, null)
        assertTrue("Unable to open ${file.name}", handle != 0L)
        try {
            check(handle)
        } finally {
            NativeEngine.closeFile(handle)
        }
    }
}
