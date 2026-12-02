package com.example.layanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.CellularRecordParser
import com.example.layanalyzer.capture.cellular.CellularUpperPdu
import com.example.layanalyzer.capture.cellular.FullLogRecord
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class CellularLteAccessNativeTest {
    @Test fun reopensCompleteRlcSrbWithContextAndOriginalBytes() {
        val parser = CellularRecordParser()
        val cfg = record(1, 0xb081, 0x40, 1, "01 01 00 00 01 02 01 01 01 03 02 02 01 32 00 14 00")
        parser.parse(cfg)
        val status = "01 08" // AM STATUS, ACK_SN = 66, E1 = 0.
        val rlc = record(2, 0xb082, 0x41, 3, "02 01 0a 00 00 00 00 00 00 00 00 00 00 00 01 00 12 00 02 00 02 00 00 $status")
        val parsed = parser.parse(rlc).entries.single()
        val pdu = parsed.pdus.single()
        assertArrayEquals(hex(status), pdu.bytes(rlc))
        val frame = checkNotNull(pdu.frame(rlc))
        val malformed = checkNotNull(CellularUpperPdu.frame(CellularUpperPdu.Result.Pdu(
            "layeranalyzer-rlc-lte-am-srb", hex(status), CellularUpperPdu.Direction.Downlink, listOf(1, 5, 2, 0, 7))))
        val file = File.createTempFile("cell-s08-", ".pcap", InstrumentationRegistry.getInstrumentation().targetContext.cacheDir)
        try {
            RawPcapWriter(file.outputStream()).use { writer ->
                writer.writeHeader(RawPcapWriter.LinkType.WiresharkUpperPdu)
                writer.writePacketMicros(1_800_000_000_000_000L, frame, frame.size)
                writer.writePacketMicros(1_800_000_000_000_001L, malformed, malformed.size)
            }
            NativeTestSupport.awaitApplicationEngine()
            val handle = NativeEngine.openFile(file.absolutePath, null)
            assertTrue(handle > 0)
            try {
                val filter = "exported_pdu.p2p_dir == 1 && rlc-lte.direction == 1 && rlc-lte.channel-id == 2 && rlc-lte.am.ack-sn == 66 && !_ws.malformed"
                val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
                assertTrue(result.optString("error"), result.getBoolean("success"))
                assertEquals(filter, 1, result.getInt("count"))
                assertArrayEquals(frame, NativeEngine.getPacketBytes(handle, 0))
            } finally { NativeEngine.closeFile(handle) }
        } finally { file.delete() }
    }

    private fun record(id: Long, code: Int, subpacket: Int, version: Int, text: String): FullLogRecord {
        val bytes = hex(text)
        val size = bytes.size + 20
        val raw = byteArrayOf(size.toByte(), 0, code.toByte(), (code ushr 8).toByte()) + ByteArray(8) +
            byteArrayOf(1, 1, 0, 0, subpacket.toByte(), version.toByte(), (bytes.size + 4).toByte(), 0) + bytes
        return FullLogRecord(id, id, code, 0, 2, 7, raw)
    }

    private fun hex(text: String) = text.split(' ').map { it.toInt(16).toByte() }.toByteArray()
}
