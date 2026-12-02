package com.example.layanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.CellularReadableFixtures
import com.example.layanalyzer.capture.cellular.CellularRecordParser
import com.example.layanalyzer.capture.cellular.CellularUpperPdu
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.nio.ByteBuffer

@RunWith(AndroidJUnit4::class)
class CellularControlPlaneNativeTest {
    @Test fun bundledDissectorsReadNewLayoutsAndSafeNasRepresentations() {
        val eps = bytes(0x17, 0x12, 0x34, 0x56, 0x78, 3, 7, 0x69, 1, 0, 3, 0xc2, 0x55, 0x11)
        val container = bytes(0x7e, 0, 0x68, 3, 0, 3, 0xc0, 0x55, 0x11)
        val protected = bytes(0x7e, 1, 0x12, 0x34, 0x56, 0x78, 4) + container
        val ciphered = bytes(0x7e, 4, 0, 0, 0, 0, 4) + container
        val nrHeader = ByteArray(35).apply { this[0] = 28; this[24] = 1; this[29] = 3 }
        val cases = listOf(
            sample(0xb0eb, bytes(1, 15, 0, 0), eps, "nas-eps", "nas_eps.security_header_type == 1 && lpp.transactionNumber == 42"),
            sample(0xb808, bytes(1, 0, 0, 0, 15, 0, 0), protected, "nas-5gs", "nas_5gs.security_header_type == 1 && lpp.transactionNumber == 42"),
            sample(0xb814, bytes(1, 0, 0, 0, 15, 0, 0), container, "nas-5gs", "nas_5gs.mm.message_type == 0x68 && lpp.transactionNumber == 42"),
            sample(0xb821, nrHeader, bytes(0, 0, 0), "nr-rrc.bcch.bch", "nr-rrc")
        )
        val file = File.createTempFile("cell-s07-", ".pcap", InstrumentationRegistry.getInstrumentation().targetContext.cacheDir)
        try {
            RawPcapWriter(file.outputStream()).use { writer ->
                writer.writeHeader(RawPcapWriter.LinkType.WiresharkUpperPdu)
                cases.forEachIndexed { i, sample ->
                    val record = CellularReadableFixtures.record(i + 1L, sample)
                    val pdu = CellularUpperPdu.parse(record) as CellularUpperPdu.Result.Pdu
                    assertEquals(sample.dissector, pdu.dissector)
                    assertArrayEquals(sample.pdu, pdu.bytes)
                    val frame = checkNotNull(CellularUpperPdu.frame(pdu))
                    writer.writePacketMicros(1_800_000_000_000_000L + i, frame, frame.size)
                }
                val record = CellularReadableFixtures.record(5, sample(0xb809, bytes(1, 0, 0, 0, 15, 0, 0), ciphered, "", ""))
                val pdu = CellularRecordParser().parse(record).entries.single().pdus.single()
                assertNull(pdu.frame(record))
                assertArrayEquals(ciphered, pdu.bytes(record))
            }
            NativeTestSupport.awaitApplicationEngine()
            val handle = NativeEngine.openFile(file.absolutePath, null)
            assertTrue(handle > 0)
            try {
                assertEquals(cases.size, NativeEngine.getFrameCount(handle))
                cases.forEachIndexed { index, sample ->
                    val direction = if (index == 0) 0 else 1
                    val filter = "frame.number == ${index + 1} && exported_pdu.p2p_dir == $direction && (${sample.filter}) && !_ws.malformed"
                    val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
                    assertTrue(result.optString("error"), result.getBoolean("success"))
                    assertEquals(filter, 1, result.getInt("count"))
                    val frame = ByteBuffer.wrap(NativeEngine.getPacketBytes(handle, index))
                    frame.position(frame.limit() - sample.pdu.size)
                    assertArrayEquals(sample.pdu, ByteArray(frame.remaining()).also(frame::get))
                }
            } finally { NativeEngine.closeFile(handle) }
        } finally { file.delete() }
    }

    private fun bytes(vararg values: Int) = values.map { it.toByte() }.toByteArray()
    private fun sample(code: Int, header: ByteArray, pdu: ByteArray, dissector: String, filter: String) =
        CellularReadableFixtures.Sample(code, header, pdu, dissector, filter)
}
