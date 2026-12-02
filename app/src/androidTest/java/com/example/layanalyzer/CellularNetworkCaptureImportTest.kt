// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.json.JSONObject

/** Synthetic offline PCAPNG regression; it never uses or stores an authorized user capture. */
@RunWith(AndroidJUnit4::class)
class CellularNetworkCaptureImportTest {
    @Before fun ready() { NativeTestSupport.awaitApplicationEngine() }

    @Test fun pcapngKeepsInterfaceOrderTimestampsAndNetworkProtocolDispatch() {
        val records = listOf(
            CaptureRecord("N4-PFCP", 1_700_000_000_123_456L, ethernetIpv4Udp(8805, 8805, pfcpHeartbeat())),
            CaptureRecord("N3-GTPU", 1_700_000_000_143_456L, ethernetIpv4Udp(2152, 2152, gtpuEcho())),
            CaptureRecord("N2-NGAP", 1_700_000_000_163_456L, ethernetIpv4Sctp(38412, 38412, 60, errorIndication(9))),
            CaptureRecord("S1-MME", 1_700_000_000_183_456L, ethernetIpv4Sctp(36412, 36412, 18, errorIndication(15)))
        )
        val bytes = pcapng(records)
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val file = File(context.cacheDir, "cell-x07-${UUID.randomUUID()}.pcapng")
        file.writeBytes(bytes)
        val handle = NativeEngine.openFile(file.path, null)
        try {
            assertNotEquals(NativeEngine.getLastError(), 0L, handle)
            assertEquals(records.size, NativeEngine.getFrameCount(handle))
            val summaries = NativeEngine.getPacketSummaries(handle, 0, records.size).toList()
            assertEquals((1..records.size).toList(), summaries.map { it.num })
            assertEquals(
                summaries.map { "id=${it.interfaceId}, name='${it.interfaceName}', protocol=${it.protocol}" }.toString(),
                records.map { it.interfaceName },
                summaries.map { it.interfaceName }
            )
            assertEquals((0 until records.size).toList(), summaries.map { it.interfaceId })
            assertEquals(
                listOf("1700000000.123456", "1700000000.143456", "1700000000.163456", "1700000000.183456"),
                summaries.map { String.format(java.util.Locale.US, "%.6f", it.time) }
            )

            val firstPage = JSONObject(NativeEngine.queryPacketSummaries(handle, "pfcp || ngap", 0, 1))
            assertTrue(firstPage.optBoolean("success"))
            assertEquals(2, firstPage.getInt("total"))
            assertEquals(1, firstPage.getInt("returned"))
            val firstItem = firstPage.getJSONArray("items").getJSONObject(0)
            assertEquals(1, firstItem.getInt("frameNumber"))
            assertEquals(0, firstItem.getInt("interfaceId"))
            assertEquals("N4-PFCP", firstItem.getString("interfaceName"))

            val secondPage = JSONObject(NativeEngine.queryPacketSummaries(handle, "pfcp || ngap", 1, 1))
            assertTrue(secondPage.optBoolean("success"))
            assertEquals(1, secondPage.getInt("returned"))
            val secondItem = secondPage.getJSONArray("items").getJSONObject(0)
            assertEquals(3, secondItem.getInt("frameNumber"))
            assertEquals(2, secondItem.getInt("interfaceId"))
            assertEquals("N2-NGAP", secondItem.getString("interfaceName"))

            val protocolFilters = listOf("pfcp", "gtp", "ngap", "s1ap")
            summaries.forEachIndexed { index, summary ->
                assertTrue("Frame ${index + 1} protocol: ${summary.protocol}",
                    summary.protocol.lowercase().contains(protocolFilters[index]))
                assertArrayEquals(records[index].packet, NativeEngine.getPacketBytes(handle, index))
                val details = NativeEngine.getPacketDetails(handle, index).lowercase()
                assertTrue("Frame ${index + 1} should retain its interface field", details.contains("frame.interface_id"))
                assertTrue("Frame ${index + 1} should dispatch to ${protocolFilters[index]}",
                    details.contains(protocolFilters[index]))
            }
            assertArrayEquals("Offline analysis must not rewrite the source capture", bytes, file.readBytes())
            if (InstrumentationRegistry.getArguments().getString("CELL_X07_KEEP_SYNTHETIC") == "true") {
                File(context.cacheDir, "cell-x07-synthetic.pcapng").writeBytes(bytes)
            }
        } finally {
            if (handle != 0L) NativeEngine.closeFile(handle)
            file.delete()
        }
    }

    private data class CaptureRecord(val interfaceName: String, val timestampMicros: Long, val packet: ByteArray)

    private fun pcapng(records: List<CaptureRecord>): ByteArray = ByteArrayOutputStream().apply {
        writeBlock(0x0a0d0d0a, littleEndian(16).putInt(0x1a2b3c4d).putShort(1).putShort(0).putLong(-1).array())
        // IDBs need only precede their own packets; later ones are read during indexing.
        records.forEachIndexed { index, record ->
            writeBlock(1, interfaceDescription(record.interfaceName))
            writeBlock(6, enhancedPacket(index, record))
        }
    }.toByteArray()

    private fun interfaceDescription(name: String): ByteArray {
        val options = ByteArrayOutputStream().apply {
            writeOption(2, name.toByteArray(Charsets.UTF_8))
            writeOption(3, "Synthetic test interface $name".toByteArray(Charsets.UTF_8))
            writeOption(0, byteArrayOf())
        }.toByteArray()
        return littleEndian(8 + options.size)
            .putShort(1).putShort(0).putInt(262_144).put(options).array()
    }

    private fun enhancedPacket(interfaceId: Int, record: CaptureRecord): ByteArray {
        val padding = (4 - record.packet.size % 4) % 4
        val timestamp = record.timestampMicros
        return littleEndian(20 + record.packet.size + padding)
            .putInt(interfaceId)
            .putInt((timestamp ushr 32).toInt())
            .putInt(timestamp.toInt())
            .putInt(record.packet.size)
            .putInt(record.packet.size)
            .put(record.packet)
            .put(ByteArray(padding))
            .array()
    }

    private fun ByteArrayOutputStream.writeBlock(type: Int, body: ByteArray) {
        require(body.size % 4 == 0)
        val totalLength = 12 + body.size
        write(littleEndian(totalLength).putInt(type).putInt(totalLength).put(body).putInt(totalLength).array())
    }

    private fun ByteArrayOutputStream.writeOption(code: Int, value: ByteArray) {
        val padding = (4 - value.size % 4) % 4
        write(littleEndian(4 + value.size + padding)
            .putShort(code.toShort()).putShort(value.size.toShort()).put(value).put(ByteArray(padding)).array())
    }

    private fun pfcpHeartbeat(): ByteArray = byteArrayOf(
        0x20, 0x01, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x60, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01
    )

    private fun gtpuEcho(): ByteArray = byteArrayOf(
        0x32, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00
    )

    private fun errorIndication(procedure: Int): ByteArray =
        byteArrayOf(0x00, procedure.toByte(), 0x40, 0x03, 0x00, 0x00, 0x00)

    private fun ethernetIpv4Udp(sourcePort: Int, destinationPort: Int, payload: ByteArray): ByteArray {
        val transport = ByteBuffer.allocate(8 + payload.size).order(ByteOrder.BIG_ENDIAN)
            .putShort(sourcePort.toShort()).putShort(destinationPort.toShort())
            .putShort((8 + payload.size).toShort()).putShort(0).put(payload).array()
        return ethernetIpv4(17, transport)
    }

    private fun ethernetIpv4Sctp(sourcePort: Int, destinationPort: Int, ppid: Int, payload: ByteArray): ByteArray {
        val dataChunkLength = 16 + payload.size
        val paddedChunkLength = (dataChunkLength + 3) and 0x7ffffffc
        val transport = ByteBuffer.allocate(12 + paddedChunkLength).order(ByteOrder.BIG_ENDIAN)
            .putShort(sourcePort.toShort()).putShort(destinationPort.toShort())
            .putInt(0).putInt(0)
            .put(0).put(3).putShort(dataChunkLength.toShort())
            .putInt(1).putShort(0).putShort(0).putInt(ppid).put(payload)
            .put(ByteArray(paddedChunkLength - dataChunkLength)).array()
        return ethernetIpv4(132, transport)
    }

    private fun ethernetIpv4(protocol: Int, payload: ByteArray): ByteArray {
        val source = byteArrayOf(192.toByte(), 0, 2, 1)
        val destination = byteArrayOf(198.toByte(), 51, 100, 2)
        val ipv4 = ByteBuffer.allocate(20 + payload.size).order(ByteOrder.BIG_ENDIAN)
            .put(0x45).put(0).putShort((20 + payload.size).toShort())
            .putShort(1).putShort(0).put(64).put(protocol.toByte()).putShort(0)
            .put(source).put(destination).put(payload).array()
        return ByteBuffer.allocate(14 + ipv4.size).order(ByteOrder.BIG_ENDIAN)
            .put(byteArrayOf(0, 1, 2, 3, 4, 5))
            .put(byteArrayOf(6, 7, 8, 9, 10, 11))
            .putShort(0x0800.toShort()).put(ipv4).array()
    }

    private fun littleEndian(size: Int) = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN)
}
