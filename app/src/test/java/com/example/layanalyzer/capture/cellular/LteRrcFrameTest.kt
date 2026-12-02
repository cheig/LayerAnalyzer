package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.RawPcapWriter
import org.junit.Assert.*
import org.junit.Assume.assumeNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer

class LteRrcFrameTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun lengthsHeadersAndPayloadIncludeTheMaximumOddSizedPdu() {
        for (size in listOf(1, 28, 65491)) {
            val pdu = ByteArray(size) { (it xor 255).toByte() }
            val frame = LteRrcFrame.encode(LteBroadcast.BcchDlSch, pdu)
            val b = ByteBuffer.wrap(frame)
            fun u16(offset: Int) = b.getShort(offset).toInt() and 0xffff
            assertEquals(size + 44, frame.size)
            assertEquals(frame.size, u16(2))
            assertEquals(0x45, frame[0].toInt()); assertEquals(17, frame[9].toInt())
            assertEquals(4729, u16(22)); assertEquals(size + 24, u16(24))
            assertArrayEquals(byteArrayOf(2, 4, 13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0),
                frame.copyOfRange(28, 44))
            assertArrayEquals(pdu, frame.copyOfRange(44, frame.size))
            // Independent verifier: include the checksums already in the packet.
            fun folded(bytes: ByteArray) = bytes.asList().chunked(2).sumOf { word ->
                ((word[0].toLong() and 255) shl 8) + ((word.getOrNull(1)?.toLong() ?: 0) and 255)
            } % 65535
            assertEquals(0L, folded(frame.copyOf(20)))
            val pseudoHeader = frame.copyOfRange(12, 20) + byteArrayOf(0, 17, frame[24], frame[25])
            assertNotEquals(0, u16(26))
            assertEquals(0L, folded(pseudoHeader + frame.copyOfRange(20, frame.size)))
        }
        for (size in listOf(0, 65492)) assertThrows(IllegalArgumentException::class.java) {
            LteRrcFrame.encode(LteBroadcast.BcchDlSch, ByteArray(size))
        }
    }

    /** Optional independent decoder. No radio samples are packaged or passed to tshark. */
    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopDecodesBothSyntheticBroadcasts() {
        val tshark = System.getenv("CELLULAR_TSHARK")
        assumeNotNull(tshark)
        val file = temp.newFile("broadcasts.pcap")
        RawPcapWriter(file.outputStream()).use { writer ->
            writer.writeHeader()
            val sib1 = ByteArray(15).apply { this[0] = 0x40; this[1] = 0x40 }
            for ((channel, pdu) in listOf(LteBroadcast.BcchBch to ByteArray(3), LteBroadcast.BcchDlSch to sib1)) {
                val frame = LteRrcFrame.encode(channel, pdu)
                writer.writePacket(1000L, frame, frame.size)
            }
        }
        for ((index, field) in listOf("lte-rrc.dl_Bandwidth", "lte-rrc.systemInformationBlockType1_element").withIndex()) {
            val process = ProcessBuilder(tshark, "-n", "-r", file.path, "-o", "ip.check_checksum:TRUE",
                "-o", "udp.check_checksum:TRUE", "-Y", "gsmtap.type == 0x0d && $field && !_ws.malformed && " +
                    "ip.checksum.status == 1 && udp.checksum.status == 1", "-T", "fields", "-e", "frame.number").start()
            val frames = process.inputStream.bufferedReader().use { it.readText().trim() }
            assertEquals(0, process.waitFor())
            assertEquals((index + 1).toString(), frames)
        }
    }
}
