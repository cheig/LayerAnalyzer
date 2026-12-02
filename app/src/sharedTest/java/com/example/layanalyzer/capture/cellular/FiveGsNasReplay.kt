// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.RawPcapWriter
import java.io.DataInputStream
import java.io.File
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Offline CELL-13 acceptance only. One outgoing plain 5GMM log, never a NAS stream. */
internal object FiveGsNasReplay {
    const val ITEM_ID = "5gs_5gmm_ul_registration_complete"
    const val FILTER = "nas_5gs.epd == 0x7e && nas_5gs.security_header_type == 0 && " +
        "nas_5gs.mm.message_type == 0x43 && !nas-eps && !_ws.malformed"
    private const val PDU_OFFSET = 12 + 7 // DCI header + SCAT parse_nr_nas v1 header
    private const val RECORD_SIZE = PDU_OFFSET + 3
    val synthetic get() = byteArrayOf(22, 0, 0x0b, 0xb8.toByte(), 1, 2, 3, 4, 5, 6, 7, 8,
        1, 0, 0, 0, 15, 0, 0, 0x7e, 0, 0x43)

    fun readPrivate(file: File): ByteArray = DataInputStream(file.inputStream()).use { input ->
        ByteArray(RECORD_SIZE).also {
            input.readFully(it)
            require(input.read() == -1) { "Expected one complete 5GMM candidate record" }
        }
    }

    /** Validate the whole callback before writing even a pcap header. No prefix or summary fallback. */
    fun write(output: OutputStream, record: ByteArray) {
        require(record.size == RECORD_SIZE)
        val header = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        require(header.getShort(0).toInt() == RECORD_SIZE && (header.getShort(2).toInt() and 0xffff) == 0xb80b)
        require(header.getInt(12) == 1)
        val pdu = record.copyOfRange(PDU_OFFSET, RECORD_SIZE)
        require(pdu.contentEquals(byteArrayOf(0x7e, 0, 0x43))) // TS 24.501: no optional IE
        val frame = ReplayDissector.Nas5gs.frame(pdu)
        RawPcapWriter(output).use { writer ->
            writer.writeHeader(RawPcapWriter.LinkType.WiresharkUpperPdu)
            writer.writePacket(0L, frame, frame.size)
        }
    }
}
