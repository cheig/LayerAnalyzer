package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.RawPcapWriter
import java.io.DataInputStream
import java.io.File
import java.io.OutputStream

/** Synthetic v23 DCI record, or exactly one separately authorized private callback. */
internal object NrMibReplay {
    val synthetic: ByteArray get() = byteArrayOf(
        50, 0, 0x21, 0xb8.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, // length, code, timestamp
        23, 0, 0, 0, 15, 4, 0, 0, 0, // version, RRC release, RBID, PCI
        1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, // CGI, ARFCN, SFN
        1, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, // BCH, SIB mask, length, flags, segment
        0x2a, 0x54, 0xa8.toByte()
    )
    val lte: ByteArray get() = byteArrayOf(0, 0, 0)
    const val NR_FILTER = "nr-rrc.mib_element && !lte_rrc && !_ws.malformed"
    const val LTE_FILTER = "lte-rrc.dl_Bandwidth && !nr-rrc && !_ws.malformed"

    fun readPrivate(file: File): ByteArray = DataInputStream(file.inputStream().buffered()).use {
        ByteArray(50).also { record ->
            it.readFully(record)
            require(it.read() == -1) { "Expected one v23 BCH record" }
        }
    }

    fun write(output: OutputStream, record: ByteArray, withLte: Boolean) {
        val pdu = requireNotNull(NrMibCandidate().accept(record)) { "Not a complete v23 NR MIB" }
        RawPcapWriter(output).use { writer ->
            writer.writeHeader(RawPcapWriter.LinkType.WiresharkUpperPdu)
            fun put(channel: ReplayDissector, bytes: ByteArray) {
                val frame = channel.frame(bytes)
                writer.writePacket(0L, frame, frame.size) // offline replay, not modem time
            }
            put(ReplayDissector.Nr, pdu)
            if (withLte) put(ReplayDissector.Lte, lte)
        }
    }
}
