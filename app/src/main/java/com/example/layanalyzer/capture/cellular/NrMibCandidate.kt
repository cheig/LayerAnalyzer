// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.capture.cellular

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Offline CELL-12 candidate only. No product selection, subscription or IPC bit. */
internal class NrMibCandidate {
    var segmented = 0L
        private set
    var rejected = 0L
        private set

    /** One DCI callback, not a DIAG stream. Layout: SCAT diagnrlogparser.parse_nr_rrc, v23 only. */
    fun accept(record: ByteArray): ByteArray? {
        fun reject(): ByteArray? { rejected++; return null }
        val body = 12
        val header = body + 35
        if (record.size < header) return reject()
        val buf = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        fun u16(at: Int) = buf.getShort(at).toInt() and 0xffff
        if (u16(0) != record.size || u16(2) != 0xb821 || buf.getInt(body) != 23 ||
            record[body + 24] != 1.toByte() || u16(body + 29) != record.size - header) return reject()
        if (record[body + 34] != 0.toByte()) { segmented++; return null }
        // TS 38.331 BCCH-BCH: CHOICE mib (0), exactly 24 bits including the choice.
        if (record.size != header + 3 || record[header] < 0) return reject()
        return record.copyOfRange(header, record.size)
    }
}
