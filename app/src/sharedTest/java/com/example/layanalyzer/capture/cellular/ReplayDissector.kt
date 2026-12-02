// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.capture.cellular

import java.nio.ByteBuffer

/** Offline Wireshark Upper PDU (252), network-order TLVs. No capture metadata. */
internal enum class ReplayDissector(private val dissector: String) {
    Nr("nr-rrc.bcch.bch"), Lte("lte-rrc.bcch.bch"), Nas5gs("nas-5gs");

    fun frame(pdu: ByteArray): ByteArray {
        require(pdu.size == 3) // All three replay fixtures are complete three-octet messages.
        val name = dissector.toByteArray(Charsets.US_ASCII)
        val padded = (name.size + 3) and -4
        return ByteBuffer.allocate(4 + padded + 4 + pdu.size).apply {
            putShort(12) // EXP_PDU_TAG_DISSECTOR_NAME
            putShort(padded.toShort())
            put(name)
            position(4 + padded)
            putInt(0) // end of options
            put(pdu)
        }.array()
    }
}
