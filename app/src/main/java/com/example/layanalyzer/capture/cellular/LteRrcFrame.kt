package com.example.layanalyzer.capture.cellular

import java.nio.ByteBuffer

/** These are GSMTAP subtypes, not Qualcomm PDU numbers. The helper only carries DL-SCH. */
internal enum class LteBroadcast(val subtype: Byte) { BcchBch(4), BcchDlSch(5) }

internal object LteRrcFrame {
    private const val GSMTAP = 16
    const val MAX_PDU = 65535 - 28 - GSMTAP

    fun encode(channel: LteBroadcast, pdu: ByteArray): ByteArray = encode(channel.subtype, false, pdu)

    fun encode(channel: LteRrcChannel, pdu: ByteArray): ByteArray = encode(channel.subtype, channel.uplink, pdu)

    private fun encode(subtype: Byte, uplink: Boolean, pdu: ByteArray): ByteArray {
        require(pdu.size in 1..MAX_PDU)
        return SyntheticUdp.encode(4729, GSMTAP + pdu.size) {
            val start = position()
            put(2).put(4).put(0x0d) // GSMTAP v2, four words, LTE RRC
            putShort(start + 4, (if (uplink) 0x4000 else 0).toShort())
            put(start + 12, subtype)
            position(start + GSMTAP)
            put(pdu)
        }
    }
}

internal object SyntheticUdp {
    private const val IP = 20
    private const val UDP = 8
    private const val LOOPBACK = 0x7f000001

    /** Complete LINKTYPE_RAW frame. No socket, actual endpoint, or inferred direction. */
    fun encode(port: Int, length: Int, fill: ByteBuffer.() -> Unit): ByteArray {
        require(length in 1..(65535 - IP - UDP))
        val udpLength = UDP + length
        val b = ByteBuffer.allocate(IP + udpLength) // network byte order
        b.put(0x45).put(0).putShort(b.capacity().toShort()).putInt(0)
        b.put(64).put(17).putShort(0).putInt(LOOPBACK).putInt(LOOPBACK)
        b.putShort(10, checksum(b.array(), 0, IP, 0).toShort())
        b.putShort(port.toShort()).putShort(port.toShort()).putShort(udpLength.toShort()).putShort(0)
        b.fill()
        check(!b.hasRemaining())
        val pseudo = 2 * ((LOOPBACK ushr 16) + (LOOPBACK and 0xffff)) + 17 + udpLength
        val udpChecksum = checksum(b.array(), IP, udpLength, pseudo)
        b.putShort(IP + 6, (if (udpChecksum == 0) 0xffff else udpChecksum).toShort())
        return b.array()
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int, initial: Int): Int {
        var sum = initial.toLong()
        val end = offset + length
        var i = offset
        while (i < end) {
            sum += (data[i++].toInt() and 255) shl 8
            if (i < end) sum += data[i++].toInt() and 255
        }
        while (sum > 0xffff) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.toInt() xor 0xffff
    }
}
