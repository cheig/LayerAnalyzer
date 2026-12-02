package com.example.layanalyzer

import com.example.layanalyzer.data.CellularTimeline
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

internal object CellularTimelineFixture {
    private val le = ByteOrder.LITTLE_ENDIAN
    private val be = ByteOrder.BIG_ENDIAN
    const val epoch = 1_700_000_000L
    const val secret = "X08_SYNTHETIC_SECRET_MUST_NOT_BE_COPIED"
    private val src = byteArrayOf(192.toByte(), 0, 2, 1)
    private val dst = byteArrayOf(192.toByte(), 0, 2, 2)
    private val ethernet = byteArrayOf(2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0)

    private fun sip(method: String, withSdp: Boolean): ByteArray {
        val sdp = if (withSdp) "v=0\r\no=test 1 1 IN IP4 192.0.2.2\r\ns=test\r\nc=IN IP4 192.0.2.2\r\n" +
            "t=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtcp:4001\r\n" else ""
        return ("$method sip:b@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKx\r\n" +
            "From: <sip:a@192.0.2.1>;tag=x\r\nTo: <sip:b@192.0.2.2>\r\nCall-ID: x08-$method@example.test\r\n" +
            "CSeq: 1 $method\r\n" + (if (withSdp) "Content-Type: application/sdp\r\n" else "") +
            "Content-Length: ${sdp.length}\r\n\r\n$sdp").encodeToByteArray()
    }

    val modem = byteArrayOf(0, 12, 0, 4, 's'.code.toByte(), 'i'.code.toByte(), 'p'.code.toByte(), 0, 0, 0, 0, 0) + sip("OPTIONS", false)
    val phone = ip(51234, 12345, byteArrayOf(4, 5, 6, 7))
    val invite = ethernet + ip(5060, 5060, sip("INVITE", true))
    val rtp = ethernet + ip(5000, 4000, byteArrayOf(0x80.toByte(), 0, 0, 42, 0, 0, 0, 1, 1, 2, 3, 4, 0x7f))
    val rtcp = ethernet + ip(5001, 4001, byteArrayOf(0x80.toByte(), 201.toByte(), 0, 1, 1, 2, 3, 4))
    val pfcp = ethernet + ip(8805, 8805, byteArrayOf(0x20, 1, 0, 12, 0, 0, 1, 0, 0, 96, 0, 4, 0, 0, 0, 1))

    fun inputs(dir: File, aligned: Boolean = false): List<CellularTimeline.Input> {
        val modemFile = File(dir, "modem.pcap").apply { writeBytes(classic(252, modem, 200_000)) }
        val phoneFile = File(dir, "phone.pcap").apply {
            writeBytes(classic(101, phone, 100_000_123, be, nanos = true, wireLength = phone.size + 8))
        }
        val networkFile = File(dir, "network.pcapng").apply { writeBytes(networkPcapng()) }
        return listOf(CellularTimeline.Input(CellularTimeline.Source.MODEM, modemFile, if (aligned) CellularTimeline.Clock(-25_000, 25) else null),
            CellularTimeline.Input(CellularTimeline.Source.PHONE_IP, phoneFile, if (aligned) CellularTimeline.Clock(100_000, 50) else null),
            CellularTimeline.Input(CellularTimeline.Source.NETWORK, networkFile, if (aligned) CellularTimeline.Clock(0, 10) else null))
    }

    private fun networkPcapng(): ByteArray = ByteArrayOutputStream().apply {
        // First input section is big-endian with an offset. Second reuses local ID 0.
        block(be, 0x0a0d0d0a, section(be))
        block(be, 1, idb(be, 512) + option(be, 14, bytes(8, be).putLong(1L).array()) + option(be, 0, byteArrayOf()))
        val secretBytes = secret.encodeToByteArray()
        block(be, 10, bytes(8, be).putInt(0x544c534b).putInt(secretBytes.size).array() + pad(secretBytes))
        epb(be, (epoch - 1) * 1_000_000 + 150_000, invite)
        epb(be, (epoch - 1) * 1_000_000 + 160_000, rtp)
        epb(be, (epoch - 1) * 1_000_000 + 170_000, rtcp)
        block(le, 0x0a0d0d0a, section(le))
        block(le, 1, idb(le, 1024))
        epb(le, epoch * 1_000_000 + 250_000, pfcp)
    }.toByteArray()

    fun classic(link: Int, packet: ByteArray, fraction: Int, order: ByteOrder = le, nanos: Boolean = false,
                wireLength: Int = packet.size): ByteArray = bytes(40 + packet.size, order)
        .putInt(if (nanos) 0xa1b23c4d.toInt() else 0xa1b2c3d4.toInt()).putShort(2).putShort(4)
        .putLong(0).putInt(65_535).putInt(link).putInt(epoch.toInt()).putInt(fraction)
        .putInt(packet.size).putInt(wireLength).put(packet).array()

    private fun ip(srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray = bytes(28 + payload.size, be)
        .put(0x45).put(0).putShort((28 + payload.size).toShort()).putInt(0).put(64).put(17).putShort(0)
        .put(src).put(dst).putShort(srcPort.toShort()).putShort(dstPort.toShort()).putShort((8 + payload.size).toShort())
        .putShort(0).put(payload).array()

    private fun section(order: ByteOrder) = bytes(16, order).putInt(0x1a2b3c4d).putShort(1).putShort(0).putLong(-1).array()
    private fun idb(order: ByteOrder, snap: Int) = bytes(8, order).putShort(1).putShort(0).putInt(snap).array()
    private fun option(order: ByteOrder, code: Int, value: ByteArray) =
        bytes(4, order).putShort(code.toShort()).putShort(value.size.toShort()).array() + pad(value)
    private fun ByteArrayOutputStream.epb(order: ByteOrder, ticks: Long, packet: ByteArray) = block(order, 6,
        bytes(20, order).putInt(0).putInt((ticks ushr 32).toInt()).putInt(ticks.toInt())
            .putInt(packet.size).putInt(packet.size).array() + pad(packet))
    private fun ByteArrayOutputStream.block(order: ByteOrder, type: Int, body: ByteArray) {
        val size = body.size + 12
        write(bytes(8, order).putInt(type).putInt(size).array()); write(body); write(bytes(4, order).putInt(size).array())
    }
    private fun pad(bytes: ByteArray) = bytes.copyOf((bytes.size + 3) and -4)
    private fun bytes(size: Int, order: ByteOrder) = ByteBuffer.allocate(size).order(order)
}
