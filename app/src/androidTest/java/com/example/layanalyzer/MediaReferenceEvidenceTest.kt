package com.example.layanalyzer

import com.example.layanalyzer.model.ProtocolNode
import java.nio.ByteBuffer
import org.json.JSONObject
import org.junit.Test

internal val mediaFields = mapOf(
    "sip" to listOf("sip.Method", "sip.CSeq", "sip.CSeq.seq", "sip.CSeq.method", "sip.Status-Code"),
    "rtp" to listOf("rtp.seq", "rtp.timestamp", "rtp.p_type"),
    "rtcp" to listOf("rtcp.pt", "rtcp.ssrc.fraction", "rtcp.ssrc.jitter"),
    "sdp" to listOf("sdp.media.media", "sdp.media.port", "sdp.media.proto")
)

internal fun mediaTrees(recordHash: (String) -> Unit = {}): List<ProtocolNode> {
    fun udp(src: Int, dst: Int, payload: ByteArray, reply: Boolean = false) = ByteBuffer.allocate(28 + payload.size).apply {
        put(0x45).put(0).putShort(capacity().toShort()).putInt(0).put(64).put(17).putShort(0)
        val a = 0xc0000201.toInt()
        putInt(if (reply) a + 1 else a).putInt(if (reply) a else a + 1)
        putShort(10, checksum(ByteBuffer.wrap(array(), 0, 20)))
        putShort(src.toShort()).putShort(dst.toShort()).putShort((8 + payload.size).toShort()).putShort(0)
        put(payload)
    }.array()
    fun sip(reply: Boolean): ByteArray {
        val host = if (reply) "192.0.2.2" else "192.0.2.1"
        val port = if (reply) 6000 else 4000
        val body = listOf(
            "v=0", "o=- 1 1 IN IP4 $host", "s=Test", "c=IN IP4 $host", "t=0 0",
            "m=audio $port RTP/AVP 0 96", "a=rtpmap:96 L16/8000", "m=video ${port + 2} RTP/AVP 31"
        ).joinToString("\r\n", postfix = "\r\n")
        val message = listOf(
            if (reply) "SIP/2.0 200 OK" else "INVITE sip:b@example.test SIP/2.0",
            "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK01", "Max-Forwards: 70",
            "From: <sip:a@example.test>;tag=1", "To: <sip:b@example.test>" + if (reply) ";tag=2" else "",
            "Call-ID: test@example.test", "CSeq: 42 INVITE", "Contact: <sip:user@$host>",
            "Content-Type: application/sdp", "Content-Length: " + body.length, "", body
        ).joinToString("\r\n")
        return udp(5060, 5060, message.toByteArray(), reply)
    }
    fun rtp(pt: Byte, seq: Short) = udp(4000, 6000, ByteBuffer.allocate(20).apply {
        put(0x80.toByte()).put(pt).putShort(seq).putInt(seq * 160).putInt(1).putLong(0)
    }.array())
    // Two reception blocks in an SR, a further RR block, then SDES in the same compound packet.
    val compound = ByteBuffer.allocate(76 + 32 + 16).apply {
        fun block(id: Int) {
            putInt(id).putInt(0).putInt(42).putInt(id * 10).putLong(0)
        }
        putShort(0x82c8.toShort()).putShort(18).putInt(1).putLong(0).putInt(320).putInt(2).putInt(16)
        block(2)
        block(3)
        putShort(0x81c9.toShort()).putShort(7).putInt(1)
        block(4)
        putShort(0x81ca.toShort()).putShort(3).putInt(1).put(1).put(4).put("test".toByteArray()).putShort(0)
    }.array()
    val frames = listOf(sip(false), sip(true), rtp(0, 1), rtp(96, 2), udp(4001, 6001, compound))
    return referenceTrees(frames.size, recordHash) { writer ->
        frames.forEachIndexed { index, bytes ->
            writer.writePacketMicros(1_700_000_000_000_000L + index * 1000, bytes, bytes.size)
        }
    }
}

class MediaReferenceEvidenceTest {
    @Test
    fun freezeMediaFieldsFromRegisteredEngineAndActualTrees() {
        var digest = ""
        val trees = mediaTrees { digest = it }
        for ((protocol, names) in mediaFields) {
            recordReferenceFields(protocol, names, JSONObject().put("inputSha256", digest), trees) { name, index ->
                when {
                    index < 2 && protocol == "sdp" -> 2
                    index < 2 && name.startsWith("sip.CSeq") -> 1
                    index == 0 && name == "sip.Method" -> 1
                    index == 1 && name == "sip.Status-Code" -> 1
                    index in 2..3 && protocol == "rtp" -> 1
                    index == 4 && protocol == "rtcp" -> 3
                    else -> 0
                }
            }
        }
    }
}
