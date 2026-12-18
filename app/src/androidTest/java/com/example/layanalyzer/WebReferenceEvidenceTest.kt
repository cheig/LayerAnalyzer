package com.example.layanalyzer

import com.example.layanalyzer.model.ProtocolNode
import java.nio.ByteBuffer
import org.json.JSONObject
import org.junit.Test

internal val webFields = mapOf(
    "tls" to listOf("tls.handshake.type", "tls.alert_message.desc"),
    "http" to listOf("http.request.method", "http.response.code"),
    "http2" to listOf("http2.length", "http2.type", "http2.streamid", "http2.flags.end_stream"),
    "quic" to listOf("quic.version", "quic.dcid", "quic.scid")
)

internal fun webTrees(recordHash: (String) -> Unit = {}): List<ProtocolNode> {
    fun hex(text: String) = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    fun packet(src: Int, dst: Int, data: ByteArray, udp: Boolean = false): ByteArray {
        val header = if (udp) 8 else 20
        return ByteBuffer.allocate(20 + header + data.size).apply {
            put(0x45).put(0).putShort(capacity().toShort()).putInt(0).put(64).put(if (udp) 17 else 6).putShort(0)
            if (src == 443) putInt(0xc0000202.toInt()).putInt(0xc0000201.toInt())
            else putInt(0xc0000201.toInt()).putInt(0xc0000202.toInt())
            putShort(10, checksum(ByteBuffer.wrap(array(), 0, 20)))
            putShort(src.toShort()).putShort(dst.toShort())
            if (udp) putShort((header + data.size).toShort()).putShort(0)
            else putInt(1).putInt(1).putShort(0x5018).putShort(8192).putInt(0)
            put(data)
        }.array()
    }
    // HelloRetryRequest selecting TLS 1.3 and a subsequent fatal alert before handshake keys exist.
    val retry = hex("1603030038020000340303" +
        "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c" +
        "00130100000c002b0002030400330002001d")
    val alert = hex("15030300020228")
    val preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray()
    val frames = listOf(
        packet(443, 31001, retry + alert),
        packet(443, 31002, alert),
        packet(31003, 80, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".toByteArray()),
        packet(80, 31004, "HTTP/1.1 204 No Content\r\n\r\n".toByteArray()),
        packet(31005, 80, preface + hex("000000040000000000000003010400000001828684000000000100000001")),
        packet(31006, 443, hex("c0000000010801020304050607080810111213141516170020") + ByteArray(32), true),
        packet(443, 31006, hex("800000000008101112131415161708010203040506070800000001"), true),
        packet(443, 31006, hex("401011121314151617") + ByteArray(32), true)
    )
    return referenceTrees(frames.size, recordHash) { writer ->
        frames.forEachIndexed { index, bytes ->
            writer.writePacketMicros(1_700_000_000_000_000L + index * 1000, bytes, bytes.size)
        }
    }
}

class WebReferenceEvidenceTest {
    @Test
    fun freezeWebFieldsFromRegisteredEngineAndActualTrees() {
        var digest = ""
        val trees = webTrees { digest = it }
        for ((protocol, names) in webFields) {
            recordReferenceFields(protocol, names, JSONObject().put("inputSha256", digest), trees) { name, index ->
                when (index + 1) {
                    1 -> if (protocol == "tls") 1 else 0
                    2 -> if (name == "tls.alert_message.desc") 1 else 0
                    3 -> if (name == "http.request.method") 1 else 0
                    4 -> if (name == "http.response.code") 1 else 0
                    5 -> when {
                        name == "http2.flags.end_stream" -> 2
                        protocol == "http2" -> 3
                        else -> 0
                    }
                    6, 7 -> if (protocol == "quic") 1 else 0
                    8 -> if (name == "quic.dcid") 1 else 0
                    else -> error("Unknown frame")
                }
            }
        }
    }
}
