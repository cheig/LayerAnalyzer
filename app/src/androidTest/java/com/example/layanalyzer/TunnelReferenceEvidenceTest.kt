package com.example.layanalyzer

import com.example.layanalyzer.model.ProtocolNode
import com.example.layanalyzer.model.referenceOctet
import java.nio.ByteBuffer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

internal val tunnelFields = mapOf(
    "gtpv2" to listOf("gtpv2.message_type", "gtpv2.teid", "gtpv2.cause"),
    "gtp" to listOf("gtp.message", "gtp.teid"),
    "pfcp" to listOf("pfcp.msg_type", "pfcp.seid", "pfcp.cause")
)

internal fun tunnelTrees(recordHash: (String) -> Unit = {}): List<ProtocolNode> {
    fun udp(port: Short, payload: ByteArray, host: Int = 1) = ByteBuffer.allocate(28 + payload.size).apply {
        put(0x45).put(0).putShort(capacity().toShort()).putInt(0).put(64).put(17).putShort(0)
        putInt(0xc0000200.toInt() + host).putInt(0xc0000201.toInt() + host)
        putShort(10, checksum(ByteBuffer.wrap(array(), 0, 20)))
        putShort(port).putShort(port).putShort((8 + payload.size).toShort()).putShort(0).put(payload)
    }.array()

    // Echo Request (T=0) with Recovery, then Modify Bearer Response (T=1).
    val echo = ByteBuffer.allocate(13).apply {
        put(0x40).put(1).putShort(9).putInt(1 shl 8)
        put(3).putShort(1).put(0).put(1)
    }.array()
    val modify = ByteBuffer.allocate(48).apply {
        put(0x48).put(35).putShort(44).putInt(42).putInt(2 shl 8)
        fun accepted() {
            put(2).putShort(2).put(0).put(16).put(0)
        }
        accepted()
        // Two Bearer Context IEs, each with its own EPS Bearer ID and Cause.
        for (id in 5..6) {
            put(93).putShort(11).put(0)
            put(73).putShort(1).put(0).put(id.toByte())
            accepted()
        }
    }.array()
    val inner = udp(15000, byteArrayOf(1, 2, 3, 4), host = 3)
    val gPdu = ByteBuffer.allocate(8 + inner.size).apply {
        put(0x30).put(0xff.toByte()).putShort(inner.size.toShort()).putInt(43).put(inner)
    }.array()
    // Association Setup Response (S=0) with Node ID, Cause and Recovery Time Stamp.
    val association = ByteBuffer.allocate(30).apply {
        put(0x20).put(6).putShort(26).putInt(3 shl 8)
        putShort(60).putShort(5).put(0).putInt(0xc0000201.toInt())
        putShort(19).putShort(1).put(1)
        putShort(96).putShort(4).putInt(0xe8fe6f80.toInt())
    }.array()
    // Session Deletion Response (S=1) with SEID and Cause.
    val deletion = ByteBuffer.allocate(21).apply {
        put(0x21).put(55).putShort(17).putLong(0x123456789L).putInt(4 shl 8)
        putShort(19).putShort(1).put(1)
    }.array()
    val frames = listOf(udp(2123, echo), udp(2123, modify), udp(2152, gPdu), udp(8805, association), udp(8805, deletion))
    return referenceTrees(frames.size, recordHash) { writer ->
        frames.forEachIndexed { index, bytes ->
            writer.writePacketMicros(1_700_000_000_000_000L + index * 1000, bytes, bytes.size)
        }
    }
}

class TunnelReferenceEvidenceTest {
    @Test
    fun freezeTunnelFieldsFromRegisteredEngineAndActualTrees() {
        var digest = ""
        val trees = tunnelTrees { digest = it }
        val headers = listOf(
            Triple("gtpv2", 0x40, 1), Triple("gtpv2", 0x48, 35), Triple("gtp", 0x30, 255),
            Triple("pfcp", 0x20, 6), Triple("pfcp", 0x21, 55)
        )
        headers.forEachIndexed { index, (protocol, flags, type) ->
            val root = referenceFieldOccurrences(trees[index], protocol).single().lineage.last()
            fun octet(name: String): Int? {
                val node = root.children.single { it.filter == name }
                assertEquals(name, "FT_UINT8", node.fieldType)
                return node.filterValue?.let(::referenceOctet)
            }
            assertEquals(protocol, flags, octet("$protocol.flags"))
            assertEquals(protocol, type, octet(tunnelFields.getValue(protocol).first()))
        }
        for ((protocol, names) in tunnelFields) {
            recordReferenceFields(protocol, names, JSONObject().put("inputSha256", digest), trees) { name, index ->
                when {
                    protocol != headers[index].first -> 0
                    index == 0 && name != "gtpv2.message_type" -> 0
                    index == 1 && name == "gtpv2.cause" -> 3
                    index == 3 && name == "pfcp.seid" -> 0
                    else -> 1
                }
            }
        }
    }
}
