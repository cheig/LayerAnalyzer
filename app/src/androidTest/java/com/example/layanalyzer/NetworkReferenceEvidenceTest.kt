package com.example.layanalyzer

import com.example.layanalyzer.model.ProtocolNode
import java.nio.ByteBuffer
import org.json.JSONObject
import org.junit.Test

internal val networkFields = mapOf(
    "udp" to listOf("udp.srcport", "udp.dstport", "udp.length", "udp.checksum"),
    "ip" to listOf("ip.src", "ip.dst", "ip.len", "ip.ttl", "ip.proto", "ip.frag_offset"),
    "ipv6" to listOf("ipv6.src", "ipv6.dst", "ipv6.plen", "ipv6.hlim", "ipv6.nxt"),
    "sctp" to listOf("sctp.srcport", "sctp.dstport", "sctp.verification_tag", "sctp.chunk_type", "sctp.data_tsn_raw")
)

/** IP-in-IP, IPv6 with hop-by-hop options, and two SCTP DATA chunks in one packet. */
internal fun networkTrees(recordHash: (String) -> Unit = {}): List<ProtocolNode> {
    fun ipv4(next: Byte, payload: ByteArray, host: Int) = ByteBuffer.allocate(20 + payload.size).apply {
        put(0x45).put(0).putShort(capacity().toShort()).putInt(0).put(64).put(next).putShort(0)
        putInt(0xc0000200.toInt() + host).putInt(0xc0000201.toInt() + host)
        putShort(10, checksum(ByteBuffer.wrap(array(), 0, 20)))
        put(payload)
    }.array()
    val udp = ByteBuffer.allocate(12).putShort(12000).putShort(13000).putShort(12).putShort(0).putInt(1).array()
    val ipv6 = ByteBuffer.allocate(48).apply {
        putInt(0x60000000).putShort(8).put(0).put(32)
        putLong(0x20010db800000000L).putLong(1).putLong(0x20010db800000000L).putLong(2)
        put(59).put(0).put(1).put(4).putInt(0)
    }.array()
    val sctp = ByteBuffer.allocate(52).apply {
        putShort(14000).putShort(15000).putInt(12345).putInt(0)
        repeat(2) { index ->
            put(0).put(3).putShort(20).putInt(100 + index).putShort(1).putShort(index.toShort())
            putInt(0).putInt(42 + index)
        }
    }.array()
    val frames = listOf(ipv4(4, ipv4(17, udp, 3), 1), ipv6, ipv4(132.toByte(), sctp, 5))
    return referenceTrees(frames.size, recordHash) { writer ->
        frames.forEachIndexed { index, bytes ->
            writer.writePacketMicros(1_700_000_000_000_000L + index * 1000, bytes, bytes.size)
        }
    }
}

class NetworkReferenceEvidenceTest {
    @Test
    fun freezeNetworkFieldsFromRegisteredEngineAndActualTrees() {
        var digest = ""
        val trees = networkTrees { digest = it }
        for ((protocol, names) in networkFields) {
            recordReferenceFields(protocol, names, JSONObject().put("inputSha256", digest), trees) { name, index ->
                when (protocol) {
                    "ip" -> listOf(2, 0, 1)[index]
                    "udp" -> listOf(1, 0, 0)[index]
                    "ipv6" -> listOf(0, 1, 0)[index]
                    else -> if (index != 2) 0 else if (name in names.takeLast(2)) 2 else 1
                }
            }
        }
    }
}
