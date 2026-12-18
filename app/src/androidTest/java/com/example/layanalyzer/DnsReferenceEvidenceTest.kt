package com.example.layanalyzer

import com.example.layanalyzer.model.ProtocolNode
import java.nio.ByteBuffer
import org.json.JSONObject
import org.junit.Test

internal val dnsFields = listOf("dns.id", "dns.flags.response", "dns.flags.opcode", "dns.flags.rcode",
    "dns.qry.name", "dns.qry.type", "dns.resp.ttl", "dns.resp.edns0_version", "dns.resp.ext_rcode", "dns.resp.z.do")

/** Authored raw IPv4 fixtures. Two distinct A RRs, with and without EDNS. */
internal fun dnsTrees(recordHash: (String) -> Unit = {}): List<ProtocolNode> {
    return referenceTrees(3, recordHash) { writer ->
        for (index in 0..2) {
            val query = index == 0
            val opt = index == 2
            val data = ByteBuffer.allocate(256).apply {
                position(28)
                putShort((if (opt) 2 else 1).toShort()).putShort((if (query) 0x0100 else 0x8180).toShort())
                putShort(1).putShort((if (query) 0 else 2).toShort()).putShort(0).putShort((if (opt) 1 else 0).toShort())
                put("\u0007example\u0004test\u0000".toByteArray()).putShort(1).putShort(1)
                if (!query) repeat(2) { answer ->
                    putShort(0xc00c.toShort()).putShort(1).putShort(1).putInt(60 + answer * 60)
                    putShort(4).putInt(0xc000020a.toInt() + answer)
                }
                if (opt) put(0).putShort(41).putShort(1232).putInt(0x01008000).putShort(0)
            }
            val size = data.position()
            val client = 0xc0000201.toInt()
            val server = 0xc0000202.toInt()
            data.rewind()
            data.put(0x45).put(0).putShort(size.toShort()).putInt(0).put(64).put(17).putShort(0)
            data.putInt(if (query) client else server).putInt(if (query) server else client)
            data.putShort((if (query) 41000 else 53).toShort()).putShort((if (query) 53 else 41000).toShort())
            data.putShort((size - 20).toShort()).putShort(0)
            data.putShort(10, checksum(ByteBuffer.wrap(data.array(), 0, 20)))
            writer.writePacketMicros(1_700_000_000_000_000L + index * 1000, data.array(), size)
        }
    }
}

class DnsReferenceEvidenceTest {
    @Test
    fun freezeDnsFieldsFromRegisteredEngineAndActualTrees() {
        val evidence = JSONObject()
        val trees = dnsTrees { evidence.put("inputSha256", it) }
        recordReferenceFields("dns", dnsFields, evidence, trees) { name, index ->
            when {
                name == "dns.resp.ttl" -> if (index == 0) 0 else 2
                name.startsWith("dns.resp.") -> if (index == 2) 1 else 0
                name == "dns.flags.rcode" && index == 0 -> 0
                else -> 1
            }
        }
    }
}
