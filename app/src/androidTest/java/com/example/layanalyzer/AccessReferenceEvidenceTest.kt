package com.example.layanalyzer

import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.CellularUpperPdu
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import com.example.layanalyzer.model.ProtocolNode
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

internal val accessFields = mapOf(
    "nas-eps" to listOf("nas-eps.nas_msg_emm_type", "nas-eps.emm.cause", "nas-eps.nas_msg_esm_type", "nas-eps.esm.cause"),
    "lte-rrc" to listOf("lte-rrc.rrcConnectionReconfigurationComplete_element", "lte-rrc.rrc_TransactionIdentifier"),
    "nr-rrc" to listOf("nr-rrc.RRCReconfigurationComplete_element", "nr-rrc.rrc_TransactionIdentifier"),
    "s1ap" to listOf("s1ap.procedureCode", "s1ap.Cause"),
    "ngap" to listOf("ngap.procedureCode", "ngap.Cause")
)

internal fun accessTrees(recordHash: (String) -> Unit = {}): List<ProtocolNode> {
    // Authored EMM/ESM STATUS, UPER completion messages, and APER setup PDUs with test PLMN 001-01.
    val frames = listOf(
        "nas-eps_plain" to "07606f",
        "nas-eps_plain" to "0201e86f",
        "lte-rrc.ul.dcch" to "1200", // UL-DCCH, RRCConnectionReconfigurationComplete, transaction 1
        "nr-rrc.rrc_reconf_compl_msg" to "80", // RRCReconfigurationComplete, transaction 2
        // S1 Setup request, response and failure with a transport cause.
        "s1ap" to "0011001f000003003b00080000f11000000010004000070000004000f1100089400100",
        "s1ap" to "201100170000020069000b000000f1100000000100010057400119",
        "s1ap" to "401100080000010002400110",
        // NG Setup request, response and failure, then Downlink NAS Transport with Registration Reject.
        "ngap" to "00150025000003001b00080000f110000000040066000d00000000010000f110000000080015400100",
        "ngap" to "2015002a0000040001000601807465737400600008000000f1100100410056400119005000080000f11000000008",
        "ngap" to "40150008000001000f400120",
        "ngap" to "00044018000003000a0002000100550002000200260005047e00440b",
        "nr-rrc.ul.dcch" to "0e00" // UL-DCCH, RRCReconfigurationComplete, transaction 3
    )
    return referenceTrees(frames.size, recordHash, RawPcapWriter.LinkType.WiresharkUpperPdu) { writer ->
        frames.forEachIndexed { index, (dissector, hex) ->
            val payload = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val bytes = checkNotNull(CellularUpperPdu.frame(CellularUpperPdu.Result.Pdu(dissector, payload)))
            writer.writePacketMicros(1_700_000_000_000_000L + index * 1000, bytes, bytes.size)
        }
    }
}

class AccessReferenceEvidenceTest {
    @Test
    fun freezeAccessFieldsFromRegisteredEngineAndActualTrees() {
        var digest = ""
        val trees = accessTrees { digest = it }
        trees.forEachIndexed { index, tree ->
            check(referenceFieldOccurrences(tree, "_ws.malformed").isEmpty()) { "Malformed frame ${index + 1}" }
        }
        val nested = checkNotNull(FieldReferenceContext.from(
            referenceFieldOccurrences(trees[10], "nas-5gs.mm.message_type").single(),
            FieldReferenceSource.Frame(11, 1, 1), NativeReferenceIdentity.current()
        ))
        assertEquals("nas-5gs", nested.protocolFamily)
        assertEquals("0x44", nested.messageType)
        for ((protocol, names) in accessFields) {
            recordReferenceFields(protocol, names, JSONObject().put("inputSha256", digest), trees) { name, index ->
                val expected = when (val frame = index + 1) {
                    1 -> name.contains("emm")
                    2 -> name.contains("esm")
                    3 -> protocol == "lte-rrc"
                    4 -> protocol == "nr-rrc"
                    in 5..7 -> protocol == "s1ap" && (name.endsWith("procedureCode") || frame == 7)
                    in 8..11 -> protocol == "ngap" && (name.endsWith("procedureCode") || frame == 10)
                    else -> name == "nr-rrc.rrc_TransactionIdentifier"
                }
                if (expected) 1 else 0
            }
        }
    }
}
