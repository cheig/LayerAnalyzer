package com.example.layanalyzer.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CellularReferenceContextTest {
    @Test
    fun onlyAnObservedGtpV1GPduIdentifiesTheUserPlane() {
        val teid = number("gtp.teid", 42, 32)
        val flags = number("gtp.flags", 0x30)
        val message = number("gtp.message", 255)
        fun packet(vararg headers: ProtocolNode) = protocol("gtp", teid, *headers)
        val pdu = packet(flags, message)
        assertTrue(context(pdu, "0.0").isGtpUserPlane)
        assertTrue(context(pdu, "0.2").isGtpUserPlane)
        for (other in listOf(
            packet(message), packet(flags), packet(flags, message, message), packet(flags, flags, message),
            packet(flags.copy(generated = true), message), packet(flags, message.copy(generated = true)),
            packet(flags, number("gtp.message", 1)), packet(number("gtp.flags", 0x20), message),
            packet(number("gtp.flags", 0x10), message), packet(flags, number("gtp.message", 255, 16))
        )) assertFalse(context(other, "0.0").isGtpUserPlane)
        val nested = protocol("gtp", flags, message, group("text", teid), packet(flags))
        assertFalse(context(nested, "0.2.0").isGtpUserPlane)
        assertFalse(context(nested, "0.3.0").isGtpUserPlane)
    }

    @Test
    fun gtpv2RequiresAConsistentTeidFlagAndKeepsRepeatedCausesDistinct() {
        val teid = number("gtpv2.teid", 42, 32)
        val cause = group("text", number("gtpv2.cause", 16))
        fun packet(flags: Int, type: Int) = protocol(
            "gtpv2", number("gtpv2.flags", flags), number("gtpv2.message_type", type),
            teid, cause, group("text", cause), group("text", cause)
        )
        for (type in 1..3) {
            val noTunnel = packet(0x40, type)
            assertEquals("0x$type", context(noTunnel, "0.1").messageType)
            assertNull(context(noTunnel, "0.2").messageType)
            assertNull(context(packet(0x48, type), "0.1").messageType)
        }
        val modify = packet(0x48, 35)
        val hits = listOf("0.2", "0.3.0", "0.4.0.0", "0.5.0.0").map { context(modify, it) }
        assertEquals(4, hits.map { it.occurrencePath }.distinct().size)
        for (hit in hits) {
            assertEquals("0x23", hit.messageType)
            assertEquals("gtpv2.message_type", hit.messageTypeField)
            assertEquals(listOf("gtpv2"), hit.semanticParentPath)
        }
        assertNull(context(packet(0x40, 35), "0.2").messageType)
        assertNull(context(packet(0x28, 35), "0.3.0").messageType)
    }

    @Test
    fun pfcpSessionHeaderDoesNotMatchAnFSeidInformationElement() {
        val seid = number("pfcp.seid", 42, 64)
        fun packet(flags: Int, type: Int) = protocol(
            "pfcp", number("pfcp.flags", flags), number("pfcp.msg_type", type),
            group("text", number("pfcp.cause", 1)), seid, group("text", seid)
        )
        val association = packet(0x20, 6)
        val deletion = packet(0x21, 55)
        assertEquals("0x6", context(association, "0.2.0").messageType)
        assertNull(context(association, "0.3").messageType)
        assertEquals("0x37", context(deletion, "0.2.0").messageType)
        assertEquals("pfcp.msg_type", context(deletion, "0.3").messageTypeField)
        assertNull(context(deletion, "0.4.0").messageType)
        for (bad in listOf(packet(0x21, 6), packet(0x20, 55), packet(0x41, 55))) {
            assertNull(context(bad, "0.1").messageType)
        }
    }

    @Test
    fun setupProcedureComesFromTheSelectedOutcomeOnly() {
        for ((family, code) in mapOf("s1ap" to 17, "ngap" to 21)) {
            val name = "$family.procedureCode"
            val header = number(name, code, 32)
            val cause = number("$family.Cause", 1, 32)
            val pdu = "$family.${family.uppercase()}_PDU"
            fun branch(type: String, vararg children: ProtocolNode) = group("$family.${type}_element", *children)
            val setup = protocol(family, group(pdu,
                branch("initiatingMessage", header), branch("successfulOutcome", header),
                branch("unsuccessfulOutcome", header, group("$family.unsuccessfulOutcome_value_element", cause))
            ))
            val branches = listOf("initiatingMessage", "successfulOutcome", "unsuccessfulOutcome")
            branches.forEachIndexed { index, type ->
                val selected = context(setup, "0.0.$index.0")
                assertEquals(listOf(family, pdu, "$family.${type}_element"), selected.semanticParentPath)
                assertEquals(name, selected.messageTypeField)
                assertEquals("0x" + code.toString(16), selected.messageType)
            }
            assertEquals(name, context(setup, "0.0.2.1.0").messageTypeField)
            for (headers in listOf(emptyList(), listOf(header, header), listOf(header.copy(generated = true)),
                listOf(number(name, code)), listOf(number(name, 256, 32)))) {
                val malformed = protocol(family, header, branch("unsuccessfulOutcome", cause, *headers.toTypedArray()))
                assertNull(context(malformed, "0.1.0").messageType)
            }
        }
    }

    @Test
    fun ngapDoesNotOverrideNestedNas() {
        val nas = protocol("nas-5gs", number("nas-5gs.epd", 0x7e), number("nas-5gs.mm.message_type", 0x44))
        val transport = protocol("ngap", group("ngap.initiatingMessage_element",
            number("ngap.procedureCode", 4, 32), nas))
        assertEquals("0x4", context(transport, "0.0.0").messageType)
        val nested = context(transport, "0.0.1.1")
        assertEquals("nas-5gs", nested.protocolFamily)
        assertEquals("nas-5gs.mm.message_type", nested.messageTypeField)
        assertEquals("0x44", nested.messageType)
    }

    @Test
    fun epsKeepsEmmAndEsmStatusInTheirOwnScope() {
        val emm = number("nas-eps.nas_msg_emm_type", 0x60)
        val esm = number("nas-eps.nas_msg_esm_type", 0xe8)
        val cause = group("text", number("nas-eps.emm.cause", 111))
        val root = protocol("nas-eps", emm, cause, group("text", esm, number("nas-eps.esm.cause", 111)))
        assertEquals(emm.filter, context(root, "0.1.0").messageTypeField)
        assertEquals("0x60", context(root, "0.0").messageType)
        assertEquals(esm.filter, context(root, "0.2.1").messageTypeField)
        assertEquals("0xe8", context(root, "0.2.0").messageType)
        assertNull(context(protocol("nas-eps", cause, emm, esm), "0.0.0").messageType)
        assertNull(context(protocol("nas-eps", cause, emm.copy(generated = true)), "0.0.0").messageType)
        assertNull(context(protocol("nas-eps", cause), "0.0.0").messageType)
    }

    @Test
    fun rrcTransactionUsesItsOwnAsn1MessageAndRadioFamily() {
        for ((family, message, complete) in listOf(
            Triple("lte-rrc", "uL_DCCH_Message.message", "rrcConnectionReconfigurationComplete_element"),
            Triple("nr-rrc", "message", "rrcReconfigurationComplete_element")
        )) {
            val transaction = number("$family.rrc_TransactionIdentifier", 1, 32)
            val path = listOf("UL_DCCH_Message_element", message, "c1", complete).map { "$family.$it" }
            val exported = path.foldRight(transaction) { name, child -> group(name, child) }
            val selected = context(protocol("exported_pdu", exported), "0.0.0.0.0.0")
            assertEquals(family, selected.protocolFamily)
            assertEquals(path, selected.semanticParentPath)
            assertNull(selected.release)
            val unscoped = context(protocol("exported_pdu", transaction), "0.0")
            assertNotEquals(family, unscoped.protocolFamily)
            assertNotEquals(path, unscoped.semanticParentPath)
        }
        val direct = protocol("nr-rrc", group("nr-rrc.RRCReconfigurationComplete_element",
            number("nr-rrc.rrc_TransactionIdentifier", 2, 32)))
        assertEquals(listOf("nr-rrc", "nr-rrc.RRCReconfigurationComplete_element"),
            context(direct, "0.0.0").semanticParentPath)
    }

    private fun context(root: ProtocolNode, path: String) = checkNotNull(FieldReferenceContext.from(
        checkNotNull(ProtocolFieldOccurrence.from(root, path)), FieldReferenceSource.Frame(1, 1, 1),
        NativeReferenceIdentity("5.0.0", "fixture-build")
    ))

    private fun protocol(name: String, vararg children: ProtocolNode) =
        group(name, *children).copy(fieldType = "FT_PROTOCOL")

    private fun group(name: String, vararg children: ProtocolNode) =
        ProtocolNode(name, filter = name, children = children.toList())

    private fun number(name: String, value: Int, width: Int = 8) =
        ProtocolNode(name, filter = name, filterValue = value.toString(), fieldType = "FT_UINT$width")
}
