package com.example.layanalyzer.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FieldReferenceContextTest {
    private val identity = NativeReferenceIdentity("5.0.0", "fixture-build")
    private val frame = FieldReferenceSource.Frame(9, 4, 2)
    private val cellular = FieldReferenceSource.Cellular(23, 1, 4, 0, 0)

    @Test
    fun tcpKeepsSemanticPathAndDistinctOccurrences() {
        val syn = ProtocolNode("Syn: set", filter = "tcp.flags.syn", fieldName = "Syn", fieldType = "FT_BOOLEAN")
        val root = ProtocolNode("Frame", children = listOf(
            group("tcp", group("tcp.flags", syn, syn.copy()))
        ))
        val first = context(root, "0.0.0.0", frame)
        val second = context(root, "0.0.0.1", frame)

        assertEquals(listOf("tcp", "tcp.flags", "tcp.flags.syn"), first.protocolPath)
        assertEquals(listOf("tcp", "tcp.flags"), first.semanticParentPath)
        assertEquals(first.semanticParentPath, second.semanticParentPath)
        assertNotEquals(first.occurrencePath, second.occurrencePath)
        assertEquals("Syn", first.fieldName)
        assertEquals(frame, first.sourceReference)
        assertEquals(identity, first.nativeIdentity)
        assertNull(first.messageType)
    }

    @Test
    fun nestedNasMessageAndRepeatedInformationElementsStayInScope() {
        val header = group("text", octet("nas-5gs.epd", "46"), octet("nas-5gs.sm.message_type", "0xc1"),
            octet("nas-5gs.pdu_session_id", "1")).copy(label = "Plain NAS 5GS Message")
        val outer = group("text", octet("nas-5gs.epd", "0x7e"), octet("nas-5gs.mm.message_type", "0x67"),
            group("text", header).copy(label = "Payload container"),
            ie("PDU session identity 2 - PDU session ID", "0x12"),
            ie("PDU session identity 2 - Old PDU session ID", "0x59")).copy(label = "Plain NAS 5GS Message")
        val root = group("nas-5gs", outer)
        val inner = context(root, "0.0.2.0.2", cellular)
        val current = context(root, "0.0.3.1", cellular)
        val old = context(root, "0.0.4.1", cellular.copy(pduIndex = 1))

        assertEquals("0xc1", inner.messageType)
        assertEquals("nas-5gs.sm.message_type", inner.messageTypeField)
        assertEquals("0x2e", inner.extendedProtocolDiscriminator)
        assertNull(inner.iei)
        assertEquals("0x67", current.messageType)
        assertEquals("0x12", current.iei)
        assertEquals("0x59", old.iei)
        assertEquals(listOf("PDU session identity 2 - Old PDU session ID"), old.parentIeLabels)
        assertEquals(listOf("nas-5gs"), old.semanticParentPath)
        assertEquals(listOf("nas-5gs", "text", "text", "nas-5gs.pdu_session_id"), old.protocolPath)
        assertNotEquals(current.sourceReference, old.sourceReference)
        assertNull(old.instance)
        assertNull(old.release)
    }

    @Test
    fun unknownNestedContextDoesNotBorrowOuterHeaders() {
        val field = ProtocolNode("Derived", filter = "nas-5gs.pdu_session_id", generated = true)
        val inner = group("text", field).copy(label = "Plain NAS 5GS Message")
        val root = group("nas-5gs", group("text", octet("nas-5gs.mm.message_type", "0x67"), inner))
        val selected = context(root, "0.0.1.0", cellular)

        assertNull(selected.messageType)
        assertNull(selected.extendedProtocolDiscriminator)
        assertNull(selected.fieldName)
        assertTrue(selected.generated)
    }

    @Test
    fun conflictingHeadersAndElementIdsStayUnknown() {
        val element = group("text", octet("nas-5gs.mm.elem_id", "0x12"),
            octet("nas-5gs.mm.elem_id", "0x59"), octet("nas-5gs.pdu_session_id", "1"))
        val root = group("nas-5gs", group("text", octet("nas-5gs.mm.message_type", "0x67"),
            octet("nas-5gs.sm.message_type", "0xc1"), element))
        val selected = context(root, "0.0.2.2", cellular)

        assertNull(selected.messageType)
        assertNull(selected.iei)
    }

    @Test
    fun occurrenceRejectsChangedTreeAndOutOfBoundsIndices() {
        val leaf = octet("tcp.srcport", "7")
        val root = group("tcp", leaf)
        assertNull(ProtocolFieldOccurrence.from(root, "0.1"))
        assertNull(ProtocolFieldOccurrence.from(root, "0.0", leaf.copy()))
        assertTrue(checkNotNull(ProtocolFieldOccurrence.from(root, "0.0", leaf)).belongsTo(root))
    }

    @Test
    fun nearestProtocolAndChunkStayLocal() {
        val tsn = ProtocolNode("TSN", filter = "sctp.data_tsn_raw", fieldType = "FT_UINT32")
        val data = octet("sctp.chunk_type", "0")
        val interleaved = octet("sctp.chunk_type", "64")
        val sctp = group("sctp", group("sctp.chunk", tsn, data), group("sctp.chunk", tsn, interleaved),
            group("sctp.chunk", tsn, data, interleaved), group("sctp.chunk", tsn, data.copy(generated = true)),
            group("sctp.chunk", tsn)).copy(fieldType = "FT_PROTOCOL")
        val inner = group("ip", octet("ip.ttl", "44"), sctp).copy(fieldType = "FT_PROTOCOL")
        val root = group("ip", inner).copy(fieldType = "FT_PROTOCOL")
        assertEquals(listOf("ip"), context(root, "0.0.0", frame).semanticParentPath)
        val first = context(root, "0.0.1.0.0", frame)
        assertEquals(listOf("sctp", "sctp.chunk"), first.semanticParentPath)
        assertEquals("sctp.chunk_type", first.messageTypeField)
        assertEquals("0x0", first.messageType)
        assertEquals("0x40", context(root, "0.0.1.1.0", frame).messageType)
        for (index in 2..4) assertNull(context(root, "0.0.1.$index.0", frame).messageType)
    }

    @Test
    fun tlsRequiresUniqueServerSelectionInScope() {
        fun word(name: String, value: String) = octet(name, value).copy(fieldType = "FT_UINT16")
        val version = word("tls.handshake.extensions.supported_version", "0x0304")
        val ext = group("tls.handshake.extension", word("tls.handshake.extension.type", "43"),
            word("tls.handshake.extension.len", "2"), version)
        fun hello(type: String, vararg extensions: ProtocolNode) = group("tls.record",
            octet("tls.record.content_type", "22"), group("tls.handshake", octet("tls.handshake.type", type),
                word("tls.handshake.version", "0x0303"), *extensions))
        val alert = group("tls.record", octet("tls.record.content_type", "21"),
            group("tls.alert_message", octet("tls.alert_message.desc", "40")))
        fun tls(vararg records: ProtocolNode) = group("tls", *records).copy(fieldType = "FT_PROTOCOL")
        val selected = hello("2", ext)
        val root = tls(selected, alert, alert)
        assertEquals("0x304", context(root, "0.0.1.0", frame).messageType)
        assertEquals("tls.selected_version", context(root, "0.1.1.0", frame).messageTypeField)
        assertNull(context(root, "0.2.1.0", frame).messageType)
        for (other in listOf(hello("1", ext), hello("2"), hello("2", ext, ext),
            hello("2", ext.copy(generated = true)), hello("2", ext.copy(children = ext.children + version)))) {
            val ambiguous = tls(other, alert)
            assertNull(context(ambiguous, "0.0.1.0", frame).messageType)
            assertNull(context(ambiguous, "0.1.1.0", frame).messageType)
        }
    }

    @Test
    fun frameAndHeaderConditionsNeverBorrowAnotherValue() {
        val flag = group("http2.flags", octet("http2.flags.end_stream", "1"))
        val data = octet("http2.type", "0")
        val headers = octet("http2.type", "1")
        val frames = group("http2", group("http2.stream", flag, headers), group("http2.stream", flag, data),
            group("http2.stream", flag, data, headers), group("http2.stream", flag, data.copy(generated = true)))
            .copy(fieldType = "FT_PROTOCOL")
        assertEquals("0x1", context(frames, "0.0.0.0", frame).messageType)
        assertEquals("0x0", context(frames, "0.1.0.0", frame).messageType)
        for (i in 2..3) assertNull(context(frames, "0.$i.0.0", frame).messageType)

        val version = octet("quic.version", "0x00000001").copy(fieldType = "FT_UINT32")
        val form = octet("quic.header_form", "1")
        val id = group("quic.dcid")
        fun packet(vararg nodes: ProtocolNode) = group("quic", *nodes).copy(fieldType = "FT_PROTOCOL")
        assertEquals("0x1", context(packet(id, form, version), "0.0", frame).messageType)
        assertEquals("0xffffffff", context(packet(id, form, version.copy(filterValue = "0xffffffff")), "0.0", frame).messageType)
        for (bad in listOf(packet(id, version), packet(id, form, version, version),
            packet(id, form, version.copy(generated = true)), packet(id, form, version.copy(filterValue = "0x100000001")),
            packet(id, form.copy(filterValue = "0"), version))) assertNull(context(bad, "0.0", frame).messageType)
        val short = group("quic.short", id, form.copy(filterValue = "0"))
        assertEquals("quic.header_form", context(packet(short), "0.0.0", frame).messageTypeField)
        assertNull(context(packet(short, version), "0.0.0", frame).messageType)
    }

    @Test
    fun compoundRtcpRequiresOneWireTypeInTheSelectedPacket() {
        val block = group("text", group("rtcp.ssrc.jitter"))
        val sr = octet("rtcp.pt", "200")
        val rr = octet("rtcp.pt", "0xc9")
        fun packet(vararg headers: ProtocolNode) = group("rtcp", block, *headers).copy(fieldType = "FT_PROTOCOL")
        val root = group("frame", packet(sr), packet(rr), packet(), packet(sr, rr), packet(rr.copy(generated = true)),
            packet(rr.copy(fieldType = "FT_UINT16")), packet(rr.copy(filterValue = "457")), packet(sr).copy(generated = true))
        assertEquals("0xc8", context(root, "0.0.0.0", frame).messageType)
        assertEquals("rtcp.pt", context(root, "0.1.1", frame).messageTypeField)
        assertEquals("0xc9", context(root, "0.1.0.0", frame).messageType)
        for (i in 2..7) assertNull(context(root, "0.$i.0.0", frame).messageType)
    }

    @Test
    fun repeatedMediaDescriptionsStayUnderSdpInASipBody() {
        val media = group("sdp.media", group("sdp.media.port"))
        val sdp = group("sdp", media, media.copy()).copy(fieldType = "FT_PROTOCOL")
        val sip = group("sip", group("sip.msg_body", sdp)).copy(fieldType = "FT_PROTOCOL")
        val first = context(sip, "0.0.0.0.0", frame)
        val second = context(sip, "0.0.0.1.0", frame)
        assertEquals("sdp", first.protocolFamily)
        assertEquals(listOf("sdp", "sdp.media"), first.semanticParentPath)
        assertEquals(first.semanticParentPath, second.semanticParentPath)
        assertNotEquals(first.occurrencePath, second.occurrencePath)
    }

    private fun context(root: ProtocolNode, path: String, source: FieldReferenceSource): FieldReferenceContext =
        checkNotNull(FieldReferenceContext.from(checkNotNull(ProtocolFieldOccurrence.from(root, path)), source, identity))

    private fun group(filter: String, vararg children: ProtocolNode) =
        ProtocolNode(filter, filter = filter, children = children.toList())

    private fun octet(filter: String, value: String) =
        ProtocolNode(filter, filter = filter, filterValue = value, fieldType = "FT_UINT8")

    private fun ie(label: String, id: String) = group("text", octet("nas-5gs.mm.elem_id", id),
        octet("nas-5gs.pdu_session_id", "1")).copy(label = label)
}
