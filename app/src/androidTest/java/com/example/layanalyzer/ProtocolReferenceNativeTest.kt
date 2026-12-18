package com.example.layanalyzer

import android.os.Debug
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.CellularLiveDecoderClient
import com.example.layanalyzer.capture.cellular.CellularLivePdu
import com.example.layanalyzer.data.ProtocolTreeJson
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import com.example.layanalyzer.model.ProtocolFieldOccurrence
import com.example.layanalyzer.model.ProtocolNode
import java.io.File
import java.nio.ByteBuffer
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolReferenceNativeTest {
    @Before
    fun awaitEngine() {
        NativeTestSupport.awaitApplicationEngine()
    }

    @Test
    fun packagedEngineReportsFrozenMappingIdentity() {
        assertEquals("5.0.0", NativeEngine.getVersion())
        assertEquals("wireshark-5.0.0-r1:1cdbfdb40b21c414", NativeEngine.getNativeBuildId())
    }

    @Test
    fun readsOnlyRegisteredMetadata() {
        val tcp = JSONObject(checkNotNull(NativeEngine.getFieldMeta("tcp.seq")))
        assertEquals("tcp.seq", tcp.getString("abbrev"))
        assertEquals("Sequence Number", tcp.getString("name"))
        assertEquals("FT_UINT32", tcp.getString("type"))
        assertTrue(tcp.keys().asSequence().all { it in setOf("abbrev", "name", "type", "blurb") })

        val nas = JSONObject(checkNotNull(NativeEngine.getFieldMeta("nas-5gs.mm.message_type")))
        assertEquals("Message type", nas.getString("name"))
        assertEquals("FT_UINT8", nas.getString("type"))

        val described = JSONObject(checkNotNull(NativeEngine.getFieldMeta("tcp.ack_raw")))
        assertTrue(described.getString("blurb").isNotBlank())
    }

    @Test
    fun missingAndInvalidAbbreviationsReturnNull() {
        listOf("", "tcp.seq == 1", "tcp.\u0000seq", "tcp." + "f".repeat(257), "tcp.no_such_s4_field").forEach {
            assertNull(NativeEngine.getFieldMeta(it))
        }
    }

    @Test
    fun offlineDetailsBuildTcpContextForLargeAuthoredFrame() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val trace = File.createTempFile("reference-large-tcp-", ".pcap", context.cacheDir)
        val frame = authoredReferenceTcpFrame(60_000)
        try {
            RawPcapWriter(trace.outputStream().buffered()).use { writer ->
                writer.writeHeader()
                writer.writePacketMicros(1_700_000_000_000_000L, frame, frame.size)
            }
            val handle = NativeEngine.openFile(trace.absolutePath, null)
            assertTrue(handle > 0)
            try {
                val wire = NativeEngine.getPacketDetails(handle, 0)
                val before = Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull()
                val start = System.nanoTime()
                val json = JSONObject(wire)
                val root = ProtocolTreeJson.parse(json)
                val elapsed = (System.nanoTime() - start) / 1_000_000
                val after = Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull()
                val allocated = if (before != null && after != null) after - before else null
                assertTrue(json.getBoolean("success"))
                assertTrue(wire.length > 60_000)
                val nodes = checkNoBlurb(json)
                val selection = referenceFieldOccurrences(root, "tcp.flags.syn").single()
                val source = FieldReferenceSource.Frame(1, 1, 1)
                val field = checkNotNull(FieldReferenceContext.from(selection, source, NativeReferenceIdentity.current()))
                assertEquals("Syn", field.fieldName)
                assertEquals(listOf("tcp", "tcp.flags"), field.semanticParentPath)
                assertEquals(source, field.sourceReference)
                assertNull(field.fieldBlurb)
                Log.i("ProtocolReferenceS4", "largeTcp frameBytes=${frame.size} treeJsonBytes=${wire.toByteArray().size} " +
                    "nodes=$nodes parseMillis=$elapsed processAllocatedBytesDelta=$allocated")
            } finally {
                NativeEngine.closeFile(handle)
            }
        } finally {
            trace.delete()
        }
    }

    @Test
    fun liveDecoderProvidesScopedNasContextsForSeparatePdus() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val decoder = CellularLiveDecoderClient(context)
        // Both payloads are authored inputs from tools/protocol_reference/fixtures/pilot_inputs.json.
        val inputs = listOf(REFERENCE_NESTED_NAS, "2e0501c31b")
        try {
            val selections = inputs.mapIndexed { index, hex ->
                val reply = decoder.detailsWithIdentity(authoredReferenceNasPdu(hex))
                assertEquals(NativeReferenceIdentity.current(), reply.nativeIdentity)
                val json = JSONObject(reply.tree)
                checkNoBlurb(json)
                assertTrue(json.getBoolean("success"))
                val tree = ProtocolTreeJson.parse(json)
                val source = FieldReferenceSource.Cellular(1, 0, 1, index, 0)
                referenceFieldOccurrences(tree, "nas-5gs.pdu_session_id").map {
                    checkNotNull(FieldReferenceContext.from(it, source, reply.nativeIdentity))
                }
            }
            assertEquals(setOf("0xc1", "0x67"), selections.first().mapNotNull { it.messageType }.toSet())
            assertEquals(setOf("0x12", "0x59"), selections.first().mapNotNull { it.iei }.toSet())
            assertEquals(3, selections.first().map { it.occurrencePath }.distinct().size)
            assertEquals("0xc3", selections.last().single().messageType)
            assertEquals(1, (selections.last().single().sourceReference as FieldReferenceSource.Cellular).pduIndex)
        } finally {
            decoder.close()
        }
    }

    private fun checkNoBlurb(node: JSONObject): Int {
        assertFalse(node.has("blurb"))
        val children = node.optJSONArray("children") ?: return 1
        return 1 + (0 until children.length()).sumOf { checkNoBlurb(children.getJSONObject(it)) }
    }

}

internal const val REFERENCE_NESTED_NAS = "7e00670100082e0501c1ffff91a11205590381220101250908696e7465726e6574"

internal fun authoredReferenceNasPdu(hex: String): CellularLivePdu {
    val prefix = byteArrayOf(0, 12, 0, 8) + "nas-5gs\u0000".toByteArray() + ByteArray(4)
    val frame = prefix + hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    return CellularLivePdu(1, 1_700_000_000_000_000L, frame, 1)
}

internal fun referenceFieldOccurrences(root: ProtocolNode, abbreviation: String): List<ProtocolFieldOccurrence> = buildList {
    fun walk(node: ProtocolNode, path: String) {
        if (node.filter == abbreviation) add(checkNotNull(ProtocolFieldOccurrence.from(root, path, node)))
        node.children.forEachIndexed { index, child -> walk(child, "$path.$index") }
    }
    walk(root, "0")
}

internal fun authoredReferenceTcpFrame(payloadBytes: Int): ByteArray {
    val packet = ByteArray(40 + payloadBytes) { if (it < 40) 0 else 0x41 }
    val header = ByteBuffer.wrap(packet)
    header.put(0x45.toByte()).put(0).putShort(packet.size.toShort()).putShort(1).putShort(0x4000)
    header.put(64).put(6).putShort(0).putInt(0xc0000201.toInt()).putInt(0xc6336402.toInt())
    header.putShort(40000.toShort()).putShort(49000.toShort()).putInt(1001).putInt(5001)
    header.putShort(0x5018).putShort(8192).putShort(0).putShort(0)
    header.putShort(10, checksum(ByteBuffer.wrap(packet, 0, 20)))
    val pseudo = ByteBuffer.allocate(packet.size - 8)
    pseudo.put(packet, 12, 8).putShort(6).putShort((packet.size - 20).toShort()).put(packet, 20, packet.size - 20)
    pseudo.flip()
    header.putShort(36, checksum(pseudo))
    return packet
}

internal fun checksum(bytes: ByteBuffer): Short {
    var sum = 0L
    while (bytes.remaining() >= 2) sum += bytes.short.toInt() and 0xffff
    if (bytes.hasRemaining()) sum += (bytes.get().toInt() and 0xff) shl 8
    while (sum > 0xffff) sum = (sum and 0xffff) + (sum shr 16)
    return sum.inv().toShort()
}
