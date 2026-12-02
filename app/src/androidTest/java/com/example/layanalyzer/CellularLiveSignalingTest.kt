package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.*
import java.io.File
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.delay
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** One mixed synthetic session: no modem subscriptions, root requests or real capture reads. */
class CellularLiveSignalingTest {
    @Test fun allProtocolsDecodeLiveWhileTheMainProcessKeepsItsOpenCapture() = runBlocking {
        NativeTestSupport.awaitApplicationEngine()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val records = CellularLiveFixtures.records()
        val mainFile = File.createTempFile("cell-live-main-", ".pcap", context.cacheDir)
        val sentinel = File(context.cacheDir, "rtp/cellular-live-sentinel.txt")
        sentinel.parentFile!!.mkdirs()
        sentinel.writeText("synthetic")
        val client = CellularLiveDecoderClient(context)
        var handle = 0L
        var liveSession: CellularLiveSession? = null
        try {
            val pdus = records.map { record -> prepareCellularLiveMessage(CellularLiveMessage(record,
                LteRrcRecord.timestampMicros(LteFullFixtures.clock, record.receivedBoottimeNanos))).second!! }
            RawPcapWriter(mainFile.outputStream()).use { writer ->
                writer.writeHeader(RawPcapWriter.LinkType.WiresharkUpperPdu)
                pdus.forEach { writer.writePacketMicros(it.timestampMicros, it.frame, it.frame.size) }
            }
            handle = NativeEngine.openFile(mainFile.path, null)
            assertTrue(handle != 0L)
            val summaries = withTimeout(30_000) { client.summaries(pdus) }
            assertEquals(records.map { it.recordId }, summaries.map { it.recordId })
            assertTrue(summaries.all { it.protocol.isNotBlank() && !it.info.contains("Malformed", true) })
            for ((index, pdu) in pdus.withIndex()) {
                val tree = JSONObject(client.details(pdu))
                assertTrue(tree.getBoolean("success"))
                val protocol = when (records[index].code) {
                    0xb0c0 -> "lte-rrc"
                    0xb821 -> "nr-rrc"
                    0x156e -> "sip"
                    0xb0e2, 0xb0e3, 0xb0ec, 0xb0ed -> "nas_eps"
                    else -> "nas_5gs"
                }
                assertTrue("Missing protocol tree for code ${records[index].code}", hasField(tree, protocol))
                assertFalse(hasField(tree, "_ws.malformed"))
            }
            assertEquals(records.size, NativeEngine.getFrameCount(handle))
            assertTrue("Child application startup must not clear shared media", sentinel.isFile)
            assertTrue(File(context.noBackupFilesDir, "cellular-live-decode").listFiles().orEmpty().none { it.extension == "pcap" })
            client.close()
            // Allow the framework to destroy the last unbound service before rebinding.
            delay(1000)
            val reconnected = CellularLiveDecoderClient(context)
            try {
                assertEquals(records.size, reconnected.summaries(pdus).size)
                assertTrue(JSONObject(reconnected.details(pdus[5])).getBoolean("success"))
            } finally { reconnected.close() }
            val published = MutableStateFlow(CellularLiveState())
            val session = CellularLiveSession("synthetic-live", LteFullFixtures.clock,
                { CellularLiveDecoderClient(context) }, { published.value = it })
            liveSession = session
            (records + CellularLiveFixtures.unknown(12) + CellularLiveFixtures.fragmented(13)).forEach(session::offer)
            // Publishing and decoding do not wait for the capture to be stopped.
            withTimeout(30_000) {
                while (published.value.messages.take(11).count { it.state == CellularLiveDecodeState.Decoded } != 11) {
                    kotlinx.coroutines.delay(25)
                }
            }
            assertTrue(published.value.accepting)
            session.finish()
            withTimeout(30_000) { session.awaitDrained() }
            assertEquals(13L, session.snapshot().totalRecords)
            assertEquals(RawRecordStatus.UnsupportedVersion, session.snapshot().messages[11].status)
            assertEquals(RawRecordStatus.FragmentIncomplete, session.snapshot().messages[12].status)
            assertEquals(records.size, NativeEngine.getFrameCount(handle))
        } finally {
            liveSession?.cancel()
            withTimeout(30_000) { liveSession?.awaitDrained() }
            client.close()
            if (handle != 0L) NativeEngine.closeFile(handle)
            mainFile.delete()
            sentinel.delete()
        }
    }

    private fun hasField(node: JSONObject, field: String): Boolean {
        // RRC channel entry points expose ASN.1 fields without a top-level protocol item.
        if (listOf(node.optString("filter"), node.optString("id")).any { it == field || it.startsWith("$field.") }) return true
        val children = node.optJSONArray("children") ?: return false
        return (0 until children.length()).any { hasField(children.getJSONObject(it), field) }
    }
}
