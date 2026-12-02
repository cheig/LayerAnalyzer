package com.example.layanalyzer

import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.CellularReadableFixtures
import com.example.layanalyzer.capture.cellular.CellularUpperPdu
import com.example.layanalyzer.capture.cellular.LacdArchive
import com.example.layanalyzer.capture.cellular.LteFullFixtures
import com.example.layanalyzer.capture.cellular.LteRrcFrame
import com.example.layanalyzer.capture.cellular.LteRrcChannel
import com.example.layanalyzer.capture.cellular.SyntheticUdp
import com.example.layanalyzer.data.CellularRawRepository
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Offline synthetic packets through the production summary and detail JNI paths. */
@RunWith(AndroidJUnit4::class)
class CellularProtocolSummaryTest {
    @Test fun ltePagingSummaryMatchesItsDissectedProtocol() {
        verify("lte-rrc.pcch", byteArrayOf(0), "LTE RRC", "lte-rrc.paging_element")
    }

    @Test fun allSupportedLteRrcChannelsMatchTheirTrees() {
        LteFullFixtures.samples.forEach { sample ->
            val record = LteFullFixtures.record(channel = sample.channel.v30Number, pdu = sample.pdu)
            val pdu = CellularUpperPdu.parse(record) as CellularUpperPdu.Result.Pdu
            verify(pdu.dissector, pdu.bytes, "LTE RRC", sample.field)
        }
    }

    @Test fun legacyGsmtapRrcChannelsMatchTheirTrees() {
        LteFullFixtures.samples.forEach { sample ->
            withFrame(LteRrcFrame.encode(sample.channel, sample.pdu), RawPcapWriter.LinkType.Raw) { handle ->
                val summary = NativeEngine.getPacketSummaries(handle, 0, 1).single()
                assertTrue(NativeEngine.getPacketDetails(handle, 0).contains(sample.field))
                assertEquals("GSMTAP ${sample.channel}", "LTE RRC", summary.protocol)
            }
        }
    }

    @Test fun nrRrcSummaryMatchesItsDissectedProtocol() {
        verify("nr-rrc.bcch.bch", byteArrayOf(0, 0, 0), "NR RRC", "nr-rrc.mib_element")
    }

    @Test fun otherReadableEncapsulationsKeepTheirProtocol() {
        val expected = listOf("LTE RRC", "NR RRC", "SIP", "NAS-EPS", "NAS-5GS")
        CellularReadableFixtures.samples.forEachIndexed { index, sample ->
            verify(sample.dissector, sample.pdu, expected[index], sample.filter)
        }
    }

    @Test fun malformedRrcKeepsUnknown() {
        withCapture("lte-rrc.pcch", byteArrayOf()) { handle ->
            assertEquals("Unknown", NativeEngine.getPacketSummaries(handle, 0, 1).single().protocol)
            assertTrue(NativeEngine.getPacketDetails(handle, 0).contains("_ws.malformed"))
        }
    }

    @Test fun malformedLegacyGsmtapKeepsUnknown() {
        withFrame(LteRrcFrame.encode(LteRrcChannel.DlCcch, byteArrayOf(0x40)), RawPcapWriter.LinkType.Raw) { handle ->
            assertEquals("Unknown", NativeEngine.getPacketSummaries(handle, 0, 1).single().protocol)
            assertTrue(NativeEngine.getPacketDetails(handle, 0).contains("_ws.malformed"))
        }
    }

    @Test fun corruptUpperPduHeaderIsNotGuessedAsIp() {
        // A broken TLV can start with an IP-looking nibble. Its link type is
        // still Upper PDU, so the raw-IP fallback must not invent IPv4.
        withFrame(byteArrayOf(0x45, 0, 0, 0, 0), RawPcapWriter.LinkType.WiresharkUpperPdu) { handle ->
            assertEquals("Unknown", NativeEngine.getPacketSummaries(handle, 0, 1).single().protocol)
        }
    }

    @Test fun unsupportedDissectorKeepsUnknown() {
        verifyUnknown("f05-unregistered", "Paging LTE NR".toByteArray())
    }

    @Test fun uninterpretedDataKeepsUnknown() {
        verifyUnknown("data", "Paging LTE NR".toByteArray())
    }

    @Test fun cacheHitsFiltersPreferencesAndDecodeAsKeepCorrectSummaries() {
        withCapture("lte-rrc.pcch", byteArrayOf(0)) { handle ->
            fun stats() = JSONObject(NativeEngine.getSummaryCacheStats(handle))
            fun summary() = NativeEngine.getPacketSummaries(handle, 0, 1).single().also {
                assertEquals("LTE RRC", it.protocol)
            }
            fun query() = JSONObject(NativeEngine.queryPacketSummaries(handle, "lte-rrc.paging_element", 0, 1)).also {
                assertTrue(it.optString("error"), it.getBoolean("success"))
                assertEquals("LTE RRC", it.getJSONArray("items").getJSONObject(0).getString("protocol"))
            }
            assertEquals(0, stats().getInt("valid"))
            val cold = summary()
            assertEquals(cold, summary())
            assertEquals(1L, stats().getLong("hits"))
            query()
            // queryPacketSummaries is scoped; it does not apply the display filter.
            val filter = JSONObject(NativeEngine.applyDisplayFilter(handle, "lte-rrc.paging_element"))
            assertTrue(filter.getBoolean("success"))
            assertEquals(1, filter.getInt("count"))
            assertEquals(0, stats().getInt("valid"))
            assertEquals(cold, summary())
            assertTrue(JSONObject(NativeEngine.applyDisplayFilter(handle, "")).getBoolean("success"))
            assertEquals(0, stats().getInt("valid"))
            query() // A scoped query populates the same cache using an invisible tree.
            assertEquals(cold, summary())

            val originalEsp = NativeEngine.isEspNullDecryptionEnabled()
            try {
                NativeEngine.setNameResolutionEnabled(handle, true)
                assertEquals(0, stats().getInt("valid"))
                summary()
                val preference = JSONObject(NativeEngine.setEspDecryptionMode(handle, if (originalEsp) "off" else "all"))
                assertEquals(!originalEsp, preference.getBoolean("enabled"))
                assertEquals(0, stats().getInt("valid"))
                query()
                summary()
                assertTrue(JSONObject(NativeEngine.applyDecodeAs(handle, "udp.port", 49199, "dns")).getBoolean("success"))
                assertEquals(0, stats().getInt("valid"))
                query()
                summary()
                assertTrue(JSONObject(NativeEngine.resetDecodeAs(handle, "udp.port", 49199)).getBoolean("success"))
                assertEquals(0, stats().getInt("valid"))
                summary()
            } finally {
                NativeEngine.resetDecodeAs(handle, "udp.port", 49199)
                NativeEngine.setEspDecryptionMode(handle, if (originalEsp) "all" else "off")
                NativeEngine.setNameResolutionEnabled(handle, false)
            }
        }
    }

    @Test fun ordinaryUdpDecodeAsReplacesCachedProtocolAndResetRestoresIt() {
        val packet = SyntheticUdp.encode(49199, 12) { put(ByteArray(12)) }
        withFrame(packet, RawPcapWriter.LinkType.Raw) { handle ->
            fun protocol() = NativeEngine.getPacketSummaries(handle, 0, 1).single().protocol
            assertEquals("UDP", protocol())
            try {
                assertTrue(JSONObject(NativeEngine.applyDecodeAs(handle, "udp.port", 49199, "dns")).getBoolean("success"))
                assertEquals(0, JSONObject(NativeEngine.getSummaryCacheStats(handle)).getInt("valid"))
                assertEquals("DNS", protocol())
                assertTrue(NativeEngine.getPacketDetails(handle, 0).contains("dns.id"))
            } finally {
                NativeEngine.resetDecodeAs(handle, "udp.port", 49199)
            }
            assertEquals(0, JSONObject(NativeEngine.getSummaryCacheStats(handle)).getInt("valid"))
            assertEquals("UDP", protocol())
        }
    }

    /** Read only; opt-in to the existing review archive without logging packet content. */
    @Test fun existing123FrameArchiveHasLtePagingSummaryAndUnchangedFiles() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("cellularSummaryExisting") == "true")
        NativeTestSupport.awaitApplicationEngine()
        val runner = InstrumentationRegistry.getInstrumentation()
        val repository = CellularRawRepository(runner.targetContext)
        val capture = repository.history().single { it.frameCount == 123 && it.cellularRaw?.recordCount == 129L }
        val id = capture.cellularRaw!!.captureId
        val files = repository.directory(id).walkTopDown().filter { it.isFile }.toList()
        val hashes = files.associate { it.name to LacdArchive.sha256(it) }
        val file = repository.readable(id)
        repeat(2) {
            val handle = NativeEngine.openFile(file.path, null)
            assertTrue(handle != 0L)
            try {
                assertEquals(0, JSONObject(NativeEngine.getSummaryCacheStats(handle)).getInt("valid"))
                assertEquals(123, NativeEngine.getFrameCount(handle))
                val summary = NativeEngine.getPacketSummaries(handle, 2, 1).single()
                assertEquals("LTE RRC", summary.protocol)
                assertTrue(NativeEngine.getPacketDetails(handle, 2).contains("lte-rrc.paging_element"))
                val result = JSONObject(NativeEngine.applyDisplayFilter(handle,
                    "frame.number == 3 && lte-rrc.paging_element && !_ws.malformed"))
                assertTrue(result.getBoolean("success"))
                assertEquals(1, result.getInt("count"))
                assertEquals("LTE RRC", NativeEngine.getPacketSummaries(handle, 0, 1).single().protocol)
            } finally { NativeEngine.closeFile(handle) }
        }
        assertEquals(hashes, files.associate { it.name to LacdArchive.sha256(it) })
        runner.sendStatus(2, Bundle().apply {
            putString("stream", "F05 existingFrames=123 frame=3 protocol=LTE RRC pagingTree=true reopen=true hashesUnchanged=true\n")
        })
    }

    private fun verifyUnknown(dissector: String, pdu: ByteArray) {
        withCapture(dissector, pdu) { handle ->
            val summary = NativeEngine.getPacketSummaries(handle, 0, 1).single()
            assertEquals("$dissector info=${summary.info}", "Unknown", summary.protocol)
        }
    }

    private fun verify(dissector: String, pdu: ByteArray, protocol: String, filter: String) {
        withCapture(dissector, pdu) { handle ->
            // Exercise the list before any filter/detail builds a visible tree.
            val summary = NativeEngine.getPacketSummaries(handle, 0, 1).single()
            val details = NativeEngine.getPacketDetails(handle, 0)
            assertTrue("Protocol tree missing for $dissector", details.contains(filter.substringBefore(' ')))
            val result = JSONObject(NativeEngine.applyDisplayFilter(handle, "($filter) && !_ws.malformed"))
            assertTrue(result.optString("error"), result.getBoolean("success"))
            assertEquals("Valid fixture $dissector", 1, result.getInt("count"))
            assertEquals("$dissector info=${summary.info}", protocol, summary.protocol)
            assertEquals(protocol, NativeEngine.getPacketSummaries(handle, 0, 1).single().protocol)
        }
    }

    private fun withCapture(dissector: String, pdu: ByteArray, check: (Long) -> Unit) {
        val frame = requireNotNull(CellularUpperPdu.frame(CellularUpperPdu.Result.Pdu(dissector, pdu)))
        withFrame(frame, RawPcapWriter.LinkType.WiresharkUpperPdu, check)
    }

    private fun withFrame(frame: ByteArray, linkType: RawPcapWriter.LinkType, check: (Long) -> Unit) {
        NativeTestSupport.awaitApplicationEngine()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val file = File.createTempFile("f05-summary-", ".pcap", context.cacheDir)
        try {
            RawPcapWriter(file.outputStream()).use { writer ->
                writer.writeHeader(linkType)
                writer.writePacket(0, frame, frame.size)
            }
            val handle = NativeEngine.openFile(file.path, null)
            assertTrue(handle != 0L)
            try {
                check(handle)
            } finally { NativeEngine.closeFile(handle) }
        } finally { assertTrue(file.delete()) }
    }
}
