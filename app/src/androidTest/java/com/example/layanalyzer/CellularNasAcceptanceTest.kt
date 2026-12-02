package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CaptureFileAccess
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.data.PcapGlobalHeader
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.util.UUID
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

/** X02: checks known plain NAS layouts; never starts a modem session or exports a private capture. */
class CellularNasAcceptanceTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private enum class Family(val codes: Set<Int>, val dissector: String, val field: String, val header: ByteArray) {
        Esm(setOf(0xb0e2, 0xb0e3), "nas-eps_plain", "nas_eps.nas_msg_esm_type", byteArrayOf(1, 15, 0, 0)),
        Emm(setOf(0xb0ec, 0xb0ed), "nas-eps_plain", "nas_eps.nas_msg_emm_type", byteArrayOf(1, 15, 0, 0)),
        Sm5gs(setOf(0xb800, 0xb801), "nas-5gs", "nas_5gs.sm.message_type", byteArrayOf(1, 0, 0, 0, 15, 0, 0)),
        Mm5gs(setOf(0xb80a, 0xb80b), "nas-5gs", "nas_5gs.mm.message_type", byteArrayOf(1, 0, 0, 0, 15, 0, 0));

        fun fieldEquals(messageType: Int) = "$field == $messageType"
    }

    private fun family(code: Int) = Family.entries.singleOrNull { code in it.codes } ?: error("Expected a registered plain NAS code")

    @Test fun allEightSyntheticCodesPreserveBytesAndDecodeByNasFamily() {
        val repo = CellularRawRepository(context)
        val id = "cell-full-${UUID.randomUUID()}"
        val samples = listOf(
            sample(0xb0e2, 0xd9, 0x02, 0x01, 0xd9),
            sample(0xb0e3, 0xda, 0x02, 0x01, 0xda),
            sample(0xb0ec, 0x60, 0x07, 0x60, 0x6f),
            sample(0xb0ed, 0x60, 0x07, 0x60, 0x60),
            sample(0xb800, 0xd6, 0x2e, 0x01, 0x01, 0xd6, 0x6f),
            sample(0xb801, 0xd6, 0x2e, 0x01, 0x01, 0xd6, 0x60),
            sample(0xb80a, 0x64, 0x7e, 0x00, 0x64, 0x6f),
            sample(0xb80b, 0x43, 0x7e, 0x00, 0x43)
        )
        val expectedCodes = listOf(CellularFullItem.Eps, CellularFullItem.FiveGs).flatMap { it.codes }
        assertEquals(expectedCodes, samples.map { it.first.code })
        val records = samples.mapIndexed { index, (sample, _) -> CellularReadableFixtures.record(index + 1L, sample) }
        val epsUnknown = CellularReadableFixtures.record(9, samples[0].first).also { it.callbackBytes[12] = 2 }
        val fiveGsProtected = CellularReadableFixtures.record(10, samples[7].first).also { it.callbackBytes[20] = 2 }
        try {
            CellularReadableFixtures.write(repo, id, records + listOf(epsUnknown, fiveGsProtected))
            val converted = CellularLteConversion(repo).convert(id)
            assertEquals(10L, converted.archived)
            assertEquals(8L, converted.conversion.frameCount)
            val manifestHash = LacdArchive.sha256(repo.asset(id, "manifest.json"))
            val statuses = repo.recordStatuses(id, (1L..10L).toSet())
            assertEquals(RawRecordStatus.UnsupportedVersion to emptyList<Long>(), statuses[9L])
            assertEquals(RawRecordStatus.MalformedRecord to emptyList<Long>(), statuses[10L])
            val saved = repo.page(id, limit = 10)
            for ((i, record) in (records + listOf(epsUnknown, fiveGsProtected)).withIndex()) {
                assertEquals(record.code, saved[i].code)
                assertArrayEquals(record.callbackBytes, saved[i].callbackBytes)
            }
            for ((i, pair) in samples.withIndex()) {
                val (sample, msgType) = pair
                assertEquals(RawRecordStatus.Converted to listOf(i + 1L), statuses[i + 1L])
                val expectation = verifyArchiveSample(repo, id, i + 1L, sample.code, msgType)
                assertArrayEquals(sample.pdu, expectation)
            }
            assertEquals(manifestHash, LacdArchive.sha256(repo.asset(id, "manifest.json")))
            if (InstrumentationRegistry.getArguments().getString("CELLULAR_NAS_SYNTHETIC_DESKTOP") == "true") {
                val segment = converted.decodedArtifacts.single().segments.single()
                repo.asset(id, segment.file).copyTo(File(context.cacheDir, "cell-x02-synthetic-nas.pcap"), overwrite = true)
            }
        } finally { repo.purge(id) }
    }

    /** The operator must separately authorize this exact stopped session and nominate one known v1 record. */
    @Test fun verifyExplicitStoppedNasRecord() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("CELLULAR_VERIFY_STOPPED_NAS") == "true")
        val id = args.getString("CELLULAR_VERIFY_SESSION").orEmpty()
        require(RAW_CAPTURE_ID.matches(id)) { "Expected an explicit stopped session ID" }
        val code = args.getString("CELLULAR_VERIFY_CODE")?.toIntOrNull(16)
            ?: error("Expected an explicit hex DIAG code without prefix")
        val record = args.getString("CELLULAR_VERIFY_RECORD")?.toLongOrNull()?.takeIf { it > 0 }
            ?: error("Expected an explicit positive record ID")
        val type = args.getString("CELLULAR_VERIFY_NAS_TYPE")?.toIntOrNull(16)?.takeIf { it in 0..255 }
            ?: error("Expected an explicit hex message type without prefix")
        verifyArchiveSample(CellularRawRepository(context), id, record, code, type, requireVendor = true)
    }

    private fun verifyArchiveSample(
        repo: CellularRawRepository, id: String, recordId: Long, code: Int, type: Int, requireVendor: Boolean = false
    ): ByteArray = CaptureFileAccess.retain(repo.directory(id)).use {
        val family = family(code)
        val manifest = repo.read(id)
        assertTrue("Expected a committed Upper PDU conversion", manifest.finalized && manifest.conversionComplete &&
            manifest.conversion.parserVersion in setOf("cellular-upper-pdu-v1", "cellular-upper-pdu-v3", CellularUpperPdu.PARSER_VERSION))
        if (requireVendor) assertTrue("Expected a vendor archive, not a synthetic one", manifest.backend == 1)
        assertTrue("Expected subscription success for this code", code in manifest.activeCodes)
        // Stream all segments for integrity, without retaining or exposing other records.
        var candidate: FullLogRecord? = null
        repo.scanRecords(manifest) { if (it.recordId == recordId) candidate = it }
        val record = requireNotNull(candidate) { "No such committed record" }
        assertTrue("Unexpected DIAG code", record.code == code)
        val result = CellularUpperPdu.parse(record)
        assertTrue("Expected a plain v1 NAS PDU", result is CellularUpperPdu.Result.Pdu)
        val pdu = result as CellularUpperPdu.Result.Pdu
        assertTrue("Wrong NAS dissector", pdu.dissector == family.dissector)
        val (status, links) = repo.recordStatuses(id, setOf(recordId)).getValue(recordId)
        assertTrue("Expected a single committed converted frame", status == RawRecordStatus.Converted && links.size == 1)
        val artifact = manifest.decodedArtifacts.single()
        assertEquals(252, artifact.linkType)
        val frame = links.single()
        val segment = artifact.segments.single { frame >= it.firstGlobalFrame && frame - it.firstGlobalFrame < it.frameCount }
        val file = repo.asset(id, segment.file)
        assertTrue("Committed PCAP changed", file.length() == segment.lengthBytes && LacdArchive.sha256(file) == segment.sha256)
        val headerBytes = ByteArray(PcapGlobalHeader.SIZE)
        RandomAccessFile(file, "r").use { it.readFully(headerBytes) }
        val header = PcapGlobalHeader.parse(headerBytes)
        assertEquals(252L, header.linkType)
        assertEquals(artifact.snaplen.toLong(), header.snaplen)
        val localFrame = (frame - segment.firstGlobalFrame + 1).toInt()
        NativeTestSupport.awaitApplicationEngine()
        val handle = NativeEngine.openFile(file.path, null)
        assertTrue("Cannot open verified PCAP segment", handle != 0L)
        try {
            assertEquals(segment.frameCount, NativeEngine.getFrameCount(handle).toLong())
            val bytes = NativeEngine.getPacketBytes(handle, localFrame - 1)
            val expectedDirection = if (manifest.conversion.parserVersion != "cellular-upper-pdu-v1") 1 - (code and 1) else null
            assertTrue("Archived NAS PDU and frame bytes differ", matchesUpperPdu(bytes, family.dissector, pdu.bytes, expectedDirection))
            val filter = "frame.number == $localFrame && (${family.fieldEquals(type)}) && !_ws.malformed"
            val match = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
            assertTrue("Expected exact NAS field match without malformed", match.getBoolean("success") && match.getInt("count") == 1)
        } finally { NativeEngine.closeFile(handle) }
        pdu.bytes
    }

    private fun sample(code: Int, type: Int, vararg pdu: Int): Pair<CellularReadableFixtures.Sample, Int> {
        val family = family(code)
        return CellularReadableFixtures.Sample(code, family.header, pdu.map { it.toByte() }.toByteArray(),
            family.dissector, family.fieldEquals(type)) to type
    }

    private fun matchesUpperPdu(frame: ByteArray, dissector: String, pdu: ByteArray, direction: Int?): Boolean {
        if (frame.size < 8) return false
        val input = ByteBuffer.wrap(frame)
        if (input.short.toInt() != 12) return false
        val padded = input.short.toInt() and 0xffff
        val name = dissector.toByteArray(Charsets.US_ASCII)
        if (padded != ((name.size + 3) and -4) || input.remaining() < padded + 4 + (if (direction == null) 0 else 8)) return false
        val expectedName = name.copyOf(padded)
        val actualName = ByteArray(padded).also(input::get)
        if (direction != null && (input.short.toInt() != 35 || input.short.toInt() != 4 || input.int != direction)) return false
        return expectedName.contentEquals(actualName) && input.int == 0 &&
            pdu.contentEquals(ByteArray(input.remaining()).also(input::get))
    }
}
