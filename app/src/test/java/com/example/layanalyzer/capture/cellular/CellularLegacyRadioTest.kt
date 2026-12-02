package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.*
import com.example.layanalyzer.data.cellularStructuredReader
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder.LITTLE_ENDIAN
import java.util.concurrent.TimeUnit

class CellularLegacyRadioTest {
    @get:Rule val temporary = TemporaryFolder()
    private val catalog = CellularSubscriptionCatalog.bundled
    private val clock = LteFullFixtures.clock
    private val captureId = "cell-full-00112233-4455-6677-8899-aabbccddeeff"
    // A fresh parser for independent fixtures (each one has record ID 1).
    private val parser get() = CellularRecordParser()

    @Test fun gsmClassificationUsesL3NotVendorMessageTypeAndPreservesRadioZero() {
        val cases = listOf("06 2d" to "rr.2d", "05 64" to "mm.24", "03 2d" to "cc.2d",
            "09 04" to "sms.04", "0b 2a" to "ss.2a", "7b 81 2a" to "ss.2a")
        cases.forEach { (bytes, key) ->
            val pdu = hex(bytes)
            val callback = record(0x5b2f, "00 84 fe ${pdu.size.toString(16)} $bytes", radio = 7)
            val parsed = parser.parse(callback)
            val entry = parsed.entries.single()
            assertEquals(7, parsed.radioSource)
            assertEquals(0, parsed.logRadioId)
            assertEquals("sacch", entry.channel)
            assertEquals("gsm.$key", entry.messageKey)
            assertEquals(0xfe, entry.values()["log_message_type"])
            assertEquals(CellularByteRange(16, pdu.size, pdu.size), entry.range)
            assertPdu(callback, "gsm_a_dtap", Downlink, bytes)
        }
        val broadcast = record(0x512f, "81 00 05 0d 06 21 00 2b")
        assertEquals("bcch", parser.parse(broadcast).entries.single().channel)
        assertPdu(broadcast, "gsm_a_ccch", Downlink, "0d 06 21 00 2b")
        assertFailure(0x512f, "81 00 03 0d 06 21", RawRecordStatus.MalformedRecord)
        assertFailure(0x512f, "07 00 02 06 21", RawRecordStatus.UnsupportedChannel)
        assertFailure(0x512f, "00 00 02 7b 81", RawRecordStatus.MalformedRecord)
        assertNull(parser.parse(record(0x512f, "00 01 02 05 24")).logRadioId)
    }

    @Test fun nasDirectionEnumsAreDifferentAndPayloadsAreBounded() {
        assertPdu(record(0x5230, "00 ff 03 00 08 03 11"), "gsm_a_dtap", Uplink, "08 03 11")
        val sm = record(0x5230, "01 ff 03 00 0a 46 24")
        assertPdu(sm, "gsm_a_dtap", Downlink, "0a 46 24")
        assertEquals("gprs.sm.46", parser.parse(sm).entries.single().messageKey)
        assertPdu(record(0x713a, "00 02 00 00 00 05 18"), "gsm_a_dtap", Downlink, "05 18")
        val dsds = record(0x7b3a, "01 01 02 00 00 00 09 04")
        assertPdu(dsds, "gsm_a_dtap", Uplink, "09 04")
        assertNull(parser.parse(dsds).radioSource)
        assertEquals(1, parser.parse(dsds).logRadioId)
        assertEquals("umts.sms.04", parser.parse(dsds).entries.single().messageKey)
        assertFailure(0x5230, "02 00 02 00 08 03", RawRecordStatus.MalformedRecord)
        assertFailure(0x5230, "00 00 02 00 05 18", RawRecordStatus.UnsupportedChannel)
        assertFailure(0x713a, "01 ff ff ff ff 05 18", RawRecordStatus.MalformedRecord)
        assertFailure(0x713a, "01 02 00 00 00 05 18 00", RawRecordStatus.MalformedRecord)
        val trunc = assertFailure(0x7b3a, "00 01 09 00 00 00 05 18", RawRecordStatus.TruncatedBySource)
        assertEquals(CellularByteRange(18, 9, 2), trunc.range)
        assertEquals(0, trunc.logRadioId)
        assertEquals(Uplink, trunc.direction)
    }

    @Test fun pacchKeepsPaddingAndDoesNotGuessShortOrUnknownBlocks() {
        val bytes = "40 94 " + "2b ".repeat(21)
        assertPdu(record(0x5226, "83 25 17 $bytes"), "gsm_rlcmac_dl", Downlink, bytes)
        assertPdu(record(0x5226, "03 25 17 $bytes"), "gsm_rlcmac_ul", Uplink, bytes)
        assertFailure(0x5226, "84 25 17 $bytes", RawRecordStatus.UnsupportedChannel)
        val short = assertFailure(0x5226, "83 25 02 40 94", RawRecordStatus.UnsupportedVersion)
        assertEquals(CellularByteRange(15, 2, 2), short.range)
        assertEquals("pacch", short.channel)
        assertEquals(CellularCompleteness.Partial, short.completeness)
    }

    @Test fun wcdmaChannelAndSibSelectorHaveDifferentBoundaries() {
        assertPdu(record(0x412f, "00 03 03 00 12 34 56"), "rrc.ul.ccch", Uplink, "12 34 56")
        assertPdu(record(0x412f, "03 03 02 00 12 34"), "rrc.dl.dcch", Downlink, "12 34")
        val sib = record(0x412f, "fe 00 03 00 01 12 34")
        assertPdu(sib, "rrc.si.sib1", Downlink, "12 34")
        assertEquals(17, parser.parse(sib).entries.single().range.offset)
        assertFailure(0x412f, "fe 00 04 00 01 12 34", RawRecordStatus.TruncatedBySource)
        assertFailure(0x412f, "fe 00 02 00 99 12", RawRecordStatus.UnsupportedChannel)
        assertFailure(0x412f, "83 03 02 00 12 34", RawRecordStatus.UnsupportedChannel)
    }

    @Test fun rlcSamplesStayPartialEvenWithExactBitLengthsAndMixedFailures() {
        val multi = record(0x4135, "02 03 02 00 09 00 ab 80 04 01 00 10 00 12")
        val parsed = parser.parse(multi)
        assertEquals("partially_parsed", parsed.wireStatus)
        val (first, second) = parsed.entries
        assertEquals(CellularByteRange(18, 2, 2), first.range)
        assertEquals(CellularByteRange(25, 2, 1), second.range)
        assertEquals(9, first.values()["declared_bit_length"])
        assertEquals("bits", first.fields.single { it.name == "declared_bit_length" }.unit)
        assertEquals(2, first.values()["reported_pdu_count"])
        assertEquals(4, second.values()["lcid"])
        assertArrayEquals(hex("ab 80"), first.pdus.single().bytes(multi))
        assertEquals(Downlink, second.direction)
        assertTrue(parsed.entries.all { it.completeness == CellularCompleteness.Partial && it.pdus.single().frame(multi) == null })
        for ((code, direction, bytes) in listOf(Triple(0x413c, Uplink, "01 03 02 00 08 00 ff"),
            Triple(0x4145, Uplink, "03 02 00 ab 80"), Triple(0x4146, Downlink, "03 02 00 ab 80"))) {
            val entry = parser.parse(record(code, bytes)).entries.single()
            assertEquals(RawRecordStatus.Converted, entry.status)
            assertEquals(direction, entry.direction)
            assertEquals(CellularCompleteness.Partial, entry.completeness)
        }
        assertFailure(0x4135, "02 03 02", RawRecordStatus.TruncatedBySource)
        assertFailure(0x4146, "03 03 00 aa", RawRecordStatus.TruncatedBySource)
    }

    @Test fun stateAndConfigurationShowFixedFieldsWithoutForgingPackets() {
        for ((code, bytes, field, expected) in listOf(
            State(0x7130, "03 02 01", "gmm_update_status", 1), State(0x7131, "13 02 01", "mm_state", 19),
            State(0x7135, "01 02 13 00 62 11 22 55 00 ee dd cc bb", "lac", 0x2211),
            State(0x4125, "04", "rrc_state", 4),
            State(0x4127, "04 00 00 00 05 00 00 00 06 00 00 00 07 ab cd 08 35 12 31 32 33 34 35 36 34 12 00 00 98 00 00 00", "psc", 0x123))) {
            val entry = parser.parse(record(code, bytes)).entries.single()
            assertEquals(expected, entry.values()[field])
            assertEquals(if (code == 0x4127) "configuration" else "state_event", entry.contentKind)
            assertTrue(entry.pdus.isEmpty())
        }
        assertFailure(0x7130, "03 02", RawRecordStatus.TruncatedBySource)
        assertFailure(0x4125, "04 00", RawRecordStatus.UnsupportedVersion)
        for (code in listOf(0x51fd, 0x51fe, 0x51ff, 0x5bfd, 0x5bfe, 0x5bff, 0x412b, 0x4168, 0x4169)) {
            assertEquals("raw_only", assertFailure(code, "01 02 03 04", RawRecordStatus.NoParser).contentKind)
            assertFalse(catalog.byCode.getValue(code).single().requestable)
        }
    }

    @Test fun mixedArchiveReopensWithByteExactFramesFieldsAndRawFailures() {
        val (repo, records, manifest) = mixedArchive()
        assertEquals(4L, manifest.conversion.frameCount)
        assertEquals(5L, manifest.conversion.structuredRecordCount)
        val index = repo.asset(captureId, manifest.conversionIndex!!.file).readLines().drop(1).map(::JSONObject)
        assertEquals(listOf("converted", "converted", "converted", "converted", "partially_parsed", "unsupported_version"), index.map { it.getString("status") })
        assertEquals(setOf(5L), repo.pageWithStatuses(captureId, afterId = 4, limit = 2).partialRecordIds)
        assertTrue(repo.pageWithStatuses(captureId, afterId = 5).partialRecordIds.isEmpty())
        val dsds = repo.asset(captureId, manifest.structuredArtifacts.single().file).cellularStructuredReader().use { it.readLines() }
            .single { JSONObject(it).getLong("recordId") == 2L }
        val fields = JSONObject(dsds).getJSONArray("fields")
        val values = (0 until fields.length()).associate { fields.getJSONObject(it).let { obj -> obj.getString("name") to obj.get("value") } }
        assertEquals(0, values["log_radio_id"])
        assertEquals("umts.mm.18", values["message_key"])
        assertEquals("downlink", values["direction"])
        repo.page(captureId).zip(records).forEach { (actual, expected) -> assertArrayEquals(expected.callbackBytes, actual.callbackBytes) }
        val frames = ByteBuffer.wrap(repo.readable(captureId).readBytes()).order(LITTLE_ENDIAN)
        assertEquals(252, frames.getInt(20))
        frames.position(24)
        listOf("06 2d", "05 18", "00 00 00 00 00 00", "40 94 " + "2b ".repeat(21)).forEach { expected ->
            frames.position(frames.position() + 8)
            val size = frames.int
            assertEquals(size, frames.int)
            val frame = ByteArray(size).also(frames::get)
            val pdu = hex(expected)
            assertArrayEquals(pdu, frame.takeLast(pdu.size).toByteArray())
        }
        assertFalse(frames.hasRemaining())
    }

    @Test fun mobilityReferencesOnlyEarlierSameRadioEventsAndNeverInferDsdsSlot() {
        val ordered = CellularRecordParser()
        ordered.parse(record(0x7131, "13 02 01", 1, radio = 5))
        ordered.parse(record(0x7131, "13 02 01", 2, radio = 0))
        ordered.parse(record(0x7131, "13 02 01", 3, radio = 6))
        val nas = ordered.parse(record(0x713a, "00 02 00 00 00 05 18", 4, radio = 5)).entries.single()
        assertEquals(listOf(1L, 4L), nas.recordRefs(4))
        assertEquals(1L, nas.values()["mm_state_record_id"])
        val unknown = ordered.parse(record(0x713a, "00 02 00 00 00 05 18", 5)).entries.single()
        assertEquals(listOf(5L), unknown.recordRefs(5))
        val dsds = ordered.parse(record(0x7b3a, "05 00 02 00 00 00 05 18", 6, radio = 5)).entries.single()
        assertEquals(listOf(6L), dsds.recordRefs(6))
        assertEquals(5, dsds.logRadioId)
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopDissectorsReadMixedUpperPdus() {
        val tshark = System.getenv("CELLULAR_TSHARK")
        assumeNotNull(tshark)
        val (repo, _, _) = mixedArchive()
        val output = temporary.newFile()
        val process = ProcessBuilder(tshark, "-r", repo.readable(captureId).absolutePath,
            "-T", "fields", "-e", "frame.protocols", "-e", "gsm_a.dtap.msg_mm_type")
            .redirectErrorStream(true).redirectOutput(output).start()
        assertTrue(process.waitFor(20, TimeUnit.SECONDS))
        assertEquals(output.readText(), 0, process.exitValue())
        val rows = output.readLines().filter { it.startsWith("exported_pdu:") }
        assertEquals(4, rows.size)
        assertTrue(rows[0], rows[0].contains("gsm_a.dtap"))
        assertTrue(rows[1], rows[1].contains("gsm_a.dtap") && rows[1].endsWith("0x18"))
        assertTrue(rows[2], rows[2].contains(":rrc"))
        assertTrue(rows[3], rows[3].contains(":gsm_rlcmac"))
    }

    private fun mixedArchive(): Triple<CellularRawRepository, List<FullLogRecord>, CellularRawManifest> {
        val records = listOf(record(0x512f, "00 2d 02 06 2d", 1), record(0x7b3a, "00 00 02 00 00 00 05 18", 2),
            record(0x412f, "00 01 06 00 00 00 00 00 00 00", 3), record(0x5226, "83 25 17 40 94 " + "2b ".repeat(21), 4),
            record(0x4135, "02 03 02 00 09 00 ab 80 04 01 00 10 00 12", 5), record(0x412b, "01 02 03 04", 6))
        val repo = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
            override fun syncDirectory(directory: File) {}
        })
        val sources = records.map { catalog.byCode.getValue(it.code).single() }.sortedBy { it.numericSourceId }
        val request = CellularSubscriptionRequest(catalog, sources.map { it.subscriptionId }.toSet(), sources, sources.map { it.numericSourceId })
        repo.create(cellularRawManifestForV5(captureId, 2, request, clock)).use { writer ->
            writer.capability(CellularV5Capability(sources.map { CellularV5Subscription(it.numericSourceId, it.code, 1, 1001) }))
            records.forEach { r -> writer.append(CellularV5LogRecord(r.recordId, r.receivedBoottimeNanos, r.code, r.flags, r.backend,
                r.source, r.numericSourceId!!, r.callbackBytes)) }
        }
        repo.recover(captureId)
        val converted = CellularLteConversion(repo).convert(captureId)
        assertEquals(converted, repo.read(captureId))
        return Triple(repo, records, converted)
    }

    private fun record(code: Int, body: String, id: Long = 1, radio: Int = 0): FullLogRecord {
        val pdu = hex(body)
        val raw = ByteBuffer.allocate(12 + pdu.size).order(LITTLE_ENDIAN)
        raw.putShort(raw.capacity().toShort()).putShort(code.toShort()).position(12)
        raw.put(pdu)
        val sourceId = catalog.byCode.getValue(code).single().numericSourceId
        return FullLogRecord(id, clock.boottimeStartNanos + id, code, 0, 2, radio, raw.array(), sourceId)
    }

    private fun assertPdu(record: FullLogRecord, dissector: String, direction: CellularUpperPdu.Direction, expected: String) {
        val result = CellularUpperPdu.parse(record) as CellularUpperPdu.Result.Pdu
        assertEquals(dissector, result.dissector)
        assertEquals(direction, result.direction)
        assertArrayEquals(hex(expected), result.bytes)
    }

    private fun assertFailure(code: Int, body: String, status: RawRecordStatus): CellularParsedEntry {
        val record = record(code, body)
        val entry = parser.parse(record).entries.single()
        assertEquals(status, entry.status)
        assertTrue(entry.pdus.all { it.frame(record) == null })
        return entry
    }

    private fun CellularParsedEntry.values() = detailFields().associate { it.name to it.value }
    private fun hex(bytes: String) = bytes.trim().split(' ').map { it.toInt(16).toByte() }.toByteArray()
    private data class State(val code: Int, val bytes: String, val field: String, val expected: Int)
}
