package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.*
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

class CellularControlPlaneTest {
    @get:Rule val temporary = TemporaryFolder()
    private val catalog = CellularSubscriptionCatalog.bundled
    private val clock = LteFullFixtures.clock
    private val captureId = "cell-full-00112233-4455-6677-8899-aabbccddeeff"
    private val lpp = "7e 00 68 03 00 03 c0 55 11"
    private val state = "01 00 00 00 03 05 00 13 00 62 02 13 00 62 04 56 00 07 78 56 34 12 ff 12 34 56"

    @Test fun protectedNasOnlyDecodesVisiblePlaintextAndKeepsItsOuterHeader() {
        val eps = nas(0xb0eb, "17 12 34 56 78 03 07 60 11")
        val entry = parse(eps).entries.single()
        assertEquals(CellularCompleteness.Protected, entry.completeness)
        assertEquals("integrity_only", entry.value("security_representation"))
        assertEquals("12345678", entry.value("message_authentication_code"))
        assertEquals(false, entry.value("mac_verified"))
        assertEquals("lte.nas.emm.60", entry.messageKey)
        checkPdu(eps, "nas-eps", Uplink, "17 12 34 56 78 03 07 60 11")
        checkPdu(nas(0xb0e0, "37 12 34 56 78 02 02 01 d9"), "nas-eps", Downlink, "37 12 34 56 78 02 02 01 d9")
        val short = parse(nas(0xb0eb, "c7 65 12 34")).entries.single()
        assertEquals("lte.nas.emm.service_request", short.messageKey)
        assertEquals(3, short.value("key_set_identifier"))
        assertEquals(5, short.value("sequence_number"))
        assertEquals("1234", short.value("short_mac"))
        for ((code, message) in listOf(0xb0e1 to "27 00 00 00 00 03 07 62 01 09", 0xb809 to "7e 04 00 00 00 00 03 $lpp")) {
            val record = nas(code, message)
            val cipher = parse(record).entries.single()
            assertEquals("ciphered", cipher.value("security_representation"))
            assertEquals(Uplink, cipher.direction)
            assertNull(cipher.messageKey)
            assertNull(cipher.pdus.single().frame(record))
            assertArrayEquals(hex(message), cipher.pdus.single().bytes(record))
        }
        assertEquals(RawRecordStatus.MalformedRecord, parse(nas(0xb0ea, "07 60 11")).status)
        assertEquals(RawRecordStatus.MalformedRecord, parse(nas(0xb0e0, "17 12 34 56 78 03 07 60 11")).status)
        assertEquals(RawRecordStatus.MalformedRecord, parse(nas(0xb809, "2e 00 01 c2")).status)
        assertEquals(RawRecordStatus.UnsupportedVersion, parse(nas(0xb80a, lpp, version = 2)).status)
        val truncated = parse(nas(0xb808, "7e 01 01 02")).entries.single()
        assertEquals(RawRecordStatus.TruncatedBySource, truncated.status)
        assertEquals(CellularByteRange(19, 8, 4), truncated.range)
    }

    @Test fun containersHaveBoundedRangesAndDirectionsWithoutDuplicateFrames() {
        val ul = nas(0xb814, "7e 00 67 01 00 04 2e 05 01 d3")
        val (outer, inner) = parse(ul).entries
        assertEquals("nas_transport_message_type", outer.directionBasis)
        assertEquals(Uplink, outer.direction)
        assertEquals("nr.nas.mm.67", outer.messageKey)
        assertEquals("nr.nas.sm.d3", inner.messageKey)
        assertEquals(CellularByteRange(25, 4, 4), inner.range)
        assertEquals(19, inner.value("parent_byte_offset"))
        assertEquals(Uplink, inner.direction)
        assertNull(inner.pdus.single().frame(ul))
        checkPdu(ul, "nas-5gs", Uplink, "7e 00 67 01 00 04 2e 05 01 d3")
        checkPdu(nas(0xb814, "7e 00 43"), "nas-5gs", null, "7e 00 43")
        val eps = parse(nas(0xb0ed, "07 69 01 00 03 c2 55 11")).entries[1]
        assertEquals("nas.container.lpp", eps.messageKey)
        assertEquals(CellularByteRange(21, 3, 3), eps.range)
        assertEquals(RawRecordStatus.MalformedRecord, parse(nas(0xb80b, lpp)).status)
        assertEquals(RawRecordStatus.MalformedRecord, parse(nas(0xb814, "7e 00 67 01 00 04 7e 00 43 00")).status)
        val truncated = nas(0xb814, "7e 00 68 03 00 06 c0 55 11")
        val result = parse(truncated)
        assertEquals(RawRecordStatus.TruncatedBySource, result.status)
        assertEquals(CellularByteRange(25, 6, 3), result.entries[1].range)
        assertNull(result.singleEncapsulatedPdu())
        val oldSnapshot = RawSubscriptionSnapshot.from(catalog.byCode.getValue(0xb80a).single(), false)
            .copy(contentKinds = listOf("complete_pdu"))
        val oldResult = CellularRecordParser(listOf(oldSnapshot)).parse(nas(0xb80a, "7e 00 68 03 00 06 c0 55 11"))
        assertEquals("raw_only", oldResult.entries.single().contentKind)
    }

    @Test fun rrcBoundariesAndChannelMapsAreVersionSpecific() {
        data class Case(val nr: Boolean, val versions: List<Int>, val header: Int, val chOffset: Int, val lengthOffset: Int,
                        val ch: Int, val direction: CellularUpperPdu.Direction)
        listOf(Case(false, listOf(2, 3, 4), 13, 10, 11, 8, Uplink), Case(false, listOf(6, 7), 17, 10, 15, 6, Downlink),
            Case(false, listOf(8, 13, 22), 19, 12, 17, 6, Downlink), Case(false, listOf(9, 12), 19, 12, 17, 13, Downlink),
            Case(false, listOf(14, 15, 16, 20, 24), 19, 12, 17, 9, Uplink), Case(false, listOf(19), 19, 12, 17, 9, Downlink),
            Case(false, listOf(25), 21, 14, 19, 7, Downlink), Case(false, listOf(26, 27, 29), 21, 14, 19, 11, Uplink),
            Case(true, listOf(9), 24, 17, 22, 8, Uplink), Case(true, listOf(12, 14), 23, 16, 21, 4, Downlink),
            Case(true, listOf(17), 31, 24, 29, 8, Uplink), Case(true, listOf(19, 25), 32, 24, 29, 8, Uplink),
            Case(true, listOf(20), 32, 24, 29, 9, Uplink), Case(true, listOf(23, 24, 26), 35, 24, 29, 9, Uplink),
            Case(true, listOf(28), 35, 24, 29, 10, Uplink)).forEach { c ->
            c.versions.forEach { version ->
                val header = ByteArray(c.header).apply { this[0] = version.toByte(); this[c.chOffset] = c.ch.toByte(); this[c.lengthOffset] = 2 }
                val record = record(if (c.nr) 0xb821 else 0xb0c0, header + hex("ab cd"))
                val channel = if (c.direction == Uplink) "ul.dcch" else "dl.dcch"
                checkPdu(record, "${if (c.nr) "nr" else "lte"}-rrc.$channel", c.direction, "ab cd")
                assertEquals(CellularByteRange(12 + c.header, 2, 2), parse(record).entries.single().range)
            }
        }
        val nr = ByteArray(35).apply { this[0] = 28; this[24] = 1; this[29] = 3 }
        assertEquals("nr.rrc.mib", parse(record(0xb821, nr + hex("00 00 00"))).entries.single().messageKey)
        assertEquals(RawRecordStatus.MalformedRecord, parse(record(0xb821, nr + hex("80 00 00"))).status)
        nr[34] = 2
        val fragment = parse(record(0xb821, nr + hex("00 00 00"))).entries.single()
        assertEquals(RawRecordStatus.FragmentIncomplete, fragment.status)
        assertEquals(Downlink, fragment.direction)
        assertNull(fragment.pdus.single().encapsulation)
        nr[0] = 29
        assertEquals(RawRecordStatus.UnsupportedVersion, parse(record(0xb821, nr + hex("00 00 00"))).status)
    }

    @Test fun nrV23BchKeepsTheTrailerOutsideItsMibPdu() {
        fun bch(payload: String, version: Int = 23, declared: Int = hex(payload).size, segment: Int = 0) =
            record(0xb821, ByteArray(35).apply {
                this[0] = version.toByte(); this[24] = 1; this[29] = declared.toByte(); this[34] = segment.toByte()
            } + hex(payload))
        val original = bch("00 00 00 d7")
        val parsed = parse(original).entries.single()
        assertEquals(RawRecordStatus.Converted, parsed.status)
        assertEquals("nr.rrc.mib", parsed.messageKey)
        assertEquals(CellularByteRange(47, 4, 4), parsed.range)
        assertEquals(CellularByteRange(47, 3, 3), parsed.pdus.single().range)
        assertEquals(0xd7, parsed.value("bch_trailer_octet"))
        assertArrayEquals(hex("00 00 00 d7"), parsed.range.read(original.callbackBytes))
        checkPdu(original, "nr-rrc.bcch.bch", Downlink, "00 00 00")
        checkPdu(bch("00 00 00"), "nr-rrc.bcch.bch", Downlink, "00 00 00")
        for (invalid in listOf(bch("80 00 00 d7"), bch("00 00 00 d7 ff"),
            bch("00 00 00 d7", version = 28), bch("00 00 00 d7", declared = 3))) {
            assertEquals(RawRecordStatus.MalformedRecord, parse(invalid).status)
            assertNull(parse(invalid).singleEncapsulatedPdu())
        }
        assertEquals(RawRecordStatus.TruncatedBySource, parse(bch("00 00 00", declared = 4)).status)
        assertEquals(RawRecordStatus.FragmentIncomplete, parse(bch("00 00 00 d7", segment = 1)).status)
    }

    @Test fun mibAndStateFieldLogsNeverCreateSyntheticPdus() {
        data class Fields(val code: Int, val bytes: String, val name: String, val value: Any)
        val rows = listOf(Fields(0xb0c1, "01 2a 00 34 12 55 01 02 32", "bandwidth", 50),
            Fields(0xb0c1, "02 2a 00 98 76 54 00 55 01 02 32", "earfcn", 0x547698L),
            Fields(0xb0c1, "03 2a 00 98 76 54 00 55 01 02 32 04", "scheduling_info_sib1_br_r13", 4),
            Fields(0xb0c1, "11 2a 00 34 12 00 00 55 01 02 03 04 05 06 07 34 12 08", "operation_mode_info", 0x1234),
            Fields(0xb822, "03 00 00 00 2a 00 78 56 04 00 02 00 40 55", "sfn", 341),
            Fields(0xb822, "00 00 02 00 2a 00 78 56 04 00 80 01 00 40 55", "subcarrier_spacing", 120),
            Fields(0xb80c, state, "tac", 0x123456), Fields(0xb80c, "00 00 03 00 " + state.drop(12), "mm5g_update_status", -1))
        rows.forEach { (code, body, name, expected) ->
            val bytes = hex(body)
            val parsed = parse(record(code, bytes)).entries.single()
            assertEquals(expected, parsed.value(name))
            assertTrue(parsed.pdus.isEmpty())
            assertEquals(RawRecordStatus.TruncatedBySource, parse(record(code, bytes.dropLast(1).toByteArray())).status)
            assertEquals(RawRecordStatus.MalformedRecord, parse(record(code, bytes + 0.toByte())).status)
        }
        for (version in listOf(4, 0x30000, 0x30002, 0x30003, 0x30004)) {
            val pciOffset = when (version) { 4, 0x30000 -> 4; 0x30004 -> 8; else -> 7 }
            val header = ByteBuffer.allocate(pciOffset + if (version == 4) 34 else 42).order(LITTLE_ENDIAN)
            header.putInt(version).putShort(pciOffset, 777).putShort(header.capacity() - 2, 78)
            val info = parse(record(0xb823, header.array())).entries.single()
            assertEquals(777, info.value("pci")); assertEquals(78, info.value("band")); assertTrue(info.pdus.isEmpty())
        }
        for (code in listOf(0xb0cd, 0xb825, 0xb826)) {
            val entry = parse(record(code, hex("01 00 00 00"))).entries.single()
            assertEquals("raw_only", entry.contentKind)
            assertEquals(RawRecordStatus.NoParser, entry.status)
        }
    }

    @Test fun contextRequiresEarlierMatchingRadioAndServingCell() {
        val parser = CellularRecordParser()
        fun cell(id: Long, pci: String) = record(0xb0c2, hex("02 $pci 34 12 56 12 32 32 " + "00 ".repeat(16)), id, 4)
        fun mib(id: Long, radio: Int) = record(0xb0c1, hex("01 2a 00 34 12 55 01 02 32"), id, radio)
        parser.parse(cell(1, "2a 00"))
        assertEquals(listOf(1L, 2L), parser.parse(mib(2, 4)).entries.single().recordRefs(2))
        assertNull(parser.parse(mib(3, 0)).entries.single().configuration)
        parser.parse(cell(4, "2b 00"))
        assertNull(parser.parse(mib(5, 4)).entries.single().configuration)
        parser.parse(record(0xb80c, hex(state), 6, 4))
        assertEquals(listOf(6L, 7L), parser.parse(nas(0xb80a, lpp, id = 7, radio = 4)).entries[1].recordRefs(7))
        assertEquals(listOf(8L), parser.parse(nas(0xb80a, lpp, id = 8, radio = 5)).entries[1].recordRefs(8))
    }

    @Test fun mixedV4ArchiveReopensWithOriginalCallbacksAndOneFramePerDecodableOuterPdu() {
        val (repo, records, manifest) = mixedArchive()
        assertEquals(3L, manifest.conversion.frameCount)
        assertEquals(6L, manifest.conversion.structuredRecordCount)
        assertEquals(records.size, repo.page(captureId).size)
        repo.page(captureId).zip(records).forEach { (actual, expected) -> assertArrayEquals(expected.callbackBytes, actual.callbackBytes) }
        val index = repo.asset(captureId, manifest.conversionIndex!!.file).readLines().drop(1).map(::JSONObject)
        val sub = index[1].getJSONArray("subrecords")
        assertEquals("nas_transport_message_type", sub.getJSONObject(0).getString("directionBasis"))
        assertEquals("[1,2]", sub.getJSONObject(1).getJSONArray("recordRefs").toString())
        assertEquals("protected", index[2].getJSONArray("subrecords").getJSONObject(0).getJSONArray("pdus").getJSONObject(0).getString("completeness"))
        assertEquals("truncated_by_source", index[5].getString("status"))
        val mibSubrecord = index[4].getJSONArray("subrecords").getJSONObject(0)
        assertEquals(4, mibSubrecord.getInt("capturedLength"))
        assertEquals(3, mibSubrecord.getJSONArray("pdus").getJSONObject(0).getInt("capturedLength"))
        val capture = ByteBuffer.wrap(repo.readable(captureId).readBytes()).order(LITTLE_ENDIAN)
        assertEquals(252, capture.getInt(20)); capture.position(24)
        for (pdu in listOf(lpp, "7e 01 12 34 56 78 03 $lpp", "00 00 00")) {
            capture.long
            val length = capture.int; assertEquals(length, capture.int)
            assertArrayEquals(hex(pdu), ByteArray(length).also(capture::get).takeLast(hex(pdu).size).toByteArray())
        }
        assertFalse(capture.hasRemaining())
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopDissectorsDecodeProtectedAndContainerFramesWithoutDuplicates() {
        val tshark = System.getenv("CELLULAR_TSHARK")
        assumeNotNull(tshark)
        val (repo, _, _) = mixedArchive()
        val output = temporary.newFile()
        val process = ProcessBuilder(tshark, "-n", "-r", repo.readable(captureId).absolutePath, "-o", "nas-5gs.null_decipher:FALSE",
            "-Y", "!_ws.malformed && ((exported_pdu.p2p_dir == 1 && lpp.transactionNumber == 42) || nr-rrc)",
            "-T", "fields", "-e", "frame.number").redirectErrorStream(true).redirectOutput(output).start()
        try {
            assertTrue("TShark timed out: ${output.readText()}", process.waitFor(60, TimeUnit.SECONDS))
            assertEquals(output.readText(), 0, process.exitValue())
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
        assertEquals(listOf("1", "2", "3"), output.readLines().filter { it.matches(Regex("[0-9]+")) })
    }

    private fun mixedArchive(): Triple<CellularRawRepository, List<FullLogRecord>, CellularRawManifest> {
        val records = listOf(record(0xb80c, hex(state), 1, 4), nas(0xb814, lpp, 2, 4),
            nas(0xb808, "7e 01 12 34 56 78 03 $lpp", 3, 4), nas(0xb809, "7e 04 00 00 00 00 03 $lpp", 4, 4),
            record(0xb821, ByteArray(35).apply { this[0] = 23; this[24] = 1; this[29] = 4 } + hex("00 00 00 d7"), 5),
            nas(0xb80a, "7e 00 68 03 00 04 11", 6))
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

    private fun record(code: Int, body: ByteArray, id: Long = 1, radio: Int = 0): FullLogRecord {
        val raw = ByteBuffer.allocate(12 + body.size).order(LITTLE_ENDIAN)
        raw.putShort(raw.capacity().toShort()).putShort(code.toShort()).position(12)
        raw.put(body)
        return FullLogRecord(id, clock.boottimeStartNanos + id, code, 0, 2, radio, raw.array(),
            catalog.byCode.getValue(code).single().numericSourceId)
    }

    private fun nas(code: Int, bytes: String, id: Long = 1, radio: Int = 0, version: Int = 1) = record(code,
        hex(if (code < 0xb800) "0$version 0f 00 00" else "0$version 00 00 00 0f 00 00") + hex(bytes), id, radio)
    private fun hex(value: String) = value.trim().split(Regex("\\s+")).map { it.toInt(16).toByte() }.toByteArray()
    private fun parse(record: FullLogRecord) = CellularRecordParser().parse(record)
    private fun CellularParsedEntry.value(name: String) = fields.single { it.name == name }.value
    private fun checkPdu(record: FullLogRecord, dissector: String, direction: CellularUpperPdu.Direction?, bytes: String) {
        val result = CellularUpperPdu.parse(record) as CellularUpperPdu.Result.Pdu
        assertEquals(dissector, result.dissector); assertEquals(direction, result.direction)
        assertArrayEquals(hex(bytes), result.bytes)
    }
}
