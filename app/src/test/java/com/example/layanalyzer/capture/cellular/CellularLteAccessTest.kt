package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class CellularLteAccessTest {
    @get:Rule val temporary = TemporaryFolder()
    private val catalog = CellularSubscriptionCatalog.bundled
    private val clock = LteFullFixtures.clock

    @Test fun multipleMacSubpacketsKeepIndependentLengthsAndRecoverAfterAnUnknownLayout() {
        val first = hex("23 01 00 03 00 00 08 00 01 00 00 02 21 1f")
        val second = hex("34 01 00 05 00 00 03 00 01 00 00 03 01 02 03")
        val record = record(0xb063, 1, sp(7, 2, b(2) + first + second), sp(99, 1, b(0)), sp(7, 2, b(1) + first))
        val result = parse(record)
        assertEquals("partially_parsed", result.wireStatus)
        val (header, complete, unknown, last) = result.entries
        assertEquals("header_only", header.contentKind)
        assertEquals("complete_pdu", complete.contentKind)
        assertEquals(RawRecordStatus.MissingContext, complete.status)
        assertEquals(RawRecordStatus.UnsupportedVersion, unknown.status)
        assertEquals(8, header.value("declared_pdu_bytes"))
        assertEquals(2, header.value("logged_header_length"))
        assertEquals(3, header.value("subframe"))
        assertEquals(18, header.value("sfn"))
        assertArrayEquals(hex("21 1f"), header.pdus.single().bytes(record))
        assertArrayEquals(hex("01 02 03"), complete.pdus.single().bytes(record))
        assertArrayEquals(hex("21 1f"), last.pdus.single().bytes(record))
        assertTrue(result.entries.flatMap { it.pdus }.none { it.frame(record) != null })
    }

    @Test fun subpacketFailuresDoNotConsumeTheFollowingSubpacket() {
        val good = b(1) + hex("04 00 12 00 05 00 01 00 00 00 00 01 1f")
        val bad = good.copyOf(good.size - 1)
        val recovered = parse(record(0xb064, 1, sp(8, 1, bad), sp(8, 1, good)))
        assertEquals(listOf(RawRecordStatus.TruncatedBySource, RawRecordStatus.Converted), recovered.entries.map { it.status })
        val wrongSize = sp(8, 1, good).apply { this[2] = 3 }
        assertEquals(RawRecordStatus.MalformedRecord, parse(record(0xb064, 1, wrongSize)).status)
        val outOfBounds = sp(8, 1, good).apply { this[3] = 1 }
        assertEquals(RawRecordStatus.TruncatedBySource, parse(record(0xb064, 1, outOfBounds)).status)
        val huge = sp(8, 1, b(255) + (good.drop(1).toByteArray()).repeatBytes(255))
        val limited = parse(record(0xb064, 1, huge, sp(8, 1, good), sp(8, 1, good)))
        assertEquals(CellularRecordParser.MAX_ENTRIES, limited.entries.size)
        assertEquals(RawRecordStatus.ResourceLimit, limited.entries.last().status)
    }

    @Test fun rachFieldsAndMsg3UseTheActualRecordedBytes() {
        val trigger = parse(record(0xb061, 1, sp(5, 2, hex("07 08 04 00 00 00 00 00 00 00 00 01 11 00 00 33 44"))))
        assertEquals(0x4433, trigger.entries.single().value("c_rnti"))
        val msg3 = hex("31 32 33 34 35 36 37 38 39 3a")
        val attempt = record(0xb062, 1, sp(6, 2, hex("01 00 01 07 03 00 00 00 10 00 01 34 12 05 00 00 00 00 00 0e 00 03") + msg3))
        val entry = parse(attempt).entries.single()
        assertEquals("partial_pdu", entry.contentKind)
        assertEquals(15, entry.value("declared_pdu_bytes"))
        assertEquals(0x1234, entry.value("temporary_c_rnti"))
        assertEquals(CellularUpperPdu.Direction.Uplink, entry.direction)
        assertArrayEquals(msg3, entry.pdus.single().bytes(attempt))
    }

    @Test fun rlcReferencesOnlyPriorMatchingConfigurationAndDropsItAfterReleaseOrUnknownUpdate() {
        val parser = CellularRecordParser()
        val release = sp(0x40, 1, hex("04 01 01 02 00 00 00 00"))
        val full = rlc(hex("82 42 55"), 3)
        val partial = rlc(hex("80 20"), 8)
        parser.parse(record(0xb081, 1, rlcConfig()))
        val first = parser.parse(record(0xb082, 2, full, partial))
        assertEquals(listOf("complete_pdu", "header_only"), first.entries.map { it.contentKind })
        assertEquals(listOf(1L, 2L), first.entries.first().recordRefs(2))
        assertEquals(0x242, first.entries.first().value("sequence_number"))
        assertNotNull(first.entries.first().pdus.single().frame(first.record))
        assertNull(parser.parse(record(0xb082, 3, full, radio = 8)).entries.single().configuration)
        assertNull(parser.parse(record(0xb082, 4, full, radio = 0)).entries.single().configuration)
        parser.parse(record(0xb081, 5, release))
        assertNull(parser.parse(record(0xb082, 6, full)).entries.single().configuration)
        parser.parse(record(0xb081, 7, rlcConfig()))
        val later = parser.parse(record(0xb082, 8, full)).entries.single()
        assertTrue(later.configuration!!.generation > first.entries.first().configuration!!.generation)
        parser.parse(record(0xb081, 9, rlcConfig(), sp(0x40, 0xff, b())))
        assertNull(parser.parse(record(0xb082, 10, full)).entries.single().configuration)
    }

    @Test fun protectedPdcpAndMetadataRowsNeverBecomePlainPdus() {
        val cipher = record(0xb0a3, 1, secured(0xc3, 24, hex("02 40 09 00 03 00 12 00 01 00 00 00 00"), hex("05 06 07")))
        val entry = parse(cipher).entries.single()
        assertEquals("protected_pdu", entry.contentKind)
        assertEquals(CellularCompleteness.Protected, entry.pdus.single().completeness)
        assertEquals(9, entry.pdus.single().range.declaredLength)
        assertArrayEquals(hex("05 06 07"), entry.pdus.single().bytes(cipher))
        assertNull(entry.pdus.single().upperPdu(cipher))
        assertTrue(entry.fields.none { it.name.contains("key") })

        val integrity = record(0xb0a5, 1, secured(0xc6, 1, hex("02 40 03 00 03 00 12 00 01 00 00 00 11 22 33 44 55 66 77 88"), hex("07 08 09")))
        val integrityItem = parse(integrity).entries.single()
        assertEquals(0x44332211L, integrityItem.value("mac_i_raw"))
        assertEquals(CellularCompleteness.Protected, integrityItem.completeness)
        assertNull(integrityItem.pdus.single().frame(integrity))
        val summary = record(0xb0a2, 1, sp(0xc2, 1, hex("02 01 0c 02 03 00 03 00 12 00 aa bb 02 00 02 00 13 00 cc dd")))
        assertEquals(listOf(3, 2), parse(summary).entries.map { it.value("reported_logged_bytes") })
        assertTrue(parse(summary).entries.all { it.pdus.single().range.capturedLength == 0 })
    }

    @Test fun statisticsUseFixedStrideAndPreserveWideUnsignedCounts() {
        val bytes = ByteArray(262).apply { this[0] = 2; this[1] = 1; this[6] = 3; this[42] = 7 }
        bytes.fill(0xff.toByte(), 10, 18)
        val result = parse(record(0xb087, 1, sp(0x42, 3, b(1) + ByteArray(8) + bytes)))
        assertEquals(2, result.entries.size)
        assertEquals("not_reported", result.entries.first().value("counter_interval"))
        assertEquals("18446744073709551615", result.entries[1].value("data_pdu_bytes"))
        assertEquals(7L, result.entries[1].value("retx_pdu_count"))
        assertEquals(RawRecordStatus.TruncatedBySource,
            parse(record(0xb087, 1, sp(0x42, 3, b(2) + ByteArray(8) + bytes))).status)
    }

    @Test fun v4ArchiveReopensWithAccessLayerStatesAndExactRawBytes() {
        val records = listOf(record(0xb081, 1, rlcConfig()), record(0xb082, 2, rlc(hex("81 34 56"), 3), rlc(hex("80 12"), 9)),
            record(0xb0a0, 3, sp(0xc0, 2, hex("01 03 00 02 00 03 00 00 00 00 00"))),
            record(0xb0a3, 4, secured(0xc3, 24, hex("02 40 05 00 03 00 00 00 00 00 00 00 00"), hex("12 34 56"))))
        val id = "cell-full-00112233-4455-6677-8899-aabbccddeeff"
        val repo = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
            override fun syncDirectory(directory: File) {}
        })
        val choices = listOf("lte.rlc.am.all_pdu.dl", "lte.pdcp.cipher_data_pdu.dl")
        val request = CellularSubscriptionSelection.fromIds(choices, catalog)!!.resolveRequest()!!
        assertEquals(listOf(41, 43, 47, 53), request.numericSourceIds)
        repo.create(cellularRawManifestForV5(id, 2, request, clock)).use { writer ->
            writer.capability(CellularV5Capability(records.map { CellularV5Subscription(it.numericSourceId!!, it.code, 1, 1001) }))
            for (r in records) writer.append(CellularV5LogRecord(r.recordId, r.receivedBoottimeNanos, r.code, r.flags,
                r.backend, r.source, r.numericSourceId!!, r.callbackBytes))
        }
        repo.recover(id)
        val converted = CellularLteConversion(repo).convert(id)
        assertEquals(converted, repo.read(id))
        assertEquals(1L, converted.conversion.frameCount)
        assertEquals(3L, converted.conversion.pduCount)
        assertEquals(4L, converted.conversion.structuredRecordCount)
        val rows = repo.asset(id, converted.conversionIndex!!.file).readLines().drop(1).map(::JSONObject)
        val rlc = rows[1].getJSONArray("subrecords")
        assertEquals("[1,2]", rlc.getJSONObject(0).getJSONArray("recordRefs").toString())
        assertEquals("complete_pdu", rlc.getJSONObject(0).getString("contentKind"))
        assertEquals("header_only", rlc.getJSONObject(1).getString("contentKind"))
        assertEquals("protected_pdu", rows[3].getJSONArray("subrecords").getJSONObject(0).getString("contentKind"))
        assertArrayEquals(hex("01 01 02 00 07 81 34 56"), repo.readable(id).readBytes().takeLast(8).toByteArray())
        val reopened = repo.page(id)
        assertEquals(records.size, reopened.size)
        for ((original, stored) in records.zip(reopened)) assertArrayEquals(original.callbackBytes, stored.callbackBytes)
    }

    private fun rlcConfig() = sp(0x40, 1, hex("01 01 00 00 01 02 01 01 01 03 02 02 01 32 00 14 00"))
    private fun rlc(bytes: ByteArray, declared: Int) =
        sp(0x41, 3, b(2, 1, 10) + ByteArray(11) + b(1, 0, 0x12, 0, declared, 0, bytes.size, 0, 0) + bytes)
    private fun secured(id: Int, v: Int, header: ByteArray, bytes: ByteArray) =
        sp(id, v, ByteArray(32) { 0x5a } + b(3, 2, 1, 0) + header + bytes)
    private fun sp(id: Int, version: Int, data: ByteArray) = b(id, version, data.size + 4, (data.size + 4) shr 8) + data
    private fun record(code: Int, id: Long, vararg subpackets: ByteArray, radio: Int = 7): FullLogRecord {
        val body = b(1, subpackets.size, 0, 0) + subpackets.flatMap { it.asList() }.toByteArray()
        val size = 12 + body.size
        val raw = b(size, size shr 8, code, code shr 8) + ByteArray(8) + body
        return FullLogRecord(id, clock.boottimeStartNanos + id, code, 0, 2, radio, raw,
            catalog.byCode.getValue(code).single().numericSourceId)
    }

    private fun parse(record: FullLogRecord) = CellularRecordParser().parse(record)
    private fun CellularParsedEntry.value(name: String) = fields.single { it.name == name }.value
    private fun b(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }
    private fun hex(value: String) = value.split(' ').map { it.toInt(16).toByte() }.toByteArray()
    private fun ByteArray.repeatBytes(count: Int) = ByteArray(size * count) { this[it % size] }
}
