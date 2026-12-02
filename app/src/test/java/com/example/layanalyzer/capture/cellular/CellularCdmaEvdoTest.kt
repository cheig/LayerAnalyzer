package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularCompleteness.Partial
import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.Downlink
import com.example.layanalyzer.capture.cellular.RawRecordStatus.*
import com.example.layanalyzer.data.cellularStructuredReader
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class CellularCdmaEvdoTest {
    @get:Rule val temporary = TemporaryFolder()
    private val catalog = CellularSubscriptionCatalog.bundled
    private val clock = LteFullFixtures.clock

    @Test fun pagingPreservesLoggedMessageTypeAndByteBoundaryWithoutInventingAirLength() {
        val body = paging()
        val parsed = parse(0x1007, body)
        val entry = parsed.entries.single()
        assertEquals("cdma", parsed.rat)
        assertEquals("pch", entry.channel)
        assertEquals(Downlink, entry.direction)
        assertEquals("cdma.paging.1", entry.messageKey)
        assertEquals(0x1234, entry.value("sid"))
        assertEquals(0xcbef, entry.value("nid"))
        assertEquals(0x8756, entry.value("base_id"))
        assertEquals(-1.0, entry.value("latitude"))
        assertEquals(2.0, entry.value("longitude"))
        assertEquals(43, entry.value("t_add_raw"))
        val pdu = entry.pdus.single()
        assertEquals(Partial, pdu.completeness)
        assertEquals(CellularByteRange(13, 33, 33), pdu.range)
        assertEquals(264, entry.value("captured_message_bits"))
        assertArrayEquals(body.copyOfRange(1, 34), pdu.bytes(parsed.record))
        assertNull(pdu.frame(parsed.record))
        assertNull(entry.logRadioId)
        val cut = parse(0x1007, body.copyOf(20)).entries.single()
        assertEquals(TruncatedBySource, cut.status)
        assertEquals(CellularByteRange(13, 33, 19), cut.pdus.single().range)
        assertEquals(MalformedRecord, parse(0x1007, hex("01ef")).status)
        assertEquals(MalformedRecord, parse(0x1007, hex("0301ff")).status)
        val unknown = parse(0x1007, hex("04efaba9")).entries.single()
        assertEquals("cdma.paging.239", unknown.messageKey)
        assertNull(unknown.value("message_name"))
        val extra = parse(0x1007, body + 0xff.toByte())
        assertEquals(listOf(Converted, MalformedRecord), extra.entries.map { it.status })
        assertEquals(CellularByteRange(46, 1, 1), extra.entries.last().range)
    }

    @Test fun controlBroadcastParsesNetworkOrderBitsAndBoundsUnalignedRatRecords() {
        val body = sector()
        val result = parse(0x107c, body)
        val entry = result.entries.single()
        assertEquals("evdo.control.15.1", entry.messageKey)
        assertEquals(Downlink, entry.direction)
        assertEquals("control", entry.channel)
        assertEquals(0x1234, entry.value("channel_number"))
        assertEquals("310", entry.value("country_code_bcd"))
        assertEquals(0x654321, entry.value("sector_id"))
        assertEquals(109, entry.value("subnet_mask"))
        assertEquals(0xa595, entry.value("sector_signature"))
        assertEquals(1.0, entry.value("latitude"))
        assertEquals(-2.0, entry.value("longitude"))
        assertEquals(216, entry.value("captured_payload_bits"))
        assertArrayEquals(body.copyOfRange(13, 40), entry.pdus.single().bytes(result.record))
        assertNull(entry.pdus.single().frame(result.record))
        assertTrue(parse(0x107c, body.copyOf(13)).entries.single().pdus.isEmpty())
        val ratBody = body.copyOf(19).apply {
            this[12] = 3
            hex("ac8501a50600").copyInto(this, 13) // signature 43, count 2, type 5/len 1, one byte, type 1/len 128 (cut)
        }
        val cut = parse(0x107c, ratBody).entries.single()
        assertEquals(TruncatedBySource, cut.status)
        assertEquals(43, cut.value("other_rat_signature"))
        assertEquals(2, cut.value("other_rat_count"))
        assertEquals(5, cut.value("rat_0_type"))
        assertEquals(1, cut.value("rat_0_length"))
        assertEquals(1, cut.value("rat_1_type"))
        assertEquals(128, cut.value("rat_1_length"))
        ratBody[17] = 4 // same second type, length zero
        assertEquals(Converted, parse(0x107c, ratBody).status)
        val unknown = parse(0x107c, body.copyOf(14).apply { this[11] = 42 }).entries.single()
        assertEquals("evdo.control.42.1", unknown.messageKey)
        assertNull(unknown.value("sector_id"))
    }

    @Test fun eventsAndSearchKeepUnknownEnumsUnitsAndCounterEpochsSeparate() {
        val attempt = parse(0x106e, attempt()).entries.single()
        assertEquals("state_event", attempt.contentKind)
        assertNull(attempt.direction)
        assertEquals(15, attempt.value("outcome"))
        assertEquals(2, attempt.value("tca_rtcack_status"))
        assertNull(attempt.fields.single { it.name == "duration_raw" }.unit)
        assertEquals(0xffffffffL, attempt.value("success_count"))
        assertEquals(5L, attempt.value("failure_count"))
        assertEquals(0x654321, attempt.value("sector_id"))
        assertEquals("AN Connection Close", parse(0x1071, hex("00")).entries.single().value("reason_name"))
        val release = parse(0x1071, hex("e7")).entries.single()
        assertEquals(231, release.value("reason"))
        assertNull(release.value("reason_name"))
        val search = parse(0x118a, search()).entries.single()
        assertEquals("measurement", search.contentKind)
        assertEquals(CellularField("rssi", -86, "dBm"), search.fields.single { it.name == "rssi" })
        assertEquals(0xffffffffL, search.value("serving_sector_handoffs_since_reset"))
        assertEquals(56L, search.value("serving_sector_handoffs_since_last_call"))
        assertEquals(197, search.value("data_level_indicator_raw"))
        assertEquals(UnsupportedVersion, parse(0x118a, search().apply { this[0] = 2 }).status)
    }

    @Test fun partialRlpNeverInflatesTheSixByteWindowOrConsumesOpaqueTrailerAsPayload() {
        val result = parse(0x1277, rlp())
        val entries = result.entries
        assertEquals(listOf(12, 15, 25, 35), entries.map { it.range.offset })
        assertEquals(listOf(3, 10, 10, 2), entries.map { it.range.capturedLength })
        assertEquals(listOf("header_only", "partial_pdu", "partial_pdu", "header_only"), entries.map { it.contentKind })
        assertEquals(13, entries[0].value("rlp_flow"))
        assertEquals(3, entries[0].value("sequence_length_raw"))
        assertEquals(listOf("control", "ftc"), entries.drop(1).take(2).map { it.channel })
        assertEquals(300, entries[1].value("payload_length_raw"))
        assertEquals(3, entries[2].value("payload_length_raw"))
        assertEquals(101, entries[1].value("slot_time_reference_raw"))
        assertEquals(33, entries[1].value("rlp_id_length_raw"))
        val pdus = entries.flatMap { it.pdus }
        assertEquals(listOf(CellularByteRange(19, 6, 6), CellularByteRange(29, 6, 6)), pdus.map { it.range })
        assertArrayEquals(hex("91a2b3c4d5e6"), pdus[0].bytes(result.record))
        assertTrue(pdus.all { it.completeness == Partial && it.frame(result.record) == null })
        assertEquals(Converted, parse(0x1277, hex("3d0400")).status)
    }

    @Test fun pilotSetRowsKeepDirectionUnknownAndDoNotShareCarrierWithAnAdjacentSet() {
        val rows = parse(0x12a1, pilotSets()).entries
        assertEquals(listOf(12, 25, 44, 56), rows.map { it.range.offset })
        assertEquals(listOf(13, 19, 12, 14), rows.map { it.range.capturedLength })
        assertEquals(listOf(null, "active", "candidate", "neighbor"), rows.map { it.value("pilot_set") })
        assertTrue(rows.all { it.direction == null })
        assertEquals(0x5341, rows[0].value("slot_count"))
        assertEquals(567, rows[1].value("channel_number"))
        assertEquals(18, rows[1].value("band_class"))
        assertEquals(2, rows[1].value("demod_carrier_index"))
        assertEquals(0x345, rows[1].value("forward_link_mac_index"))
        assertEquals(7, rows[1].value("dsc_value"))
        assertEquals(2, rows[1].value("auxiliary_drc_cover"))
        assertEquals(0xbeef, rows[1].value("total_energy_raw"))
        assertNull(rows[1].fields.single { it.name == "total_energy_raw" }.unit)
        assertEquals(true, rows[2].value("drop_timer_active"))
        assertNull(rows[2].value("demod_carrier_index"))
        assertEquals(5, rows[3].value("window_offset_raw"))
        assertEquals(UnsupportedVersion, parse(0x12a1, hex("01")).status)
    }

    @Test fun everyFixedLayoutTruncationAndSharedEntryLimitKeepsItsExactRawRemainder() {
        for ((code, body) in fixtures().filterKeys { it !in rawOnly }) {
            for (cut in body.indices) {
                val result = parse(code, body.copyOf(cut))
                assertEquals("code 0x${code.toString(16)} cut $cut", TruncatedBySource, result.entries.last().status)
                assertTrue(result.entries.all { it.range.fits(12 + cut) })
                assertTrue(result.entries.zipWithNext().all { (a, b) -> a.range.offset + a.range.capturedLength <= b.range.offset })
            }
            if (code != 0x107c) assertEquals(MalformedRecord, parse(code, body + 0.toByte()).entries.last().status)
        }
        val excess = ByteArray(13 + 255 * 19 + 2 * 12).apply { this[0] = 2; this[3] = -1; this[7] = 2 }
        val rows = parse(0x12a1, excess).entries
        assertEquals(CellularRecordParser.MAX_ENTRIES, rows.size)
        assertEquals(ResourceLimit, rows.last().status)
        assertEquals(CellularByteRange(25 + 254 * 19, 43, 43), rows.last().range)
    }

    @Test fun mixedArchivePreservesRawOnlySourcesAndStructuredFieldsWithoutFalseFrames() {
        val records = fixtures().entries.mapIndexed { index, (code, body) -> record(code, body, index + 1L) }
        val selection = CellularSubscriptionSelection.fromIds(records.map { catalog.byNumericId.getValue(it.numericSourceId!!).subscriptionId })!!
        val request = selection.resolveRequest()!!
        assertEquals((94..105).toList(), request.numericSourceIds)
        val repo = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
            override fun syncDirectory(directory: File) {}
        })
        val capture = "cell-full-00112233-4455-6677-8899-aabbccddeeff"
        repo.create(cellularRawManifestForV5(capture, 2, request, clock)).use { writer ->
            writer.capability(CellularV5Capability(request.subscriptions.map { CellularV5Subscription(it.numericSourceId, it.code, 1, 1001) }))
            for (r in records) writer.append(CellularV5LogRecord(r.recordId, r.receivedBoottimeNanos, r.code, r.flags,
                r.backend, r.source, r.numericSourceId!!, r.callbackBytes))
        }
        repo.recover(capture)
        val converted = CellularLteConversion(repo).convert(capture)
        assertEquals(converted, repo.read(capture))
        assertEquals(0L, converted.conversion.frameCount)
        assertEquals(7L, converted.conversion.structuredRecordCount)
        assertEquals(4L, converted.conversion.pduCount)
        val rows = repo.asset(capture, converted.conversionIndex!!.file).readLines().drop(1).map(::JSONObject)
        assertEquals(rawOnly, rows.filter { it.getJSONArray("subrecords").getJSONObject(0).getString("contentKind") == "raw_only" }
            .map { it.getInt("code") }.toSet())
        val paging = rows.first().getJSONArray("subrecords").getJSONObject(0)
        assertEquals("partial", paging.getJSONArray("pdus").getJSONObject(0).getString("completeness"))
        val ref = paging.getJSONObject("structuredRef")
        val fields = JSONObject(repo.asset(capture, ref.getString("file")).cellularStructuredReader().use { it.readLines() }[ref.getInt("row") - 1]).getJSONArray("fields")
        val values = (0 until fields.length()).map { fields.getJSONObject(it) }.associate { it.getString("name") to it.get("value") }
        assertEquals(264, values["captured_message_bits"])
        assertEquals("cdma.paging.1", values["message_key"])
        val stored = repo.page(capture)
        assertEquals(records.size, stored.size)
        records.zip(stored).forEach { (original, archived) -> assertArrayEquals(original.callbackBytes, archived.callbackBytes) }
    }

    private val rawOnly = setOf(0x12b6, 0x1004, 0x1005, 0x1006, 0x1008)
    private fun fixtures() = linkedMapOf(0x1007 to paging(), 0x107c to sector(), 0x106e to attempt(), 0x1071 to hex("e7"),
        0x1277 to rlp(), 0x118a to search(), 0x12a1 to pilotSets()).apply { rawOnly.forEach { put(it, hex("0401dead")) } }

    private fun paging() = ByteArray(34).apply {
        this[0] = 34; this[1] = 1
        pack(16 + 15, 15, 0x1234); pack(16 + 30, 16, 0xcbef); pack(16 + 66, 16, 0x8756)
        pack(16 + 105, 22, -14400); pack(16 + 127, 23, 28800); pack(16 + 194, 6, 43)
        this[33] = 0x7f
    }

    private fun sector() = ByteArray(40).apply {
        hex("01341282019a11000000000f01").copyInto(this)
        pack(104, 12, 0x310); pack(104 + 116, 24, 0x654321); pack(104 + 140, 8, 109)
        pack(104 + 148, 16, 0xa595); pack(104 + 164, 22, 14400); pack(104 + 186, 23, -28800)
    }

    private fun attempt() = hex("07ab2f2074ffffffff050000000b000000cd012143652506")
    private fun rlp() = hex("3d0402" + "912584ca91a2b3c4d5e6" + "62000204010203040506" + "4f5f")
    private fun search() = ByteArray(123).apply {
        hex("ffffffff").copyInto(this, 1); this[61] = 56; this[121] = 86; this[122] = 197.toByte()
    }
    private fun pilotSets() = hex("02040401024153010301042365" + "1200efbe341205379209ae3b1d459f8f58fa17" +
        "010018001900024911031212" + "030028002900036593debdad7856")

    private fun parse(code: Int, body: ByteArray) = CellularRecordParser().parse(record(code, body))
    private fun record(code: Int, body: ByteArray, id: Long = 1): FullLogRecord {
        val raw = ByteArray(12 + body.size).apply {
            this[0] = size.toByte(); this[1] = (size ushr 8).toByte()
            this[2] = code.toByte(); this[3] = (code ushr 8).toByte()
            body.copyInto(this, 12)
        }
        return FullLogRecord(id, clock.boottimeStartNanos + id, code, 0, 2, 0, raw, catalog.byCode.getValue(code).single().numericSourceId)
    }
    private fun hex(hex: String) = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun ByteArray.pack(offset: Int, width: Int, value: Int) {
        repeat(width) { index ->
            val bit = offset + index
            val mask = ((value ushr (width - 1 - index)) and 1) shl (7 - bit % 8)
            this[bit / 8] = (this[bit / 8].toInt() or mask).toByte()
        }
    }
    private fun CellularParsedEntry.value(name: String) = fields.singleOrNull { it.name == name }?.value
}
