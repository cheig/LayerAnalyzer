package com.example.layanalyzer.capture.cellular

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

class CellularNrAccessTest {
    @get:Rule val temporary = TemporaryFolder()
    private val catalog = CellularSubscriptionCatalog.bundled
    private val clock = LteFullFixtures.clock

    @Test fun measurementTracksLayersCellsAndLongAndShortBeamLayouts() {
        for ((major, minor, firstLayer, layerSize, beamSize) in listOf(
            intArrayOf(2, 7, 16, 32, 44), intArrayOf(2, 9, 20, 32, 44),
            intArrayOf(2, 10, 20, 32, 84), intArrayOf(3, 0, 20, 40, 84)
        )) {
            val body = measurement(major, minor, firstLayer, layerSize, beamSize)
            val rows = parse(0xB97F, body).entries
            assertEquals(listOf(12, 12 + firstLayer, 12 + firstLayer + layerSize, 12 + firstLayer + layerSize + 16,
                12 + firstLayer + layerSize + 16 + beamSize), rows.map { it.range.offset })
            assertEquals(listOf(firstLayer, layerSize, 16, beamSize, layerSize), rows.map { it.range.capturedLength })
            assertEquals(2, rows[0].value("layer_count"))
            assertEquals(630000L, rows[1].value("nr_arfcn"))
            assertEquals(337, rows[1].value("serving_pci"))
            assertEquals("serving_index_fallback", rows[1].value("cell_count_basis"))
            assertEquals(-95.5, rows[1].value("serving_rsrp_rx0"))
            assertEquals("dBm", rows[1].fields.single { it.name == "serving_rsrp_rx0" }.unit)
            assertNull(rows[1].value("serving_rsrp_rx1"))
            assertEquals("not_available", rows[1].value("serving_rx_beam0"))
            assertEquals(if (major == 3) 5 else null, rows[1].value("carrier_id"))
            assertEquals(-12.25, rows[2].value("cell_rsrq"))
            assertEquals("dB", rows[2].fields.single { it.name == "cell_rsrq" }.unit)
            assertEquals(119, rows[3].value("pci"))
            assertEquals(12, rows[3].value("ssb_index"))
            assertEquals(-80.0, rows[3].value("nr2nr_filtered_rsrp"))
            assertEquals(1, rows[4].value("layer_index"))
            assertEquals(0, rows[4].value("cell_count"))
            val cut = parse(0xB97F, body.copyOf(firstLayer + layerSize + 16 + beamSize - 1))
            assertEquals("partially_parsed", cut.wireStatus)
            assertEquals(RawRecordStatus.TruncatedBySource, cut.entries.last().status)
            assertEquals(rows[3].range.offset, cut.entries.last().range.offset)
        }
    }

    @Test fun macStatisticsDistinguishCounterWidthsAndOnlyEstimateBlerWithSamples() {
        for ((minor, stride, newCount) in listOf(Triple(0, 92, 44), Triple(1, 96, 48))) {
            val tb = versioned(2, minor, 20 + 2 * stride).apply {
                this[9] = 0x73; this[15] = 2; fill(0xff.toByte(), 20, 28)
                le(20 + newCount, 0x80000010L, 4); le(20 + 88, 105, 2)
                le(20 + stride + newCount + 4, 25, 4)
            }
            val rows = parse(0xB881, tb).entries
            assertEquals("not_reported", rows[0].value("counter_interval"))
            assertEquals(7, rows[0].value("ml1_state_change"))
            assertEquals("18446744073709551615", rows[1].value("new_tx_tb_bytes"))
            assertEquals(0x80000010L, rows[1].value("new_tx_tb_count"))
            assertEquals(105, rows[1].value("pcmax_raw"))
            assertEquals(stride, rows[2].range.capturedLength)
            assertEquals(25L, rows[2].value("retx_tb_count"))
        }
        val pdsch = versioned(2, 2, 172).apply {
            this[15] = 2; le(28, 51, 4); le(32, 170, 4); le(40, 0xffffffffL, 4); le(44, 0xffffffffL, 4)
            le(60, 0x100000000L, 8)
        }
        val rows = parse(0xB888, pdsch).entries
        assertEquals(51L, rows[1].value("carrier_id"))
        assertEquals(170L, rows[1].value("slots_elapsed"))
        assertEquals(50.0, rows[1].value("bler_estimate"))
        assertEquals("4294967296", rows[1].value("crc_pass_tb_bytes"))
        assertNull(rows[2].value("bler_estimate"))
        assertTrue(rows.all { it.pdus.isEmpty() })
    }

    @Test fun sm8650MacLayoutsExposeStatisticsWithoutInventingPdus() {
        val tb = versioned(3, 1, 92).apply {
            this[7] = 1; le(12, 8900, 8); le(20, 160, 8); le(56, 100, 4); le(60, 4, 4)
        }
        val tbRow = parse(0xB881, tb).entries.single()
        assertEquals("8900", tbRow.value("new_tx_tb_bytes"))
        assertEquals(4L, tbRow.value("retx_tb_count"))

        val dl = versioned(3, 1, 164).apply {
            this[7] = 1
            putPdschCarrier(20, 0, 10, 2, 300, 90)
            putPdschCarrier(92, 1, 15, 0, 650, 0)
        }
        val dlRow = parse(0xB888, dl).entries.single()
        assertEquals(2L, dlRow.value("carrier_0_crc_fail_tb_count"))
        assertEquals("650", dlRow.value("carrier_1_crc_pass_tb_bytes"))
        assertEquals(RawRecordStatus.TruncatedBySource, parse(0xB888, dl.copyOf(163)).status)
        assertEquals(RawRecordStatus.UnsupportedVersion, parse(0xB888, dl.copyOf().apply { this[94] = 2 }).status)
        assertEquals(RawRecordStatus.UnsupportedVersion, parse(0xB888, dl.copyOf().apply { this[28] = 99 }).status)
        assertEquals(RawRecordStatus.UnsupportedVersion, parse(0xB881, tb + byteArrayOf(0)).status)

        val schedule = versioned(3, 26, 112).apply {
            this[7] = 2
            this[8] = 13; this[9] = 1; le(10, 614, 2); this[13] = 0x10
            this[52] = 14; this[53] = 1; le(54, 614, 2); this[57] = 0x08
        }
        val ul = parse(0xB883, schedule)
        assertEquals(RawRecordStatus.Converted, ul.status)
        assertEquals(614, ul.entries.single().value("report_1_sfn"))
        assertEquals(14, ul.entries.single().value("report_1_slot"))
        assertEquals(RawRecordStatus.UnsupportedVersion, parse(0xB883, schedule.copyOf().apply { this[57] = 0x40 }).status)
        assertTrue(listOf(tbRow, dlRow, ul.entries.single()).all { it.pdus.isEmpty() })
    }

    private fun ByteArray.putPdschCarrier(offset: Int, carrier: Int, pass: Int, fail: Int, passBytes: Int, failBytes: Int) {
        le(offset, (0x10000 or carrier).toLong(), 4)
        le(offset + 8, (pass + fail).toLong(), 4)
        le(offset + 12, pass.toLong(), 4); le(offset + 16, fail.toLong(), 4)
        le(offset + 32, passBytes.toLong(), 8); le(offset + 40, failBytes.toLong(), 8)
        le(offset + 48, (passBytes + failBytes).toLong(), 8)
    }

    @Test fun schedulingRespectsPerCarrierChannelOrderAndStopsOnUnknownBlocks() {
        val body = schedule()
        val rows = parse(0xB883, body).entries
        assertEquals(listOf(null, null, null, "pusch", "pucch", "pucch", "pucch", "prach", null), rows.map { it.channel })
        assertEquals(listOf(12, 28, 36, 40, 80, 84, 100, 116, 124), rows.map { it.range.offset })
        assertEquals(3, rows[3].value("carrier_id"))
        assertEquals(1, rows[3].value("numerology_raw"))
        assertEquals(600, rows[3].value("sfn"))
        assertEquals(0x4195, rows[3].value("rnti"))
        assertEquals(0x101, rows[3].value("rb_count"))
        assertEquals(2, rows[4].value("pucch_count"))
        assertEquals(7, rows[6].value("start_symbol"))
        assertEquals(0x15a, rows[7].value("prach_number"))
        assertEquals(1, rows[8].value("carrier_index"))
        val unknown = parse(0xB883, body.copyOf().apply { this[24] = (u8(this[24]) or 0x40).toByte() })
        assertEquals(listOf(RawRecordStatus.Converted, RawRecordStatus.Converted, RawRecordStatus.UnsupportedVersion),
            unknown.entries.map { it.status })
        assertEquals(36, unknown.entries.last().range.offset)
        val legacy = versioned(2, 8, 108).apply {
            this[15] = 1; this[20] = 1; le(24, 0x0384, 2); le(28, 17L shl 13, 4); le(32, 112, 2)
        }
        val old = parse(0xB883, legacy).entries.takeLast(3)
        assertEquals(listOf("pusch", "pucch", "srs"), old.map { it.channel })
        assertEquals(listOf(40, 20, 20), old.map { it.range.capturedLength })
        assertEquals(17, old[0].value("mcs"))
        assertEquals(112, old[0].value("rb_count"))
    }

    @Test fun rachAndPdcpNeverFabricateFullPackets() {
        val body = rach()
        val record = record(0xB889, body)
        val rows = CellularRecordParser().parse(record).entries
        assertEquals(0x14be, rows[0].value("c_rnti"))
        assertEquals(7, rows[0].value("reported_record_count"))
        assertNull(rows[0].direction)
        assertNull(rows[0].logRadioId)
        assertEquals("partial_pdu", rows[1].contentKind)
        val msg3 = rows[1].pdus.single()
        assertEquals(CellularByteRange(36, 12, 6), msg3.range)
        assertEquals(CellularUpperPdu.Direction.Uplink, rows[1].direction)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4, 5, 6), msg3.bytes(record))
        assertNull(msg3.frame(record))
        val shortMsg3 = parse(0xB889, body.copyOf().apply { this[23] = 2 }).entries.last().pdus.single()
        assertEquals(CellularCompleteness.Unknown, shortMsg3.completeness)
        assertEquals(CellularByteRange(36, 2, 2), shortMsg3.range)
        assertEquals(1, parse(0xB889, body.copyOf().apply { this[23] = 0 }).entries.size)
        val pdcp = parse(0xB861, pdcp()).entries
        assertEquals(listOf(20, 36), pdcp.map { it.range.offset })
        val row = pdcp[0]
        assertEquals("header_only", row.contentKind)
        assertEquals(9, row.value("rb_id"))
        assertEquals(18, row.value("sn_length"))
        assertEquals("DRB", row.value("rb_type"))
        assertEquals(0x81234567L, row.value("first_missing_count"))
        assertEquals("deadbe", row.value("pad_field_hex"))
        assertEquals(3, row.value("reported_pad_size"))
        assertEquals(CellularByteRange(36, 521, 0), row.pdus.single().range)
        assertTrue(pdcp.all { it.pdus.single().encapsulation == null })
    }

    @Test fun rlcGlobalAndBearerRecordsPreserveIndependentByteRanges() {
        val rows = parse(0xB84D, rlc()).entries
        assertEquals(listOf(12, 96, 196), rows.map { it.range.offset })
        assertEquals(7L, rows[0].value("fc_level1_inc_segments_dropped_3"))
        assertEquals(23, rows[0].value("reason_code"))
        assertEquals(2, rows[1].value("rb_mode_raw"))
        assertEquals(31L, rows[1].value("retx_pdu_count"))
        assertEquals(0xffffffffL, rows[2].value("rlc_data_bytes"))
        assertNull(rows[2].value("rb_id"))
    }

    @Test fun allTruncationPointsAndUnknownSuffixesRemainBounded() {
        val known = fixtures().filterKeys { it !in setOf(0xB825, 0xB826, 0xB88A) }
        for ((code, body) in known) {
            for (cut in body.indices) {
                val result = parse(code, body.copyOf(cut))
                assertEquals("$code at $cut", RawRecordStatus.TruncatedBySource, result.entries.last().status)
                assertTrue(result.entries.all { it.range.fits(cut + 12) })
            }
            assertEquals(RawRecordStatus.MalformedRecord, parse(code, body + 0.toByte()).entries.last().status)
            assertEquals(RawRecordStatus.UnsupportedVersion, parse(code, body.copyOf().apply { this[0] = -1 }).status)
        }
        val excess = versioned(2, 7, 16 + 32 + 16 + 255 * 44).apply { this[4] = 1; this[20] = 1; this[52] = -1 }
        val records = parse(0xB97F, excess)
        assertEquals(CellularRecordParser.MAX_ENTRIES, records.entries.size)
        assertEquals(RawRecordStatus.ResourceLimit, records.entries.last().status)
        assertEquals(excess.size + 12, records.entries.last().range.let { it.offset + it.capturedLength })
    }

    @Test fun mixedV5SelectionAndV4ArchiveKeepRawEntriesAndReopenStructuredOnly() {
        val records = fixtures().entries.mapIndexed { index, pair -> record(pair.key, pair.value, index + 1L) }
        val request = CellularSubscriptionSelection.fromIds(records.map { catalog.byNumericId.getValue(it.numericSourceId!!).subscriptionId })!!
            .resolveRequest()!!
        assertEquals((72..81).toList(), request.numericSourceIds)
        assertTrue(request.dependencySubscriptions.isEmpty())
        val repo = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
            override fun syncDirectory(directory: File) {}
        })
        val id = "cell-full-00112233-4455-6677-8899-aabbccddeeff"
        repo.create(cellularRawManifestForV5(id, 2, request, clock)).use { writer ->
            writer.capability(CellularV5Capability(request.subscriptions.map { CellularV5Subscription(it.numericSourceId, it.code, 1, 1001) }))
            for (r in records) writer.append(CellularV5LogRecord(r.recordId, r.receivedBoottimeNanos, r.code, r.flags,
                r.backend, r.source, r.numericSourceId!!, r.callbackBytes))
        }
        repo.recover(id)
        val converted = CellularLteConversion(repo).convert(id)
        assertEquals(converted, repo.read(id))
        assertEquals(0L, converted.conversion.frameCount)
        assertEquals(7L, converted.conversion.structuredRecordCount)
        assertEquals(3L, converted.conversion.pduCount)
        val rows = repo.asset(id, converted.conversionIndex!!.file).readLines().drop(1).map(::JSONObject)
        assertEquals(3, rows.count { it.getJSONArray("subrecords").getJSONObject(0).getString("contentKind") == "raw_only" })
        val pdcpIndex = rows[9].getJSONArray("subrecords").getJSONObject(0)
        val ref = pdcpIndex.getJSONObject("structuredRef")
        val fields = repo.asset(id, ref.getString("file")).cellularStructuredReader().use { it.readLines() }[ref.getInt("row") - 1]
        assertTrue(fields.contains("first_missing_count"))
        assertTrue(fields.contains("2166572391"))
        val stored = repo.page(id)
        assertEquals(records.size, stored.size)
        records.zip(stored).forEach { (original, archived) -> assertArrayEquals(original.callbackBytes, archived.callbackBytes) }
    }

    private fun fixtures() = linkedMapOf(0xB825 to byteArrayOf(1, 2), 0xB826 to byteArrayOf(3, 4),
        0xB97F to measurement(3, 0, 20, 40, 84), 0xB881 to versioned(2, 0, 112).apply { this[15] = 1 },
        0xB883 to schedule(), 0xB888 to versioned(2, 2, 100).apply { this[15] = 1 }, 0xB889 to rach(),
        0xB88A to byteArrayOf(1, 0, 2, 0), 0xB84D to rlc(), 0xB861 to pdcp())

    private fun measurement(major: Int, minor: Int, header: Int, layerSize: Int, beamSize: Int) =
        versioned(major, minor, header + 2 * layerSize + 16 + beamSize).apply {
            this[if (header == 16) 4 else 8] = 2
            le(header, 630000, 4)
            if (major == 3) this[header + 4] = 5
            this[header + if (major == 3) 5 else 4] = -1
            this[header + if (major == 3) 8 else 5] = 1
            le(header + 6, 337, 2); le(header + 12, 0x5040, 4)
            le(header + if (major == 3) 28 else 20, 65535, 2)
            val cell = header + layerSize
            le(cell, 119, 2); this[cell + 4] = 1
            le(cell + 12, 0x79e0, 4)
            val beam = cell + 16
            le(beam, 12, 2); le(beam + beamSize - 16, 0x5800, 4)
        }

    private fun schedule() = versioned(2, 11, 116).apply {
        this[15] = 1; this[16] = 5; this[17] = 0x31; le(18, 0x8258, 2); this[20] = 2
        le(24, 0x058b, 2); le(32, 0x101, 2); le(58, 0x4195, 2)
        this[68] = 2; this[89] = 0x27; le(108, 0x15a, 2); this[112] = 2
    }

    private fun rach() = versioned(2, 1, 30).apply {
        this[14] = 3; this[15] = 7; le(16, 0x14be, 2); this[18] = 6; this[19] = 2; this[23] = 12
        byteArrayOf(1, 2, 3, 4, 5, 6).copyInto(this, 24)
    }

    private fun rlc() = ByteArray(284).apply {
        this[0] = 4; this[4] = 2; this[5] = 23; le(70, 7, 4)
        this[85] = 2; le(102, 31, 4); le(278, 0xffffffffL, 4)
    }

    private fun pdcp() = ByteArray(40).apply {
        this[0] = 1; this[4] = 2; le(8, 9L or (2L shl 6) or (1L shl 9) or (2L shl 11) or (521L shl 13) or (3L shl 23), 4)
        this[12] = 7; le(14, 0xfab1, 2); le(17, 0x67452381L, 4); le(21, 0xbeaddeL, 3)
    }

    private fun versioned(major: Int, minor: Int, size: Int) = ByteArray(size).apply { this[0] = minor.toByte(); this[2] = major.toByte() }
    private fun record(code: Int, body: ByteArray, id: Long = 1): FullLogRecord {
        val raw = ByteArray(12 + body.size).apply {
            le(0, size.toLong(), 2); le(2, code.toLong(), 2); body.copyInto(this, 12)
        }
        return FullLogRecord(id, clock.boottimeStartNanos + id, code, 0, 2, 0, raw, catalog.byCode.getValue(code).single().numericSourceId)
    }
    private fun parse(code: Int, body: ByteArray) = CellularRecordParser().parse(record(code, body))
    private fun ByteArray.le(offset: Int, value: Long, count: Int) {
        repeat(count) { this[offset + it] = (value ushr (8 * it)).toByte() }
    }
    private fun u8(value: Byte) = value.toInt() and 255
    private fun CellularParsedEntry.value(name: String) = fields.singleOrNull { it.name == name }?.value
}
