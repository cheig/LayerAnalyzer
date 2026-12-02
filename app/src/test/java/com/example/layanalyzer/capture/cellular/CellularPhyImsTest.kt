package com.example.layanalyzer.capture.cellular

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

class CellularPhyImsTest {
    @get:Rule val temporary = TemporaryFolder()
    private val catalog = CellularSubscriptionCatalog.bundled
    private val clock = LteFullFixtures.clock
    private val rawOnly = listOf(0xb167, 0xb168, 0xb169, 0xb16a, 0x1831, 0x17f2)

    @Test fun servingAndNeighborMeasurementsKeepRawPowerAndUnits() {
        for (version in 4..5) {
            val serving = parse(0xb17f, serving(version)).entries.single()
            assertEquals(301, serving.value("pci"))
            assertEquals(if (version == 4) 6300L else 65590L, serving.value("earfcn"))
            assertEquals(1604, serving.value("rsrp_raw"))
            assertEquals(CellularField("rsrp", -79.75, "dBm"), serving.field("rsrp"))
            assertEquals(CellularField("avg_rsrp", -85.0, "dBm"), serving.field("avg_rsrp"))
            assertEquals(CellularField("rsrq", -10.0, "dB"), serving.field("rsrq"))
            assertEquals(CellularField("avg_rsrq", -14.0, "dB"), serving.field("avg_rsrq"))
            assertEquals(CellularField("rssi", -70.0, "dBm"), serving.field("rssi"))
            assertEquals(17, serving.value("s_qual_raw"))
            val rows = parse(0xb180, neighbors(version, 2)).entries
            assertEquals(listOf(12, if (version == 4) 20 else 24, if (version == 4) 52 else 56), rows.map { it.range.offset })
            assertEquals(listOf(null, 157, 158), rows.map { it.value("pci") })
            assertEquals(CellularField("rssi", -65.0, "dBm"), rows[1].field("rssi"))
            assertEquals(CellularField("rsrp", -75.0, "dBm"), rows[2].field("rsrp"))
            assertEquals(144, rows[2].value("ant0_sample_offset_raw"))
            assertNull(rows[2].field("frequency_offset_raw")!!.unit)
        }
        val zero = parse(0xb180, neighbors(5, 0)).entries.single()
        assertEquals(0, zero.value("cell_count"))
        val limited = parse(0xb180, neighbors(5, 260)).entries
        assertEquals(CellularRecordParser.MAX_ENTRIES, limited.size)
        assertEquals(ResourceLimit, limited.last().status)
        assertEquals(CellularByteRange(8152, 192, 192), limited.last().range)
    }

    @Test fun servingResponseUsesSubpacketBoundariesAndTheV36LowBitLayout() {
        val unknown = byteArrayOf(0x19, 60, 7, 0, 1, 2, 3)
        val rows = parse(0xb193, byteArrayOf(1, 4, 0, 0) + unknown + response() + response(48) + response(50)).entries
        assertEquals(listOf(16, 23, 35, 163, 179, 319, 335), rows.map { it.range.offset })
        assertEquals(UnsupportedVersion, rows[0].status)
        assertEquals(rows[2].fields.toString(), 36, rows[2].value("subpacket_version"))
        assertEquals(301, rows[2].value("pci"))
        assertEquals(3, rows[2].value("serving_cell_index"))
        assertEquals(true, rows[2].value("is_serving_cell"))
        assertEquals(733, rows[2].value("sfn"))
        assertEquals(9, rows[2].value("subframe"))
        assertEquals(CellularField("rsrp_rx0", -80.0, "dBm"), rows[2].field("rsrp_rx0"))
        assertEquals(CellularField("rsrp_rx1", -90.0, "dBm"), rows[2].field("rsrp_rx1"))
        assertEquals(CellularField("rsrp", -75.0, "dBm"), rows[2].field("rsrp"))
        assertEquals(CellularField("rsrq_rx0", -10.0, "dB"), rows[2].field("rsrq_rx0"))
        assertEquals(CellularField("rsrq_rx1", -15.0, "dB"), rows[2].field("rsrq_rx1"))
        assertEquals(0xfedcba98L, rows[2].value("rsrq_word_raw"))
        for (row in listOf(rows[4], rows[6])) {
            assertEquals(UnsupportedVersion, row.status)
            assertNull(row.field("rsrp"))
            assertEquals(0x172d, row.value("cell_identity_word_raw"))
        }
        val badCount = response().apply { this[8] = 2 }
        val partial = parse(0xb193, byteArrayOf(1, 2, 0, 0) + badCount + response()).entries
        assertEquals(listOf(Converted, Converted, TruncatedBySource, Converted, Converted), partial.map { it.status })
        assertEquals(156, partial[2].range.offset)
        assertEquals(0, partial[2].range.capturedLength)
    }

    @Test fun cellInfoPreservesTheMibWordAndUnsignedClockWithoutProducingFrames() {
        for (v in 1..3) {
            val parsed = parse(0xb197, cellInfo(v)).entries.single()
            assertEquals("configuration", parsed.contentKind)
            assertEquals(406, parsed.value("pci"))
            assertEquals(6300L, parsed.value("earfcn"))
            assertEquals(CellularField("dl_bandwidth", 1.4, "MHz"), parsed.field("dl_bandwidth"))
            assertEquals(-197, parsed.value("frequency_offset_raw"))
            assertEquals("18446744073709551615", parsed.value("reference_time_raw"))
            assertEquals(0xdeadbeefL, parsed.value("mib_word_raw"))
            assertTrue(parsed.pdus.isEmpty())
        }
    }

    @Test fun imsEventsCheckEveryTextBoundaryAndDoNotInventEnumsOrDelayUnits() {
        val setup = parse(0x1830, setup()).entries.single()
        assertEquals("state_event", setup.contentKind)
        assertNull(setup.direction)
        assertEquals(2, setup.value("call_direction_raw"))
        assertEquals(0xff00aa77L, setup.value("call_type_raw"))
        assertEquals("call@example.test", setup.value("call_id"))
        assertEquals("sip:b@example.test", setup.value("destination_uri"))
        assertEquals(503, setup.value("result_code"))
        assertEquals(CellularField("setup_delay_raw", 0xffffffffL), setup.field("setup_delay_raw"))
        val registration = parse(0x1832, registration()).entries.single()
        assertEquals("ims.registration", registration.messageKey)
        assertEquals("sip:a@example.test", registration.value("to"))
        assertEquals(254, registration.value("registration_type_raw"))
        assertEquals(200, registration.value("result_code"))
        val invalidUtf8 = parse(0x1832, byteArrayOf(1, 1, 1, 0xff.toByte(), 0, 0, 0, 0)).entries.single()
        assertEquals("ff", invalidUtf8.value("call_id_hex"))
        assertNull(invalidUtf8.value("call_id"))
        assertEquals(MalformedRecord, parse(0x1830, setup() + 0.toByte()).status)
        assertEquals(UnsupportedVersion, parse(0x1830, setup().apply { this[0] = 4 }).status)
        assertEquals(NoParser, parse(0x1831, byteArrayOf(4)).status)
        assertEquals(UnsupportedVersion, parse(0x1832, byteArrayOf(9)).status)
        for ((code, body) in mapOf(0x1830 to setup(), 0x1832 to registration(), 0xb17f to serving(5),
            0xb180 to neighbors(4, 2), 0xb193 to (byteArrayOf(1, 1, 0, 0) + response()), 0xb197 to cellInfo(3))) {
            for (cut in body.indices) {
                val result = parse(code, body.copyOf(cut))
                assertEquals("code=$code cut=$cut", TruncatedBySource, result.entries.last().status)
                assertTrue(result.entries.all { it.range.fits(12 + cut) })
            }
        }
    }

    @Test fun associationsRequireEvidenceAndDoNotCrossKnownRadiosOrSessions() {
        val parser = CellularRecordParser()
        fun observe(code: Int, body: ByteArray, id: Long, radio: Int = 0, delay: Long = id) =
            parser.parse(record(code, body, id, radio, delay)).entries.single().relatedRecordIds
        assertEquals(emptyList<Long>(), observe(0x156e, sip(), 1))
        assertEquals(listOf(1L), observe(0x1830, setup(), 2))
        assertEquals(emptyList<Long>(), observe(0x1832, registration(), 3, radio = 2))
        assertEquals(listOf(2L), observe(0x156e, sip("i: call@example.test"), 4))
        assertEquals(emptyList<Long>(), observe(0x156e, sip("i: CALL@example.test"), 5))
        assertEquals(emptyList<Long>(), observe(0x156e, sip("i: call@example.test\r\nCall-ID: call@example.test"), 6))
        assertEquals(emptyList<Long>(), observe(0x1830, setup(), 7, delay = 121_000_000_000L))
        parser.finish()
        assertEquals(emptyList<Long>(), observe(0x1830, setup(), 1))
        assertEquals(emptyList<Long>(), observe(0xb0c0, rrc(), 2, radio = 1))
        assertEquals(emptyList<Long>(), observe(0xb17f, serving(4), 3))
        assertEquals(emptyList<Long>(), observe(0xb17f, serving(4), 4, radio = 2))
        assertEquals(emptyList<Long>(), observe(0xb17f, serving(5), 5, radio = 1))
        assertEquals(listOf(2L), observe(0xb17f, serving(4), 6, radio = 1))
        assertEquals(listOf(6L), observe(0xb0c0, rrc(), 7, radio = 1))
        assertEquals(emptyList<Long>(), observe(0xb17f, serving(4), 8, radio = 1, delay = 6_000_000_000L))
    }

    @Test fun mixedArchiveHasExactStructuredFieldsReferencesAndUnmodifiedPduAndRawBytes() {
        val bodies = listOf(0x156e to sip(), 0x1830 to setup(), 0x1832 to registration(),
            0xb0c0 to rrc(), 0xb17f to serving(4), 0xb180 to neighbors(5, 2),
            0xb193 to (byteArrayOf(1, 1, 0, 0) + response()), 0xb197 to cellInfo(1)) + rawOnly.map { it to byteArrayOf(1, 2, 3) }
        val records = bodies.mapIndexed { i, (code, body) -> record(code, body, i + 1L, radio = 1) }
        val request = CellularSubscriptionSelection.fromIds(records.map { catalog.byNumericId.getValue(it.numericSourceId!!).subscriptionId })!!
            .resolveRequest()!!
        assertEquals(listOf(1, 6) + (62..69).toList() + (90..93).toList(), request.numericSourceIds)
        val repo = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
            override fun syncDirectory(directory: File) {}
        })
        val id = "cell-full-00112233-4455-6677-8899-aabbccddeeff"
        repo.create(cellularRawManifestForV5(id, 2, request, clock)).use { writer ->
            writer.capability(CellularV5Capability(request.subscriptions.map { CellularV5Subscription(it.numericSourceId, it.code, 1, 1001) }))
            records.forEach { r -> writer.append(CellularV5LogRecord(r.recordId, r.receivedBoottimeNanos, r.code, 0, r.backend,
                r.source, r.numericSourceId!!, r.callbackBytes)) }
        }
        val original = repo.recover(id)
        val converted = CellularLteConversion(repo).convert(id)
        assertEquals(converted, repo.read(id))
        assertEquals(2L, converted.conversion.frameCount)
        assertEquals(2L, converted.conversion.pduCount)
        assertEquals(8L, converted.conversion.structuredRecordCount)
        assertEquals(original.rawSegments, converted.rawSegments)
        val statuses = repo.recordStatuses(id, records.map { it.recordId }.toSet())
        assertEquals(Converted to listOf(1L), statuses.getValue(1L))
        assertEquals(Converted to listOf(2L), statuses.getValue(4L))
        assertEquals(Converted to emptyList<Long>(), statuses.getValue(5L))
        assertEquals(NoParser to emptyList<Long>(), statuses.getValue(14L))
        val statsCoverage = repo.coverage(id).sources.single { it.source.code == 0x17f2 }
        assertEquals(mapOf(NoParser.wire to 1L), statsCoverage.recordStatuses)
        assertEquals(mapOf(NoParser to 1L), statsCoverage.contentStatuses?.get("raw_only"))
        assertEquals(14, repo.page(id).size)
        records.zip(repo.page(id)).forEach { (expected, actual) -> assertArrayEquals(expected.callbackBytes, actual.callbackBytes) }
        val rows = repo.asset(id, converted.conversionIndex!!.file).readLines().drop(1).map(::JSONObject)
        val structured = repo.asset(id, converted.structuredArtifacts.single().file).cellularStructuredReader().use { it.readLines() }.map(::JSONObject)
        fun row(code: Int, i: Int = 0) = rows.single { it.getInt("code") == code }.getJSONArray("subrecords").getJSONObject(i)
        fun fieldFor(subrecord: JSONObject, name: String): JSONObject {
            val fields = structured[subrecord.getJSONObject("structuredRef").getInt("row") - 1].getJSONArray("fields")
            return (0 until fields.length()).map { fields.getJSONObject(it) }.single { it.getString("name") == name }
        }
        assertEquals("[1,2]", row(0x1830).getJSONArray("recordRefs").toString())
        assertEquals("[4,5]", row(0xb17f).getJSONArray("recordRefs").toString())
        assertEquals("[4,7]", row(0xb193, 1).getJSONArray("recordRefs").toString())
        assertEquals("[4]", row(0xb0c0).getJSONArray("pdus").getJSONObject(0).getJSONArray("recordRefs").toString())
        val power = fieldFor(row(0xb17f), "rsrp")
        assertEquals(-79.75, power.getDouble("value"), 0.0)
        assertEquals("dBm", power.getString("unit"))
        val received = fieldFor(row(0xb17f), "received_boottime")
        assertEquals(records[4].receivedBoottimeNanos, received.getLong("value"))
        assertEquals("ns", received.getString("unit"))
        assertEquals(0xffffffffL, fieldFor(row(0x1830), "setup_delay_raw").getLong("value"))
        assertTrue(fieldFor(row(0x1830), "setup_delay_raw").isNull("unit"))
        assertTrue(rawOnly.all { row(it).getString("contentKind") == "raw_only" &&
            row(it).getString("status") == UnsupportedVersion.wire && row(it).isNull("structuredRef") })
        val sipResult = CellularRecordParser().parse(records.first()).singleEncapsulatedPdu()!!
        assertArrayEquals(sip().copyOfRange(17, sip().lastIndex), sipResult.bytes(records.first()))
    }

    private fun CellularParsedEntry.field(name: String) = fields.singleOrNull { it.name == name }
    private fun CellularParsedEntry.value(name: String) = field(name)?.value
    private fun parse(code: Int, body: ByteArray) = CellularRecordParser().parse(record(code, body, 1))
    private fun record(code: Int, body: ByteArray, id: Long, radio: Int = 0, delay: Long = id): FullLogRecord {
        val raw = ByteArray(12 + body.size).apply { put(0, size, 2); put(2, code, 2); body.copyInto(this, 12) }
        return FullLogRecord(id, clock.boottimeStartNanos + delay, code, 0, 2, radio, raw, catalog.byCode.getValue(code).single().numericSourceId)
    }
    private fun ByteArray.put(at: Int, value: Int, width: Int) {
        repeat(width) { this[at + it] = (value ushr (8 * it)).toByte() }
    }
    private fun serving(v: Int) = ByteArray(if (v == 4) 36 else 40).apply {
        this[0] = v.toByte(); this[1] = 1
        put(4, if (v == 4) 6300 else 65590, if (v == 4) 2 else 4)
        put(if (v == 4) 6 else 8, (301 shl 7) or 77, 2)
        val m = size - 28
        put(m, 1604, 4); put(m + 4, 1520, 4); put(m + 8, (320 shl 22) or (256 shl 2), 4)
        put(m + 12, 640 shl 11, 4); put(m + 24, 17 shl 18, 4)
    }
    private fun neighbors(v: Int, count: Int): ByteArray {
        val head = if (v == 4) 8 else 12
        return ByteArray(head + count * 32).apply {
            this[0] = v.toByte(); this[1] = 1
            put(4, 6300, if (v == 4) 2 else 4)
            put(if (v == 4) 6 else 8, (count shl 6) or 25, if (v == 4) 2 else 4)
            repeat(count) { index ->
                val at = head + index * 32
                put(at, ((157 + index) shl 23) or (720 shl 12) or 1680, 4)
                put(at + 4, 1504 shl 12, 4); put(at + 8, 288 shl 12, 4); put(at + 12, 320, 4)
                put(at + 20, (144 shl 11) or 34, 4)
            }
        }
    }
    private fun response(v: Int = 36): ByteArray {
        val start = if (v == 36) 12 else 16
        return ByteArray(start + if (v == 36) 128 else 140).apply {
            this[0] = 0x19; this[1] = v.toByte(); put(2, size, 2)
            put(4, 6300, 4); put(8, 1, 2); put(10, 7, 2)
            put(start, 301 or (3 shl 9) or 0x1000, 2); put(start + 4, 733 or (9 shl 10), 2)
            put(start + 16, 1600 shl 10, 4); put(start + 20, 1440 shl 12, 4); put(start + 32, 1680, 4)
            put(start + 36, 320 or (240 shl 20), 4); put(start + 44, 0xfedcba98.toInt(), 4)
        }
    }
    private fun cellInfo(v: Int) = ByteArray(if (v == 1) 32 else 36).apply {
        this[0] = v.toByte(); this[1] = 6
        put(2, 643, 2); put(4, 6300, if (v == 1) 2 else 4)
        put(if (v == 1) 6 else 8, (406 shl 7) or 0x55, 2)
        fill(-1, size - 16, size - 8)
        put(size - 8, 0xdeadbeef.toInt(), 4); put(size - 4, -197, 2); put(size - 2, 2, 2)
    }
    private fun text(s: String) = s.encodeToByteArray().let { byteArrayOf(it.size.toByte()) + it }
    private fun setup() = byteArrayOf(2) + text("123\u0000") + byteArrayOf(2) + text("call@example.test\u0000") +
        byteArrayOf(0x77, 0xaa.toByte(), 0, 0xff.toByte()) + text("sip:a@example.test") + text("sip:b@example.test") +
        byteArrayOf(0xf7.toByte(), 1, -1, -1, -1, -1, 9)
    private fun registration() = byteArrayOf(1, 0xfe.toByte()) + text("call@example.test") + text("sip:reg.example.test") +
        text("sip:a@example.test") + byteArrayOf(0xc8.toByte(), 0)
    private fun sip(header: String = "Call-ID: call@example.test"): ByteArray {
        val message = "REGISTER sip:reg.example.test SIP/2.0\r\n$header\r\nContent-Length: 0\r\n\r\n\u0000".encodeToByteArray()
        return ByteArray(17).apply { this[0] = 1; this[3] = 1; put(4, message.size, 2); put(6, message.size, 2) } + message
    }
    private fun rrc() = ByteArray(16).apply {
        this[0] = 4; put(4, 301, 2); put(6, 6300, 2); this[10] = 1; put(11, 3, 2)
    }
}
