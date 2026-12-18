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
import java.nio.ByteBuffer
import java.nio.ByteOrder

class CellularRecordParserTest {
    @get:Rule val temporary = TemporaryFolder()
    private val catalog = CellularSubscriptionCatalog.bundled
    private val lte = catalog.byCode.getValue(0xb0c0).single()
    private val stats = catalog.byNumericId.getValue(76) // NR MAC schedule, still raw-only.
    private val clock = LteFullFixtures.clock
    private val id = "cell-full-00112233-4455-6677-8899-aabbccddeeff"

    private val nasSamples = CellularS15Fixture.samples.filter {
        it.code in setOf(0xb0e2, 0xb0e3, 0xb0ec, 0xb0ed, 0xb800, 0xb801, 0xb80a, 0xb80b)
    }

    private fun nasArchive(): CellularRawRepository {
        val samples = nasSamples
        assertEquals(8, samples.map { it.code }.distinct().size)
        val sources = samples.map { catalog.byCode.getValue(it.code).single() }
        fun record(sample: CellularS15Fixture.Sample, id: Long): FullLogRecord {
            val r = sample.record(id)
            return FullLogRecord(id, r.receivedBoottimeNanos, r.code, 0, 2, r.source, r.callbackBytes, r.numericSourceId)
        }
        val valid = samples.mapIndexed { i, sample -> record(sample, i + 1L) }
        val unknown = samples.mapIndexed { i, sample ->
            record(sample, i + 9L).also { it.callbackBytes[12] = 0x7f }
        }
        return archive(sources, valid + unknown)
    }

    @Test fun nasMatrixPreservesBytesAndRejectsUnknownLayoutsAfterReopen() {
        val repo = nasArchive()
        val converted = CellularLteConversion(repo).convert(id)
        val saved = repo.page(id)
        val frames = packets(repo, repo.read(id))
        assertEquals(16, saved.size)
        assertEquals(8, frames.size)
        assertEquals(8L, converted.undecodedRecords)
        val parser = CellularRecordParser(converted.subscriptionSnapshot)
        val parsed = saved.map(parser::parse)
        nasSamples.forEachIndexed { i, sample ->
            val pdu = CellularUpperPdu.parse(parsed[i]) as CellularUpperPdu.Result.Pdu
            assertEquals(sample.direction, pdu.direction)
            assertEquals(sample.dissector, pdu.dissector)
            val fields = parsed[i].entries.single().fields.associate { it.name to it.value }
            assertEquals(sample.key!!.split('.')[2], fields["nas_message_family"])
            assertEquals(sample.key.substringAfterLast('.').toInt(16), fields["nas_message_type"])
            assertArrayEquals(sample.pdu, pdu.bytes)
            assertArrayEquals(CellularUpperPdu.frame(pdu), frames[i])
            val unknown = parsed[i + 8]
            assertEquals(RawRecordStatus.UnsupportedVersion, unknown.status)
            assertNull(unknown.singleEncapsulatedPdu())
            val raw = sample.record(i + 1L).callbackBytes.apply { this[12] = 0x7f }
            assertArrayEquals(raw, unknown.entries.single().range.read(saved[i + 8].callbackBytes))
        }
    }

    @org.junit.experimental.categories.Category(OptionalExternalCellularTest::class)
    @Test fun desktopChecksAllEightSyntheticNasFrames() {
        val tshark = System.getenv("CELLULAR_TSHARK")
        org.junit.Assume.assumeNotNull(tshark)
        val repo = nasArchive()
        val converted = CellularLteConversion(repo).convert(id)
        val file = repo.asset(id, converted.decodedArtifacts.single().segments.single().file)
        val conditions = listOf("nas-eps.nas_msg_esm_type == 0xd9", "nas-eps.nas_msg_emm_type == 0x60",
            "nas-5gs.sm.message_type == 0xd3", "nas-5gs.mm.message_type == 0x43")
        val filter = nasSamples.mapIndexed { i, sample ->
            "(frame.number == " + (i + 1) + " && !_ws.malformed && " +
                "exported_pdu.p2p_dir == " + sample.direction!!.p2p + " && " + conditions[i / 2] + ")"
        }.joinToString(" || ")
        val output = temporary.newFile()
        val errors = temporary.newFile()
        val proc = ProcessBuilder(tshark, "-n", "-r", file.path, "-Y", filter, "-T", "fields", "-e", "frame.number",
            "-e", "exported_pdu.exported_pdu").redirectOutput(output).redirectError(errors).start()
        try {
            assertTrue(proc.waitFor(30, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals(errors.readText(), 0, proc.exitValue())
            assertEquals(nasSamples.mapIndexed { i, sample ->
                (i + 1).toString() + "	" + sample.pdu!!.joinToString("") { "%02x".format(it) }
            }, output.readLines())
        } finally { proc.destroyForcibly() }
    }

    @Test fun existingLiveProjectionAndV4OfflineShareExactPduBytesAndDirection() {
        val records = CellularReadableFixtures.samples.mapIndexed { i, sample -> CellularReadableFixtures.record(i + 1L, sample) }
        val sources = records.map { catalog.byCode.getValue(it.code).single() }
        val repo = archive(sources, records)
        val result = CellularLteConversion(repo).convert(id)
        val index = index(repo, result)
        val frames = packets(repo, result)
        assertEquals(RAW_INDEX_V2, result.conversionIndex!!.format)
        assertEquals(records.size.toLong(), result.conversion.frameCount)
        assertEquals(records.size.toLong(), result.conversion.convertedRecords)
        val offline = CellularRecordParser(result.subscriptionSnapshot)
        val saved = repo.page(id)
        CellularReadableFixtures.samples.forEachIndexed { i, sample ->
            val live = CellularUpperPdu.parse(records[i]) as CellularUpperPdu.Result.Pdu
            val parsed = offline.parse(saved[i])
            val entry = parsed.entries.single()
            assertEquals(sample.dissector, live.dissector)
            assertEquals(live.direction, entry.direction)
            assertEquals(CellularCompleteness.Complete, entry.completeness)
            assertEquals(CellularRecordParser().parse(records[i]).entries, parsed.entries)
            assertArrayEquals(sample.pdu, entry.range.read(saved[i].callbackBytes))
            assertArrayEquals(sample.pdu, live.bytes)
            assertArrayEquals(CellularUpperPdu.frame(live), frames[i])
            assertEquals(entry.range.offset, index[i].getJSONArray("subrecords").getJSONObject(0).getInt("byteOffset"))
        }
    }

    @Test fun v4ConversionKeepsMixedEntriesAndSeparatesRecordPduStructuredAndFrameCounts() {
        val snapshot = RawSubscriptionSnapshot.from(lte, true)
        val parserFactory: (CellularRawManifest) -> CellularRecordParser = { manifest ->
            CellularRecordParser(manifest.subscriptionSnapshot, mapOf(snapshot.parserId to CellularRecordAdapter { input, emit ->
                assertEquals(30L, input.version(12, 1))
                val range = CellularByteRange(13, 3, 3)
                val plan = CellularEncapsulation("lte-rrc.bcch.bch")
                emit(CellularParsedEntry(range, "complete_pdu", RawRecordStatus.Converted, CellularCompleteness.Complete,
                    fields = listOf(CellularField("count", 3)), pdus = listOf(
                        CellularParsedPdu(CellularByteRange(13, 1, 1), CellularCompleteness.Complete, plan),
                        CellularParsedPdu(CellularByteRange(14, 1, 1), CellularCompleteness.Complete, plan),
                        CellularParsedPdu(CellularByteRange(15, 1, 1), CellularCompleteness.Protected, plan))))
                val tail = CellularByteRange(16, 64, input.record.callbackBytes.size - 16)
                emit(CellularParsedEntry(tail, "partial_pdu", RawRecordStatus.TruncatedBySource, CellularCompleteness.Partial,
                    pdus = listOf(CellularParsedPdu(tail, CellularCompleteness.Partial))))
            }))
        }
        val repo = archive(listOf(lte, stats), listOf(
            LteFullFixtures.record(1, time = clock.boottimeStartNanos + 1), callback(3, stats, 7)))
        val original = repo.read(id)
        val converter = CellularLteConversion(repo, createParser = parserFactory)
        val result = converter.convert(id)
        assertEquals(original.rawSegments, result.rawSegments)
        assertEquals(RawConversion("complete", CellularRecordParser.VERSION, 2, 2, 0, 4, 2, 3, 1), result.conversion)
        val (mixed, unsupported) = index(repo, result)
        assertEquals("partially_parsed", mixed.getString("status"))
        val entries = mixed.getJSONArray("subrecords")
        assertEquals("truncated_by_source", entries.getJSONObject(1).getString("status"))
        val pdus = entries.getJSONObject(0).getJSONArray("pdus")
        assertEquals("1:0:1", pdus.getJSONObject(1).getString("pduId"))
        assertEquals(0, pdus.getJSONObject(2).getJSONArray("frames").length())
        assertEquals("raw_only", unsupported.getJSONArray("subrecords").getJSONObject(0).getString("contentKind"))
        assertEquals(1, JSONObject(repo.asset(id, result.structuredArtifacts.single().file).cellularStructuredReader().use { it.readText() }).getInt("schemaVersion"))
        assertEquals(RawRecordStatus.TruncatedBySource to listOf(1L, 2L), repo.recordStatuses(id, setOf(1L)).getValue(1L))
        assertEquals(1L, repo.coverage(id).sources.single { it.source.code == lte.code }.recordStatuses!!["partially_parsed"])

        var calls = 0
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
            converter.convert(id) { ++calls >= 5 }
        }.reason)
        assertEquals(result, repo.read(id))
        assertTrue(repo.directory(id).listFiles()!!.none { it.name.endsWith(".partial") })
    }

    @Test fun capsSubrecordsAndPdusWithoutLosingTheUnparsedRange() {
        val raw = callback(1, lte, 1, size = 320)
        val snapshot = RawSubscriptionSnapshot.from(lte, true)
        val one = CellularRecordParser(listOf(snapshot), mapOf(snapshot.parserId to CellularRecordAdapter { _, emit ->
            for (i in 12 until raw.callbackBytes.size) {
                val range = CellularByteRange(i, 1, 1)
                if (!emit(CellularParsedEntry(range, "complete_pdu", RawRecordStatus.Converted))) break
            }
        })).parse(raw)
        assertEquals(CellularRecordParser.MAX_ENTRIES, one.entries.size)
        assertEquals("partially_parsed", one.wireStatus)
        assertEquals(CellularByteRange(267, 53, 53), one.entries.last().range)
        assertEquals(RawRecordStatus.ResourceLimit, one.entries.last().status)

        val two = CellularRecordParser(listOf(snapshot), mapOf(snapshot.parserId to CellularRecordAdapter { _, emit ->
            val range = CellularByteRange(12, 1, 1)
            emit(CellularParsedEntry(range, "complete_pdu", RawRecordStatus.Converted, pdus = List(257) {
                CellularParsedPdu(range, CellularCompleteness.Complete)
            }))
        })).parse(raw)
        assertEquals(RawRecordStatus.ResourceLimit, two.status)
        assertEquals(CellularByteRange(12, 308, 308), two.entries.single().range)
    }

    @Test fun truncatedRrcKeepsCapturedBytesWithoutCreatingAReadableFrame() {
        val record = LteFullFixtures.record(pdu = byteArrayOf(1, 2), declaredLength = 5)
        val repo = archive(listOf(lte), listOf(record))
        val result = CellularLteConversion(repo).convert(id)
        assertTrue(result.decodedArtifacts.isEmpty())
        assertEquals(1L, result.conversion.pduCount)
        assertEquals(0L, result.conversion.frameCount)
        val subrecord = index(repo, result).single().getJSONArray("subrecords").getJSONObject(0)
        assertEquals("truncated_by_source", subrecord.getString("status"))
        val pdu = subrecord.getJSONArray("pdus").getJSONObject(0)
        assertEquals("partial", pdu.getString("completeness"))
        assertEquals(36, pdu.getInt("byteOffset"))
        assertEquals(5, pdu.getInt("declaredLength"))
        assertEquals(2, pdu.getInt("capturedLength"))
        assertEquals(0, pdu.getJSONArray("frames").length())
        assertArrayEquals(byteArrayOf(1, 2), CellularRecordParser().parse(record).entries.single().pdus.single().bytes(record))
    }

    @Test fun reassemblyIsOrderedBoundedAndIsolatedByVerifiedRadioAndConfigurationGeneration() {
        val context = CellularParserContext(maxAssemblies = 1, maxBytes = 2, timeoutNanos = 5)
        val scope = CellularContextKey(2, 3, "lte", 0, 4)
        val key = CellularAssemblyKey(scope, lte.numericSourceId, "rrc", "dl.dcch", CellularUpperPdu.Direction.Downlink, 42, 1)
        val range = CellularByteRange(12, 1, 1)
        fun advance(id: Long, radio: Int = 3, value: Int = id.toInt(), time: Long = id) {
            val record = callback(id, lte, radio).also { it.callbackBytes[12] = value.toByte() }
            context.advance(FullLogRecord(id, clock.boottimeStartNanos + time, record.code, record.flags,
                record.backend, record.source, record.callbackBytes, record.numericSourceId))
        }
        advance(1)
        val config = context.configure(scope, listOf(CellularField("sn", 12)))!!
        assertNull(context.configuration(scope))
        advance(2, value = 20)
        assertEquals(config, context.configuration(scope))
        val part = context.fragment(key, 1, 2, 2, range) as CellularFragmentResult.Pending
        advance(3, radio = 9)
        assertNull(context.configuration(scope))
        assertEquals("missing_context", (context.fragment(key, 0, 2, 2, range) as CellularFragmentResult.Rejected).reason)
        advance(4, value = 20)
        assertTrue((context.fragment(key, 1, 2, 2, range) as CellularFragmentResult.Pending).duplicate)
        advance(5, value = 10)
        assertEquals(RawRecordStatus.ResourceLimit, (context.fragment(key.copy(messageId = 43), 0, 2, 2, range)
            as CellularFragmentResult.Rejected).status)
        val pdu = (context.fragment(key, 0, 2, 2, range) as CellularFragmentResult.Complete).pdu
        assertEquals(part.id, pdu.id)
        assertEquals(listOf(2L, 5L), pdu.recordRefs)
        assertArrayEquals(byteArrayOf(10, 20), pdu.bytes)
        advance(6)
        context.fragment(key, 0, 2, 2, range)
        advance(7)
        assertEquals(RawRecordStatus.ReassemblyConflict,
            (context.fragment(key, 0, 2, 2, range) as CellularFragmentResult.Rejected).status)
        assertEquals("conflicting_fragment", context.drainUnfinished().single().reason)
        advance(8)
        context.fragment(key, 0, 2, 2, range)
        advance(9, time = 13)
        assertEquals("timeout", context.drainUnfinished().single().reason)
        context.fragment(key, 0, 2, 2, range)
        assertEquals(2L, context.configure(scope, emptyList())!!.generation)
        assertEquals("configuration_invalidated", context.drainUnfinished().single().reason)
        advance(10, time = 14)
        context.fragment(key.copy(configurationGeneration = 2), 0, 2, 2, range)
        assertEquals("session_end", context.finish().single().reason)
    }

    @Test fun savedRecordGapInvalidatesConfigurationAndEndsIncompleteAssembly() {
        val context = CellularParserContext()
        val scope = CellularContextKey(2, 3, "lte", 0, 4)
        context.advance(callback(1, lte, 3))
        val config = context.configure(scope, emptyList())!!
        val key = CellularAssemblyKey(scope, lte.numericSourceId, "rrc", "dl.dcch",
            CellularUpperPdu.Direction.Downlink, 42, config.generation)
        context.advance(callback(2, lte, 3))
        context.fragment(key, 0, 2, 2, CellularByteRange(12, 1, 1)) as CellularFragmentResult.Pending
        context.advance(callback(4, lte, 3))
        assertNull(context.configuration(scope))
        assertEquals("record_gap", context.drainUnfinished().single().reason)
        assertEquals("missing_context", (context.fragment(key, 1, 2, 2, CellularByteRange(12, 1, 1))
            as CellularFragmentResult.Rejected).reason)
        assertTrue(context.configure(scope, emptyList())!!.generation > config.generation)
    }

    private fun callback(id: Long, source: CellularSubscriptionDefinition, radio: Int, size: Int = 40): FullLogRecord {
        val bytes = ByteArray(size)
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putShort(size.toShort()).putShort(source.code.toShort())
        return FullLogRecord(id, clock.boottimeStartNanos + id, source.code, 0, 2, radio, bytes, source.numericSourceId)
    }

    private fun archive(sources: List<CellularSubscriptionDefinition>, records: List<FullLogRecord>): CellularRawRepository {
        val repo = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
            override fun syncDirectory(directory: File) {}
        })
        val ordered = sources.sortedBy { it.numericSourceId }
        val request = CellularSubscriptionRequest(catalog, ordered.map { it.subscriptionId }.toSet(), ordered, ordered.map { it.numericSourceId })
        repo.create(cellularRawManifestForV5(id, 2, request, clock)).use { writer ->
            writer.capability(CellularV5Capability(ordered.map { CellularV5Subscription(it.numericSourceId, it.code, 1, 1001) }))
            records.forEach {
                val source = ordered.single { source -> source.code == it.code }
                writer.append(CellularV5LogRecord(it.recordId, it.receivedBoottimeNanos, it.code, it.flags, it.backend,
                    it.source, source.numericSourceId, it.callbackBytes))
            }
        }
        repo.recover(id)
        return repo
    }

    private fun index(repo: CellularRawRepository, result: CellularRawManifest) =
        repo.asset(id, result.conversionIndex!!.file).readLines().drop(1).map(::JSONObject)

    private fun packets(repo: CellularRawRepository, result: CellularRawManifest): List<ByteArray> =
        result.decodedArtifacts.single().segments.flatMap { segment ->
            val bytes = ByteBuffer.wrap(repo.asset(id, segment.file).readBytes()).order(ByteOrder.LITTLE_ENDIAN)
            assertEquals(252, bytes.getInt(20))
            bytes.position(24)
            buildList {
                while (bytes.hasRemaining()) {
                    bytes.long
                    val captured = bytes.int
                    assertEquals(captured, bytes.int)
                    add(ByteArray(captured).also(bytes::get))
                }
            }
        }
}
