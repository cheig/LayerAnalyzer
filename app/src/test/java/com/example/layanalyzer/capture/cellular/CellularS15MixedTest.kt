package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.data.CellularSessionBundle
import com.example.layanalyzer.data.CellularSessionExport
import com.example.layanalyzer.data.CellularSignalFormat
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.TimeUnit

class CellularS15MixedTest {
    @get:Rule val temp = TemporaryFolder()
    private val c = CellularSubscriptionCatalog.bundled
    private fun repo() = CellularRawRepository(temp.newFolder(), temp.newFolder(), object : CellularRawIo() {
        override fun syncDirectory(directory: File) = Unit
    })

    @Test fun everyCatalogSourceHasAnIndependentExpectedSampleAndBoundary() {
        val fixture = CellularS15Fixture.samples
        assertEquals(1, CellularS15Fixture.VERSION)
        assertEquals(c.sources.map { it.numericSourceId to it.code }, fixture.map { it.id to it.code })
        val parser = CellularRecordParser()
        val all = fixture + CellularS15Fixture.continuity
        val failures = mutableListOf<String>()
        all.forEachIndexed { i, sample ->
            val record = sample.record(i + 1L)
            val result = parser.parse(record)
            try { checkSample(sample, result) } catch (e: AssertionError) { failures += "${sample.id}: ${e.message}" }
        }
        fixture.forEachIndexed { i, sample ->
            val result = parser.parse(sample.record(all.size + i + 1L, malformed = true))
            assertEquals(RawRecordStatus.MalformedRecord, result.status)
            assertEquals(sample.id, result.source?.numericSourceId)
            assertTrue(result.entries.single().pdus.isEmpty())
        }
        assertTrue(failures.joinToString("\n"), failures.isEmpty())
    }

    private fun checkSample(sample: CellularS15Fixture.Sample, result: CellularParseResult) {
        assertEquals(sample.id, result.source!!.numericSourceId)
        assertEquals(sample.code, result.record.code)
        assertEquals(sample.status, result.status)
        val entries = result.entries
        assertEquals(sample.radio.takeIf { it != 0 }, result.radioSource)
        if (sample.id in setOf(13, 25)) assertEquals(if (sample.id == 13) 0 else 1, result.logRadioId)
        sample.field?.let { expected ->
            val fields = entries.flatMap { it.fields }
            assertTrue("expected $expected in $fields", expected in fields)
        }
        sample.key?.let { assertEquals(it, entries.first().messageKey) }
        sample.channel?.let { assertEquals(it, entries.first().channel) }
        sample.direction?.let { assertEquals(it, entries.first().direction) }
        val pdus = entries.flatMap { it.pdus }
        sample.pdu?.let { assertArrayEquals(it, pdus.first().bytes(result.record)) }
        val exported = pdus.mapNotNull { it.upperPdu(result.record) }
        assertEquals(listOfNotNull(sample.dissector), exported.map { it.dissector })
        if (sample.dissector != null) assertEquals(sample.direction, exported.single().direction)
        when (sample.id) {
            43, 44 -> if (sample.dissector != null) {
                assertEquals(result.record.recordId - 2, entries.first().configuration!!.recordId)
                if (sample.id == 43) assertEquals(CellularByteRange(73, 8, 2), pdus.last().range)
            } else assertNull(entries.first().configuration)
            88 -> assertEquals("nr.nas.sm.d3", entries[1].messageKey)
        }
    }

    @Test fun fragmentedV5StreamFeedsLiveArchiveIndexAndIndependentExports() = runBlocking {
        val source = repo()
        val replay = CellularS15Replay()
        val buffer = CellularLiveBuffer("s15", CellularS15Fixture.clock, maxPendingRecords = 512)
        val session = CellularLiveSession("s15", CellularS15Fixture.clock, { object : CellularLiveDecoder {
            override suspend fun summaries(pdus: List<CellularLivePdu>) = pdus.map { CellularLiveSummary(it.recordId, "fixture", "fixture") }
            override suspend fun details(pdu: CellularLivePdu) = "{}"
            override suspend fun close() = Unit
        } }, {}, buffer)
        val m = try {
            replay.archive(source, session::offer).also {
                session.finish()
                withTimeout(10_000) { session.awaitDrained() }
            }
        } finally { session.cancel() }
        val id = m.captureId
        val saved = mutableListOf<FullLogRecord>()
        source.forEachRecord(id, saved::add)
        assertEquals(replay.records.map { it.recordId }, saved.map { it.recordId })
        replay.records.zip(saved).forEach { (input, output) ->
            assertEquals(input.numericSourceId, output.numericSourceId)
            assertEquals(input.source, output.source)
            assertEquals(input.flags, output.flags)
            assertEquals(input.receivedBoottimeNanos, output.receivedBoottimeNanos)
            assertArrayEquals(input.callbackBytes, output.callbackBytes)
        }
        val state = session.snapshot()
        assertEquals(saved.size.toLong(), state.totalRecords)
        assertEquals(0L, state.deferredRecords)
        val index = source.asset(id, m.conversionIndex!!.file).readLines().drop(1).map(::JSONObject)
        assertEquals(saved.map { it.recordId }, index.map { it.getLong("recordId") })
        val live = state.messages.groupBy { it.recordId }
        val parser = CellularRecordParser(m.subscriptionSnapshot)
        val expectedFrameOwners = replay.frameSamples.associateBy { sample -> replay.fixture.indexOf(sample) + 1L }
        saved.zip(index).forEach { (record, row) ->
            assertEquals(record.numericSourceId, row.getInt("numericSourceId"))
            val parsed = parser.parse(record)
            assertEquals(parsed.indexWireStatus, row.getString("status"))
            assertEquals(parsed.entries, live.getValue(record.recordId).map { it.entry })
            val pdus = row.getJSONArray("subrecords").objects().flatMap { it.getJSONArray("pdus").objects() }
            val frameNumbers = pdus.flatMap { pdu -> pdu.getJSONArray("frames").objects().map { it.getInt("frame") } }
            assertEquals(listOfNotNull(expectedFrameOwners[record.recordId]?.let(replay::frameNumber)), frameNumbers)
            if (record.recordId == replay.fixture.indexOfFirst { it.id == 43 } + 1L) {
                val header = pdus.last()
                assertEquals("header_only", header.getString("completeness"))
                assertEquals(8, header.getInt("declaredLength"))
                assertEquals(2, header.getInt("capturedLength"))
                assertEquals(0, header.getJSONArray("frames").length())
            }
        }
        assertEquals(replay.frameSamples.size.toLong(), m.conversion.frameCount)
        val all = CellularMessageFilter.selectAll()
        val exporter = CellularSessionExport(source)
        assertEquals(replay.frameSamples.size.toLong(), exporter.signal(id, CellularSignalFormat.Mixed, all, ByteArrayOutputStream()))
        val filter = CellularMessageFilter(setOf("-type", "+type/ims"))
        assertEquals(1L, exporter.signal(id, CellularSignalFormat.Mixed, filter, ByteArrayOutputStream()))
        val structured = ByteArrayOutputStream()
        assertEquals(m.structuredArtifacts.single().entryCount, exporter.structured(id, all, structured))
        val power = structured.toString("UTF-8").lineSequence().filter { it.isNotBlank() }.map(::JSONObject)
            .first { it.getInt("code") == 0xb17f }.getJSONArray("fields")
        val rsrp = (0 until power.length()).map(power::getJSONObject).single { it.getString("name") == "rsrp" }
        assertEquals(-79.75, rsrp.getDouble("value"), 0.0)
        assertEquals("dBm", rsrp.getString("unit"))
        val bundle = ByteArrayOutputStream()
        CellularSessionBundle(source).export(id, bundle, true)
        val copy = repo()
        assertEquals(m, CellularSessionBundle(copy).import(bundle.toByteArray().inputStream()))
        m.rawSegments.forEach { assertArrayEquals(source.asset(id, it.file).readBytes(), copy.asset(id, it.file).readBytes()) }
    }

    @Test fun partialSubscriptionAndAdmissionGapKeepDifferentPerSourceResults() {
        val repo = repo()
        val replay = CellularS15Replay(partial = true)
        val m = replay.archive(repo)
        assertEquals(false, m.rawComplete)
        assertEquals(1L, m.missingRanges.rangeCount)
        assertEquals(RawAppCounters(replay.records.size.toLong(), replay.records.size.toLong(), 0, 0), m.app)
        val coverage = repo.coverage(m.captureId).sources.associateBy { it.source.numericSourceId }
        for ((id, status) in mapOf(3 to 2, 67 to 0, 68 to 1)) {
            val row = coverage.getValue(id)
            assertEquals(status, row.subscription!!.status)
            assertEquals(0L, row.targetReceived)
            assertEquals(0L, row.archived)
        }
        m.helperFinal!!.byCode.forEach { counter ->
            val row = coverage.values.single { it.source.code == counter.code }
            assertEquals(counter.emitted, row.archived)
            assertEquals(if (row.source.numericSourceId == 63) 1L else 0L, counter.queueRecordDropped)
            assertEquals(row.archived!! + counter.queueRecordDropped, row.targetReceived)
        }
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopReadsTheSameStandaloneMixedExport() {
        val tshark = System.getenv("LAYANALYZER_TSHARK")
        assumeTrue(!tshark.isNullOrBlank() && File(tshark).isFile)
        val repo = repo()
        val replay = CellularS15Replay()
        val m = replay.archive(repo)
        val file = temp.newFile("mixed.pcapng")
        file.outputStream().use { CellularSessionExport(repo).signal(m.captureId, CellularSignalFormat.Mixed, CellularMessageFilter.selectAll(), it) }
        repo.purge(m.captureId)
        val expectations = replay.frameSamples.filter { it.nativeFilter != null }
        val filter = expectations.joinToString(" || ") { "(frame.number == ${replay.frameNumber(it)} && (${it.nativeFilter}))" }
        val out = temp.newFile(); val err = temp.newFile()
        val process = ProcessBuilder(tshark!!, "-r", file.path, "-Y", filter, "-T", "fields", "-e", "frame.number")
            .redirectOutput(out).redirectError(err).start()
        try {
            assertTrue(process.waitFor(30, TimeUnit.SECONDS))
            assertEquals(err.readText(), 0, process.exitValue())
            assertEquals(expectations.map { replay.frameNumber(it).toString() }, out.readLines())
        } finally { process.destroyForcibly() }
    }

    private fun JSONArray.objects() = (0 until length()).map(::getJSONObject)
}
