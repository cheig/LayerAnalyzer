package com.example.layanalyzer.capture.cellular

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.delay
import org.junit.Assert.*
import org.junit.Test

class CellularLiveSessionTest {
    private class Decoder(private val fails: Boolean = false) : CellularLiveDecoder {
        var calls = 0
        var closed = false
        override suspend fun summaries(pdus: List<CellularLivePdu>): List<CellularLiveSummary> {
            calls++
            if (fails) throw IOException()
            return pdus.map { CellularLiveSummary(it.recordId, "decoded", "message ${it.recordId}") }
        }
        override suspend fun details(pdu: CellularLivePdu) = error("Not used")
        override suspend fun close() { closed = true }
    }

    @Test fun allElevenCodesAndUndecodedRecordsPassThroughOneLiveSession() = runBlocking {
        val decoder = Decoder()
        val records = CellularLiveFixtures.records() + CellularLiveFixtures.unknown(12) + CellularLiveFixtures.fragmented(13)
        val originals = records.map { it.callbackBytes.copyOf() }
        val session = CellularLiveSession("synthetic", LteFullFixtures.clock, { decoder }, {})
        records.forEach(session::offer)
        session.finish()
        withTimeout(5000) { session.awaitDrained() }
        val state = session.snapshot()
        assertEquals(13L, state.totalRecords)
        assertEquals(records.map { it.recordId }, state.messages.map { it.recordId })
        assertEquals(CellularFullItem.entries.toSet(), state.messages.map { it.item }.toSet())
        assertTrue(state.messages.take(11).all { it.state == CellularLiveDecodeState.Decoded })
        assertEquals(RawRecordStatus.UnsupportedVersion, state.messages[11].status)
        assertEquals(RawRecordStatus.FragmentIncomplete, state.messages[12].status)
        originals.zip(state.messages).forEach { (raw, row) -> assertArrayEquals(raw, row.record.callbackBytes) }
        assertFalse(state.accepting || state.decoding)
        assertTrue(decoder.closed)
    }

    @Test fun oneStructuredCallbackExpandsIntoIndexedLiveRowsWithItsSourceSnapshot() = runBlocking {
        val catalog = CellularSubscriptionCatalog.bundled
        val definition = catalog.byId.getValue(CellularSubscriptionIds.LTE_RLC_STATS_DL)
        val source = RawSubscriptionSnapshot.from(definition, selected = true)
        val record = rlcStatisticsRecord(definition.numericSourceId)
        val session = CellularLiveSession("synthetic", LteFullFixtures.clock, { error("No PDU decoder needed") }, {},
            snapshots = listOf(source))
        session.offer(record)
        session.finish()
        withTimeout(5000) { session.awaitDrained() }

        val rows = session.snapshot().messages
        assertEquals(listOf(0, 1, 2), rows.map { it.subrecordIndex })
        assertEquals(1, rows.map { it.recordId }.distinct().size)
        assertEquals(listOf("statistics", "statistics", "statistics"), rows.map { it.entry?.contentKind })
        assertEquals(listOf("bearer_count", "bearer_config_index", "bearer_config_index"),
            rows.map { row -> row.entry!!.fields.first { it.name in setOf("bearer_count", "bearer_config_index") }.name })
        assertTrue(rows.all { it.source == source && it.item == null && it.state == CellularLiveDecodeState.Decoded })
    }

    @Test fun liveParserRetainsAdjacentConfigurationAndDropsItAcrossRecordGaps() = runBlocking {
        val catalog = CellularSubscriptionCatalog.bundled
        val configSource = catalog.byId.getValue(CellularSubscriptionIds.LTE_RLC_CONFIG_DL)
        val dataSource = catalog.byId.getValue(CellularSubscriptionIds.LTE_RLC_AM_ALL_PDU_DL)
        val config = cellularRecord(1, configSource.code, configSource.numericSourceId,
            subpacket(0x40, 1, bytes(1, 1, 0, 0, 1, 2, 1, 1, 1, 3, 2, 2, 1, 0x32, 0, 0x14, 0)))
        val pduSubpacket = subpacket(0x41, 3,
            bytes(2, 1, 10) + ByteArray(11) + bytes(1, 0, 0x12, 0, 3, 0, 3, 0, 0) + bytes(0x82, 0x42, 0x55))
        val payload = cellularRecord(2, dataSource.code, dataSource.numericSourceId, pduSubpacket)
        val afterGap = cellularRecord(4, dataSource.code, dataSource.numericSourceId, pduSubpacket)
        val session = CellularLiveSession("synthetic", LteFullFixtures.clock, { error("No PDU decoder needed") }, {})
        listOf(config, payload, afterGap).forEach(session::offer)
        session.finish()
        withTimeout(5000) { session.awaitDrained() }

        val dataRows = session.snapshot().messages.filter { it.record.code == dataSource.code }
        assertEquals(2, dataRows.size)
        assertEquals(1L, dataRows[0].entry?.configuration?.recordId)
        assertNull(dataRows[1].entry?.configuration)
    }

    @Test fun failingDecoderDoesNotStopOrAlterAnyRawRecord() = runBlocking {
        val decoder = Decoder(fails = true)
        val records = CellularLiveFixtures.records()
        val session = CellularLiveSession("synthetic", LteFullFixtures.clock, { decoder }, {})
        records.forEach(session::offer)
        session.finish()
        withTimeout(5000) { session.awaitDrained() }
        assertEquals(records.size.toLong(), session.snapshot().totalRecords)
        assertTrue(session.snapshot().messages.all {
            it.state == CellularLiveDecodeState.OnDemand && it.error == CellularLiveError.DecoderUnavailable
        })
        assertEquals(1, decoder.calls)
        assertTrue(decoder.closed)
        records.zip(session.snapshot().messages).forEach { (record, row) -> assertArrayEquals(record.callbackBytes, row.record.callbackBytes) }
    }

    @Test fun queueOverflowLeavesEveryRetainedRecordAvailableForOnDemandDetails() {
        val buffer = CellularLiveBuffer("synthetic", LteFullFixtures.clock, maxPendingRecords = 1)
        val records = CellularLiveFixtures.records()
        records.forEach(buffer::offer)
        val state = buffer.snapshot()
        assertEquals(11, state.messages.size)
        assertEquals(10L, state.deferredRecords)
        assertEquals(CellularLiveDecodeState.Pending, state.messages.first().state)
        assertTrue(state.messages.drop(1).all { it.state == CellularLiveDecodeState.OnDemand })
        assertEquals(listOf(1L), buffer.takeBatch().map { it.recordId })
        state.messages.forEach { assertNotNull(prepareCellularLiveMessage(it).second) }
    }

    @Test fun timedOutPreviewClosesItsClientAndReconnectsForLaterControlRecords() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val closed = CompletableDeferred<Unit>()
        val stalled = object : CellularLiveDecoder {
            override suspend fun summaries(pdus: List<CellularLivePdu>): List<CellularLiveSummary> {
                started.complete(Unit)
                awaitCancellation()
            }
            override suspend fun details(pdu: CellularLivePdu) = error("Not used")
            override suspend fun close() { closed.complete(Unit) }
        }
        val replacement = Decoder()
        var connections = 0
        val records = CellularLiveFixtures.records()
        val session = CellularLiveSession("synthetic", LteFullFixtures.clock,
            { if (connections++ == 0) stalled else replacement }, {}, requestTimeoutMillis = 250, reconnectDelayMillis = 0)
        session.offer(records.first())
        withTimeout(5000) {
            started.await()
            closed.await()
            while (session.snapshot().messages.first().error == null) delay(1)
        }
        assertEquals(CellularLiveError.DecoderTimeout, session.snapshot().messages.first().error)
        assertTrue(session.snapshot().accepting)
        records.drop(1).forEach(session::offer)
        session.finish()
        withTimeout(5000) { session.awaitDrained() }
        assertEquals(11L, session.snapshot().totalRecords)
        assertEquals(2, connections)
        assertTrue(replacement.closed)
        assertTrue(session.snapshot().messages.drop(1).all { it.state == CellularLiveDecodeState.Decoded })
    }

    @Test fun highVolumeDoesNotUseDecoderAndConfigurationAdvancesWhileSummaryIsStalled() = runBlocking {
        val catalog = CellularSubscriptionCatalog.bundled
        val control = catalog.byId.getValue(CellularSubscriptionIds.LTE_RRC_OTA)
        val high = catalog.byId.getValue(CellularSubscriptionIds.LTE_RLC_AM_ALL_PDU_DL)
        val config = catalog.byId.getValue(CellularSubscriptionIds.LTE_RLC_CONFIG_DL)
        val scope = CellularContextKey(2, 7, "lte", 0, 1)
        val pduAdapter = CellularRecordAdapter { input, emit ->
            val range = CellularByteRange(16, 8, 8)
            emit(CellularParsedEntry(range, "complete_pdu", RawRecordStatus.Converted,
                configuration = input.context.configuration(scope),
                pdus = listOf(CellularParsedPdu(range, CellularCompleteness.Complete, CellularEncapsulation("sip")))))
        }
        val parser = CellularRecordParser(adapters = mapOf(control.parserId to pduAdapter, high.parserId to pduAdapter,
            config.parserId to CellularRecordAdapter { input, emit ->
                input.context.configure(scope, emptyList())
                emit(CellularParsedEntry(CellularByteRange(16, 8, 8), "configuration", RawRecordStatus.Converted))
            }))
        val started = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val summarized = mutableListOf<CellularLivePdu>()
        val decoder = object : CellularLiveDecoder {
            override suspend fun summaries(pdus: List<CellularLivePdu>): List<CellularLiveSummary> {
                started.complete(Unit)
                release.await()
                summarized += pdus
                return pdus.map { CellularLiveSummary(it.recordId, "decoded", "preview") }
            }
            override suspend fun details(pdu: CellularLivePdu) = error("Not used")
            override suspend fun close() = Unit
        }
        fun record(id: Long, source: CellularSubscriptionDefinition) = cellularRecord(id, source.code,
            source.numericSourceId, ByteArray(8))
        val session = CellularLiveSession("synthetic", LteFullFixtures.clock, { decoder }, {}, parser = parser, windowRecords = 3)
        try {
            session.offer(record(1, control))
            withTimeout(5000) { started.await() }
            session.offer(record(2, config))
            session.offer(record(3, high))
            session.offer(record(4, high))
            session.offer(record(5, control))
            withTimeout(5000) {
                while (session.snapshot().messages.last().entry == null || session.snapshot().deferredPreviews < 2) delay(1)
            }
            val rows = session.snapshot().messages
            assertEquals(listOf(1L, 1L, 1L, 2L, 2L), rows.map { it.windowGeneration })
            assertEquals(2L, rows[2].entry?.configuration?.recordId)
            assertNull(rows[3].entry?.configuration)
            assertEquals(CellularLiveBoundary.WindowLimit, rows[3].boundary)
            assertEquals(CellularLiveDecodeState.OnDemand, rows[2].state)
            assertEquals(CellularLiveDecodeState.Pending, rows[4].state)
            assertEquals(1L, session.snapshot().contextBreaks)
            session.finish()
            release.complete(Unit)
            withTimeout(5000) { session.awaitDrained() }
            assertEquals(listOf(1L, 2L), summarized.map { it.generation })
        } finally { session.cancel() }
    }

    @Test fun oneCallbackWithManyPdusUsesMultipleOrderedBinderRequests() = runBlocking {
        val record = largeRecord(1, 64_012)
        val definition = CellularSubscriptionCatalog.bundled.byId.getValue(CellularSubscriptionIds.LTE_RRC_OTA)
        val parser = CellularRecordParser(adapters = mapOf(definition.parserId to CellularRecordAdapter { _, emit ->
            val pdus = (0 until 32).map {
                CellularParsedPdu(CellularByteRange(12 + it * 2000, 2000, 2000), CellularCompleteness.Complete,
                    CellularEncapsulation("sip"))
            }
            emit(CellularParsedEntry(CellularByteRange(12, 64000, 64000), "complete_pdu", RawRecordStatus.Converted, pdus = pdus))
        }))
        val requests = mutableListOf<List<CellularLivePdu>>()
        val decoder = object : CellularLiveDecoder {
            override suspend fun summaries(pdus: List<CellularLivePdu>): List<CellularLiveSummary> {
                requests += pdus
                return pdus.map { CellularLiveSummary(it.recordId, "decoded", "preview") }
            }
            override suspend fun details(pdu: CellularLivePdu) = error("Not used")
            override suspend fun close() = Unit
        }
        val session = CellularLiveSession("synthetic", LteFullFixtures.clock, { decoder }, {}, parser = parser)
        session.offer(record)
        session.finish()
        withTimeout(5000) { session.awaitDrained() }
        assertTrue(requests.size >= 2)
        assertTrue(requests.all(CellularLiveWire::valid))
        assertEquals((1L..32).toList(), requests.flatten().map { it.recordId })
        assertEquals(32, session.snapshot().messages.single().entry?.pdus?.size)
        assertEquals(CellularLiveDecodeState.Decoded, session.snapshot().messages.single().state)
    }

    @Test fun highVolumeInputLeavesCapacityAndStaleGenerationCannotUpdateRow() {
        val buffer = CellularLiveBuffer("synthetic", LteFullFixtures.clock, maxPendingRecords = 4)
        (1L..4).forEach { buffer.offer(cellularRecord(it, 0xb087, 45, ByteArray(8))) }
        buffer.offer(largeRecord(5, 40))
        assertEquals(listOf(1L, 2L, 3L, 5L), buffer.takeBatch().map { it.recordId })
        val control = buffer.snapshot().messages.last()
        buffer.updateRecord(5, listOf(control.copy(windowGeneration = 2)))
        buffer.update(CellularLiveRowRef(5, 0, 1)) { it.copy(info = "stale") }
        assertEquals(control.info, buffer.snapshot().messages.last().info)
        assertEquals(1L, buffer.snapshot().deferredRecords)
    }

    @Test fun byteAndRecordLimitsEvictOnlyDisplayRowsAndNeverResurrectStaleResults() {
        val buffer = CellularLiveBuffer("synthetic", LteFullFixtures.clock, maxRecords = 3, maxBytes = 65535)
        val first = largeRecord(1, 33000)
        buffer.offer(first)
        val stale = buffer.takeBatch().single()
        buffer.offer(largeRecord(2, 33000))
        buffer.offer(largeRecord(3, 33000))
        buffer.update(stale.copy(info = "stale result"))
        assertEquals(3L, buffer.snapshot().totalRecords)
        assertEquals(2L, buffer.snapshot().evictedRecords)
        assertEquals(listOf(3L), buffer.snapshot().messages.map { it.recordId })
        assertEquals(listOf(3L), buffer.takeBatch().map { it.recordId })
        val countBounded = CellularLiveBuffer("synthetic", LteFullFixtures.clock, maxRecords = 3)
        (1L..5).forEach { countBounded.offer(LteFullFixtures.record(it)) }
        assertEquals(listOf(3L, 4L, 5L), countBounded.snapshot().messages.map { it.recordId })
        assertEquals(2L, countBounded.snapshot().evictedRecords)
    }

    @Test fun batchesRespectBinderByteBudgetEvenForMaximumSizeRecords() {
        val buffer = CellularLiveBuffer("synthetic", LteFullFixtures.clock)
        (1L..10).forEach { buffer.offer(largeRecord(it, 65535)) }
        val batch = buffer.takeBatch()
        assertEquals(2, batch.size)
        assertTrue(batch.sumOf { it.record.callbackBytes.size + 128 } <= CellularLiveWire.MAX_BATCH_BYTES)
        assertEquals(listOf(1L, 2L), batch.map { it.recordId })
    }

    @Test fun immediateCancellationFinishesWithoutCreatingADecoder() = runBlocking {
        val session = CellularLiveSession("synthetic", LteFullFixtures.clock, { error("Must not bind") }, {})
        session.cancel()
        withTimeout(5000) { session.awaitDrained() }
        assertFalse(session.snapshot().decoding)
    }

    private fun cellularRecord(id: Long, code: Int, sourceId: Int, subpacket: ByteArray): FullLogRecord {
        val raw = ByteArray(16 + subpacket.size)
        raw[0] = raw.size.toByte()
        raw[1] = (raw.size ushr 8).toByte()
        raw[2] = code.toByte()
        raw[3] = (code ushr 8).toByte()
        raw[12] = 1
        raw[13] = 1
        subpacket.copyInto(raw, 16)
        return FullLogRecord(id, LteFullFixtures.clock.boottimeStartNanos + id, code, 0, 2, 7, raw, sourceId)
    }

    private fun subpacket(id: Int, version: Int, payload: ByteArray): ByteArray {
        val size = payload.size + 4
        return bytes(id, version, size, size ushr 8) + payload
    }

    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

    private fun rlcStatisticsRecord(sourceId: Int): FullLogRecord {
        val bearerCount = 2
        val subpacketSize = 4 + 9 + bearerCount * 262
        val raw = ByteArray(16 + subpacketSize)
        raw[0] = raw.size.toByte()
        raw[1] = (raw.size ushr 8).toByte()
        raw[2] = 0x87.toByte()
        raw[3] = 0xb0.toByte()
        raw[12] = 1
        raw[13] = 1
        raw[16] = 0x42
        raw[17] = 3
        raw[18] = subpacketSize.toByte()
        raw[19] = (subpacketSize ushr 8).toByte()
        raw[20] = bearerCount.toByte()
        return FullLogRecord(1, LteFullFixtures.clock.boottimeStartNanos + 1, 0xb087, 0, 2, 7, raw, sourceId)
    }

    private fun largeRecord(id: Long, size: Int): FullLogRecord {
        val raw = ByteArray(size)
        ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).putShort(size.toShort()).putShort(0xb0c0.toShort())
        raw[12] = 31
        return FullLogRecord(id, LteFullFixtures.clock.boottimeStartNanos + id, 0xb0c0, 0, 2, 0, raw)
    }
}
