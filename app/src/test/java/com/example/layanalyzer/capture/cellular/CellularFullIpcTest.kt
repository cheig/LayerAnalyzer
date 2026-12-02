package com.example.layanalyzer.capture.cellular

import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.experimental.categories.Category

internal fun fullSelection() = requireNotNull(CellularFullSelection.resolve(listOf("lte_rrc_full")))
internal fun ByteArray.fullBuffer() = ByteBuffer.wrap(this).order(ByteOrder.LITTLE_ENDIAN)
internal fun fullRaw(size: Int = 40): ByteArray = ByteArray(size) { (it * 17 + 3).toByte() }.apply {
    fullBuffer().putShort(0, size.toShort()).putShort(2, 0xb0c0.toShort())
    if (size >= 36) { this[12] = 30; this[26] = 99; this[35] = 1 }
}

internal class FullWire {
    var sequence = 0L
    fun frame(kind: Int, payload: ByteArray) = ByteBuffer.allocate(24 + payload.size).order(ByteOrder.LITTLE_ENDIAN)
        .putInt(0x5049434c).put(4).put(kind.toByte()).putShort(0).putInt(0x12345678)
        .putLong(sequence++).putInt(payload.size).put(payload).array()
    fun ready() = frame(0x10, ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
        .putShort(2).putShort(1).putInt(31).putInt(65535).putInt(131072).putInt(128)
        .putInt(4194304).putInt(1800).putShort(1).putShort(0).array())
    fun cap(status: Int = 1, result: Int = 1001) = frame(0x11, ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        .putInt(1).putShort(1).putShort(0).putShort(0xb0c0.toShort()).put(status.toByte()).put(0).putInt(result).array())
    fun record(raw: ByteArray = fullRaw(), id: Long = 1, time: Long = 1000,
               code: Int = raw.fullBuffer().getShort(2).toInt() and 0xffff) = frame(0x12,
        ByteBuffer.allocate(32 + raw.size).order(ByteOrder.LITTLE_ENDIAN).putLong(id).putLong(time)
            .putShort(code.toShort()).putShort(if (raw.size < 12 || raw.fullBuffer().short.toInt() and 0xffff != raw.size) 1 else 0)
            .putShort(2).putShort(0).putInt(raw.size).putInt(0).put(raw).array())
    fun counters(row: List<Long> = List(9) { 0L }, callbacks: Long = row[0], unassignable: Long = 0,
                 excluded: Long = 0, assigned: Long = row[3] + row[4] + row[5], emittedId: Long = row[6],
                 rows: Boolean = true, peakRecords: Long = if (row[5] > 0) 1 else 0, peakBytes: Long = if (row[5] > 0) 72 else 0): ByteArray {
        val b = ByteBuffer.allocate(if (rows) 144 else 64).order(ByteOrder.LITTLE_ENDIAN)
        b.putShort(if (rows) 1 else 0).putShort(0).putInt(0)
        listOf(callbacks, unassignable, excluded, assigned, emittedId, peakRecords, peakBytes).forEach(b::putLong)
        if (rows) { b.putShort(0xb0c0.toShort()).putShort(0).putInt(0); row.forEach(b::putLong) }
        return frame(0x13, b.array())
    }
    fun end(reason: Int = 1, unsubscribe: Int = 1, release: Int = 1, deinit: Int = 1,
            valid: Boolean = true, assigned: Long = 0, emitted: Long = 0) = frame(0x15,
        ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).putShort(reason.toShort())
            .put(unsubscribe.toByte()).put(release.toByte()).put(deinit.toByte()).put(if (valid) 1 else 0).putShort(0)
            .putLong(assigned).putLong(emitted).array())
    fun error(code: Int = 3, phase: Int = 1, logCode: Int = 0) = frame(0x14,
        ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putShort(code.toShort()).putShort(phase.toShort())
            .putShort(logCode.toShort()).putShort(0).array())
}

class CellularFullIpcTest {
    @Test fun v5ConsentIsOneShotAndBoundToTheResolvedSourceRequest() {
        var now = 100L
        val consent = CellularFullConsent { now }
        val ids = mutableSetOf("lte.rrc.ota", "nr.rrc.ota")
        val selection = requireNotNull(CellularSubscriptionSelection.fromIds(ids))
        val request = requireNotNull(selection.resolveRequest())
        val token = consent.confirmSubscriptions(request)
        ids.clear()
        assertSame(request, consent.consumeSubscriptions(token))
        assertNull(consent.consumeSubscriptions(token))

        val wrongScope = consent.confirmSubscriptions(request)
        assertNull(consent.consume(wrongScope))
        assertNull(consent.consumeSubscriptions(wrongScope))

        val cancelled = consent.confirmSubscriptions(request)
        consent.cancel()
        assertNull(consent.consumeSubscriptions(cancelled))
        val expired = consent.confirmSubscriptions(request)
        now += 300_000
        assertNull(consent.consumeSubscriptions(expired))
    }

    @Test fun fullConsentIsOneShotBoundToSelectionAndNotRestored() {
        var now = 100L
        val consent = CellularFullConsent { now }
        val ids = mutableListOf("lte_rrc_full")
        val token = consent.confirm(ids, CellularFullConsent.VERSION)!!
        ids.clear()
        assertEquals(1, consent.consume(token)!!.mask)
        assertNull(consent.consume(token))
        assertNull(CellularFullConsent { now }.consume(token))
        assertNull(consent.confirm(listOf("lte_rrc_dl_broadcast"), CellularFullConsent.VERSION))
        val ims = consent.confirm(listOf("ims_sip_full"), CellularFullConsent.VERSION)!!
        assertEquals(listOf(CellularFullItem.Ims), consent.consume(ims)!!.items)
        assertNull(consent.confirm(listOf("lte_rrc_full", "lte_rrc_full"), CellularFullConsent.VERSION))
        assertNull(consent.confirm(listOf("lte_rrc_full"), "summary"))
        val cancelled = consent.confirm(listOf("lte_rrc_full"), CellularFullConsent.VERSION)!!
        consent.cancel(); assertNull(consent.consume(cancelled))
        val expired = consent.confirm(listOf("lte_rrc_full"), CellularFullConsent.VERSION)!!
        now += 300_000; assertNull(consent.consume(expired))
        val replaced = consent.confirm(listOf("lte_rrc_full"), CellularFullConsent.VERSION)!!
        consent.confirm(emptyList(), CellularFullConsent.VERSION)
        assertNull(consent.consume(replaced))
    }

    private val one = listOf(1L, 0, 0, 0, 0, 1, 1, 0, 0)
    private fun feed(parser: CellularFullIpc, bytes: ByteArray, start: Boolean = true, records: MutableList<FullLogRecord> = mutableListOf()) {
        parser.feed(bytes, bytes.size) {
            if (it is FullReady && start) parser.start(100)
            if (it is FullLogRecord) records.add(it)
        }
    }
    private fun reject(bytes: ByteArray, start: Boolean = true) {
        val ipc = CellularFullIpc(fullSelection(), 2)
        val e = assertThrows(InvalidIpc::class.java) { feed(ipc, bytes, start); ipc.finish(0) }
        assertEquals("Invalid cellular IPC", e.message)
        assertNull(ipc.trustedCounters)
    }

    @Test fun registryAndSelectionStaySeparateFromLegacyMasksAndIds() {
        assertEquals(11, CellularFullItem.entries.flatMap { it.codes }.toSet().size)
        val registeredMask = CellularFullItem.entries.fold(0) { bits, item -> bits or item.bit }
        assertEquals(31, registeredMask)
        assertEquals(1, fullSelection().mask)
        for (ids in listOf(emptyList(), listOf("lte_rrc_full", "lte_rrc_full"), listOf("lte_rrc_dl_broadcast"),
            listOf("ims_sip_call_event"), listOf("lte_rrc_full", "unknown"))) assertNull(CellularFullSelection.resolve(ids))
        for (mask in 1..31) {
            val items = CellularFullItem.entries.filter { it.bit and mask != 0 }
            assertEquals(mask, CellularFullSelection.resolve(items.map { it.id })!!.mask)
        }
    }

    @Test fun everySplitAndSingleBytesPreserveFullNonBroadcastRecord() {
        val raw = fullRaw()
        val w = FullWire()
        val bytes = w.ready() + w.cap() + w.record(raw) + w.counters(one) + w.end(assigned = 1, emitted = 1)
        for (split in 0..bytes.size) {
            val ipc = CellularFullIpc(fullSelection(), 2)
            val records = mutableListOf<FullLogRecord>()
            feed(ipc, bytes.copyOfRange(0, split), records = records)
            feed(ipc, bytes.copyOfRange(split, bytes.size), records = records)
            assertNull(ipc.trustedCounters)
            ipc.finish(0)
            assertEquals(1L, ipc.received)
            assertArrayEquals(raw, records.single().callbackBytes)
            assertEquals(0, records.single().flags)
            assertEquals(1L, ipc.trustedCounters!!.byCode.single().emitted)
        }
        val ipc = CellularFullIpc(fullSelection(), 2)
        for (b in bytes) feed(ipc, byteArrayOf(b))
        ipc.finish(0)
    }

    @Test fun unknownVersionInvalidEnvelopeAndMaximumLengthAreNotFiltered() {
        val samples = listOf(fullRaw().also { it[12] = -1; it[26] = -1 }, fullRaw(4), fullRaw().also { it[0] = 0 }, fullRaw(65535))
        val w = FullWire(); val ipc = CellularFullIpc(fullSelection(), 2); val records = mutableListOf<FullLogRecord>()
        feed(ipc, w.ready() + w.cap())
        samples.forEachIndexed { i, raw -> feed(ipc, w.record(raw, i + 1L), records = records) }
        assertEquals(listOf(0, 1, 1, 0), records.map { it.flags })
        samples.zip(records).forEach { (expected, record) -> assertArrayEquals(expected, record.callbackBytes) }
        assertEquals(4, records.size)
    }

    @Test fun missingIdsDoNotEqualLostCallbacksAndEqualTimestampsAreAllowed() {
        val w = FullWire(); val ipc = CellularFullIpc(fullSelection(), 2)
        val row = listOf(6L, 1, 1, 1, 0, 3, 3, 0, 0)
        feed(ipc, w.ready() + w.cap() + w.record(id = 1) + w.record(id = 3) + w.record(id = 4) +
            w.counters(row, callbacks = 8, unassignable = 1, excluded = 1, assigned = 4, emittedId = 4) + w.end(assigned = 4, emitted = 4))
        ipc.finish(0)
        assertEquals(3L, ipc.received)
        assertEquals(4L, ipc.trustedCounters!!.lastAssignedRecordId)
    }

    @Test fun controlsHaveIndependentSequenceSessionAndFrozenConsent() {
        val ipc = CellularFullIpc(fullSelection(), 2); val w = FullWire()
        assertThrows(InvalidIpc::class.java) { ipc.start(100) }
        feed(ipc, w.ready(), start = false)
        val start = ipc.start(100)
        assertArrayEquals(byteArrayOf(76, 67, 73, 80, 4, -128, 0, 0), start.copyOf(8))
        assertEquals(0x12345678, start.fullBuffer().getInt(8)); assertEquals(0L, start.fullBuffer().getLong(12))
        assertEquals(8, start.fullBuffer().getInt(20)); assertEquals(1, start.fullBuffer().getInt(24))
        assertEquals(1, start.fullBuffer().getShort(28).toInt())
        assertThrows(InvalidIpc::class.java) { ipc.start(100) }
        FullStopReason.entries.forEachIndexed { i, reason ->
            val stop = ipc.stop(reason)
            assertEquals(i + 1L, stop.fullBuffer().getLong(12))
            assertEquals(i + 1, stop.fullBuffer().getShort(24).toInt())
        }
    }

    @Test fun cancelledBeforeStartNeedsNoCapabilityOrCleanup() {
        val w = FullWire(); val ipc = CellularFullIpc(fullSelection(), 2)
        feed(ipc, w.ready(), false)
        ipc.stop(FullStopReason.User)
        assertThrows(InvalidIpc::class.java) { ipc.start(100) }
        feed(ipc, w.counters(rows = false) + w.end(unsubscribe = 0, release = 0, deinit = 0), false)
        ipc.finish(0)
        assertTrue(ipc.end!!.cleanupConfirmed)
        assertEquals(0L, ipc.trustedCounters!!.callbacks)
    }

    @Test fun v3AndV4RejectEachOtherAndWrongBackend() {
        val v3 = CellularTestWire().ready()
        reject(v3 + ByteArray(24))
        val v4 = FullWire().ready()
        assertThrows(InvalidIpc::class.java) { CellularIpc(CellularProfile.Lte).feed(v4, v4.size) { _, _ -> } }
        assertThrows(InvalidIpc::class.java) { CellularFullIpc(fullSelection(), 1).feed(v4, v4.size) {} }
    }

    @Test fun headersAndLimitsFailBeforeBodyAllocation() {
        for (offset in listOf(0, 4, 5, 6, 7, 8, 12)) {
            val ready = FullWire().ready().copyOf(24)
            ready[offset] = 99
            if (offset == 8) ready.fullBuffer().putInt(8, 0)
            reject(ready)
        }
        for (size in listOf(-1, Int.MAX_VALUE, 131072, 65567, 31, 33))
            reject(FullWire().ready().copyOf(24).also { it.fullBuffer().putInt(20, size) })
        for (offset in listOf(2, 4, 8, 12, 16, 20, 24, 28, 30))
            reject(FullWire().ready().also { it[24 + offset] = 99 })
        val w = FullWire(); val ready = w.ready(); val cap = w.cap()
        for (offset in listOf(8, 12)) reject(ready + cap.copyOf().also { it[offset] = 99 })
        reject(ready + w.frame(3, ByteArray(0)))
        reject(ready + w.frame(0x80, ByteArray(8)))
    }

    @Test fun allPayloadReservedFieldsAndUnknownValuesAreRejected() {
        val makers: List<Pair<List<Int>, (FullWire) -> ByteArray>> = listOf(
            listOf(4, 6, 8, 10, 11, 12) to { w -> w.cap() },
            listOf(16, 18, 20, 22, 24, 28, 29, 30, 31, 34) to { w -> w.record() },
            listOf(0, 2, 4, 64, 66, 68) to { w -> w.counters() },
            listOf(0, 2, 4, 6) to { w -> w.error() },
            listOf(0, 2, 3, 4, 5, 6) to { w -> w.end() }
        )
        makers.forEachIndexed { index, (offsets, make) ->
            for (offset in offsets) {
                val w = FullWire()
                var prefix = w.ready()
                if (index > 0) prefix += w.cap()
                if (index == 4) prefix += w.counters()
                reject(prefix + make(w).also { it[24 + offset] = 99 })
            }
        }
    }

    @Test fun recordFlagsLengthIdsTimeAndActiveCodeAreRechecked() {
        val mutations: List<(ByteBuffer) -> Unit> = listOf(
            { it.putLong(24, 0) }, { it.putLong(24, -1) }, { it.putLong(32, 99) },
            { it.putLong(32, -1) }, { it.putShort(42, 1) }, { it.putInt(48, 3) },
            { it.putInt(48, 65536) }, { it.putShort(58, 0x156e) }
        )
        mutations.forEach { mutate ->
            val w = FullWire(); reject(w.ready() + w.cap() + w.record().also { mutate(it.fullBuffer()) })
        }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.record() + w.record()) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.record(time = 1001) + w.record(id = 2, time = 1000)) }
        run { val w = FullWire(); reject(w.ready() + w.cap(2, 1002) + w.record()) }
        run { val w = FullWire(); reject(w.ready() + w.record()) }
    }

    @Test fun capabilityAndFinalOrderingCannotBeInvented() {
        run { val w = FullWire(); reject(w.ready() + w.cap(), start = false) }
        run { val w = FullWire(); reject(w.ready() + w.counters() + w.end()) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.cap()) }
        for ((status, result) in listOf(0 to 1001, 1 to 0, 2 to 1001, 3 to 0)) {
            val w = FullWire(); reject(w.ready() + w.cap(status, result))
        }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.counters() + w.error()) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.end()) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.counters() + w.end() + byteArrayOf(0)) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.counters() + w.end(unsubscribe = 0)) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.counters() + w.end(assigned = 1)) }
    }

    @Test fun countersReconcileWithoutOverflowAndFailedCodesMustBeZero() {
        for (row in listOf(listOf(Long.MAX_VALUE, Long.MAX_VALUE, 1L, 0, 0, 0, 0, 0, 0),
            listOf(-1L, 0, 0, 0, 0, 0, 0, 0, 0), listOf(1L, 0, 0, 0, 0, 0, 0, 0, 0))) {
            val w = FullWire(); reject(w.ready() + w.cap() + w.counters(row) + w.end())
        }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.counters(callbacks = 1) + w.end()) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.counters(peakRecords = 129) + w.end()) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.counters(peakBytes = 4194305) + w.end()) }
        run { val w = FullWire(); reject(w.ready() + w.cap(2, 1002) + w.counters(listOf(1L, 1, 0, 0, 0, 0, 0, 0, 0))) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.counters(assigned = 1) + w.end(assigned = 1)) }
        run { val w = FullWire(); reject(w.ready() + w.cap() + w.record() + w.counters(one, emittedId = 0)) }
    }

    @Test fun errorFramesAreBoundedAndInvalidFinalCountersRemainDiagnostic() {
        val w = FullWire(); val ipc = CellularFullIpc(fullSelection(), 2)
        feed(ipc, w.ready() + w.error() + w.cap(0, 0) + w.error(5, 5) +
            w.counters(callbacks = 3) + w.end(reason = 5, unsubscribe = 0, release = 2, valid = false))
        ipc.finish(0)
        assertNull(ipc.trustedCounters)
        assertEquals(3L, ipc.diagnosticCounters!!.callbacks)
        assertFalse(ipc.end!!.cleanupConfirmed)
        val many = FullWire(); var bytes = many.ready()
        repeat(33) { bytes += many.error() }
        reject(bytes)
    }

    @Test fun everyTruncationPreservesOnlyCompletePrefixAndNeedsZeroExit() {
        val w = FullWire(); val prefix = w.ready() + w.cap() + w.record()
        val second = w.record(id = 2)
        for (size in 0 until second.size) {
            val ipc = CellularFullIpc(fullSelection(), 2)
            feed(ipc, prefix + second.copyOf(size))
            assertEquals(1L, ipc.received)
            assertThrows(InvalidIpc::class.java) { ipc.finish(0) }
            assertNull(ipc.trustedCounters)
        }
        for (exit in listOf(11, 12, 23, 137)) {
            val wire = FullWire(); val ipc = CellularFullIpc(fullSelection(), 2)
            feed(ipc, wire.ready() + wire.cap() + wire.counters() + wire.end())
            assertThrows(InvalidIpc::class.java) { ipc.finish(exit) }
            assertNull(ipc.trustedCounters)
        }
    }

    @Test fun invalidStreamCannotResynchronizeOnNextMagic() {
        val ipc = CellularFullIpc(fullSelection(), 2)
        assertThrows(InvalidIpc::class.java) { feed(ipc, ByteArray(24)) }
        assertThrows(InvalidIpc::class.java) { feed(ipc, FullWire().ready()) }
    }

    @Test fun failedExitOrTrailingInputPermanentlyRevokesCounterTrust() {
        for (initialExit in listOf(0, 23)) {
            val w = FullWire(); val ipc = CellularFullIpc(fullSelection(), 2)
            feed(ipc, w.ready() + w.cap() + w.counters() + w.end())
            if (initialExit == 0) {
                ipc.finish(0)
                assertNotNull(ipc.trustedCounters)
                assertThrows(InvalidIpc::class.java) { feed(ipc, byteArrayOf(0)) }
            } else assertThrows(InvalidIpc::class.java) { ipc.finish(initialExit) }
            assertNull(ipc.trustedCounters)
            assertThrows(InvalidIpc::class.java) { ipc.finish(0) }
        }
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun nativeFakeTranscriptReachesAppByteForByte() {
        val path = System.getenv("CELLULAR_FULL_WIRE_FIXTURE")
        assumeTrue("Optional host C to Kotlin fixture", path != null)
        val bytes = File(path!!).readBytes()
        val ipc = CellularFullIpc(fullSelection(), 2); val records = mutableListOf<FullLogRecord>()
        feed(ipc, bytes, records = records); ipc.finish(0)
        assertEquals(7L, ipc.received)
        assertArrayEquals(fullRaw(), records[0].callbackBytes)
        assertArrayEquals(fullRaw(65535), records[5].callbackBytes)
        val sentinel = "fixture-private-identity-auth-body"
        assertEquals(sentinel, records[6].callbackBytes.copyOfRange(12, records[6].callbackBytes.size).decodeToString())
        assertFalse(records[6].toString().contains(sentinel))
        assertEquals(7L, ipc.trustedCounters!!.byCode.single().emitted)
    }
}

internal class FullFakeTransport : CellularFullTransport {
    private var bytes = ByteArray(0)
    override var alive = true
    var code = 0
    var closedControl = false
    var closedGrace = -1L
    var closesCleanly = true
    val controls = mutableListOf<ByteArray>()
    var onStart: () -> Unit = {}
    var onStop: (Int) -> Unit = {}
    var hideAvailableOnce = false
    fun emit(value: ByteArray) { bytes += value }
    override fun available(): Int {
        if (hideAvailableOnce) { hideAvailableOnce = false; return 0 }
        return bytes.size
    }
    override fun read(bytes: ByteArray, length: Int): Int {
        this.bytes.copyInto(bytes, 0, 0, length)
        this.bytes = this.bytes.copyOfRange(length, this.bytes.size)
        return length
    }
    override fun writeControl(bytes: ByteArray) {
        controls.add(bytes)
        when (bytes[5].toInt() and 0xff) {
            0x80 -> onStart()
            0x81 -> onStop(bytes.fullBuffer().getShort(24).toInt())
        }
    }
    override fun closeControl() { closedControl = true }
    override fun exitCode() = code
    override fun close(graceMillis: Long): Boolean { closedControl = true; closedGrace = graceMillis; return closesCleanly }
}

class CellularFullSessionTest {
    private val one = listOf(1L, 0, 0, 0, 0, 1, 1, 0, 0)
    private fun run(f: FullFakeTransport, stopAt: Long = 1000, record: (FullLogRecord) -> Unit = {}): CellularFullResult {
        var time = 0L
        return CellularFullSession(f, fullSelection(), 2, { time }, { 100 }, { time += 1000 },
            { if (time >= stopAt) FullStopReason.User else null }).run(record)
    }

    @Test fun stopDrainsLateCompleteRecordsBeforeTrustingCounters() {
        val f = FullFakeTransport(); val w = FullWire(); val records = mutableListOf<FullLogRecord>()
        f.emit(w.ready()); f.onStart = { f.emit(w.cap()) }
        f.onStop = {
            assertEquals(1, it)
            f.emit(w.record() + w.counters(one) + w.end(assigned = 1, emitted = 1)); f.alive = false
        }
        val result = run(f, record = records::add)
        assertArrayEquals(fullRaw(), records.single().callbackBytes)
        assertEquals(1L, result.received); assertEquals(0L, result.deliveryFailed)
        assertEquals(1L, result.helperFinal!!.byCode.single().emitted)
        assertFalse(result.unsafe); assertTrue(f.closedControl)
    }

    @Test fun storageFailureStopsButContinuesReceivingAndDoesNotMasqueradeAsPipeFailure() {
        val f = FullFakeTransport(); val w = FullWire()
        f.emit(w.ready()); f.onStart = { f.emit(w.cap() + w.record()) }
        f.onStop = {
            assertEquals(2, it)
            f.emit(w.record(id = 2) + w.counters(listOf(2L, 0, 0, 0, 0, 2, 2, 0, 0)) +
                w.end(reason = 8, assigned = 2, emitted = 2)); f.alive = false
        }
        val result = run(f, stopAt = Long.MAX_VALUE) { throw IOException("synthetic storage failure") }
        assertEquals(2L, result.received); assertEquals(2L, result.deliveryFailed)
        assertTrue(result.transportComplete); assertNotNull(result.helperFinal)
        assertEquals(FullEndReason.StorageError, result.end!!.reason)
    }

    @Test fun halfFrameAndNonzeroExitKeepPrefixButNeverTrustSnapshot() {
        for (half in listOf(false, true)) {
            val f = FullFakeTransport(); val w = FullWire()
            f.emit(w.ready()); f.onStart = {
                f.emit(w.cap() + w.record())
                f.emit(if (half) w.record(id = 2).copyOf(25) else w.counters(one) + w.end(assigned = 1, emitted = 1))
                f.alive = false; f.code = if (half) 0 else 23
            }
            val result = run(f)
            assertEquals(1L, result.received); assertNull(result.helperFinal)
            assertFalse(result.transportComplete); assertTrue(result.unsafe)
        }
    }

    @Test fun stopBeforeReadyNeverStartsAndHungCleanupHasOneTenSecondBudget() {
        val f = FullFakeTransport(); f.closesCleanly = false
        val result = run(f, stopAt = 0)
        assertTrue(f.controls.isEmpty()); assertTrue(f.closedControl)
        assertEquals(0L, f.closedGrace); assertTrue(result.unsafe); assertNull(result.helperFinal)
    }

    @Test fun stopDuringArchiveCreationNeverSubscribes() {
        val f = FullFakeTransport(); val wire = FullWire()
        var stop: FullStopReason? = null
        f.emit(wire.ready())
        f.onStart = { fail("Start sent after cancellation during archive creation") }
        f.onStop = {
            assertEquals(1, it)
            f.emit(wire.counters(rows = false) + wire.end(unsubscribe = 0, release = 0, deinit = 0))
            f.alive = false
        }
        val result = CellularFullSession(f, fullSelection(), 2, { 0 }, { 100 }, {}, { stop },
            onAnchor = { stop = FullStopReason.User }).run { fail("No records before Start") }
        assertFalse(result.startSent)
        assertFalse(result.unsafe)
        assertNull(result.capability)
        assertEquals(FullEndReason.UserStop, result.end!!.reason)
        assertEquals(1, f.controls.size)
        assertTrue(f.closedControl)
    }

    @Test fun virtualThirtyMinuteWindowDrainsInsteadOfSendingAnEarlyStop() {
        val f = FullFakeTransport(); val wire = FullWire()
        var now = 0L
        var emitted = 0L
        f.emit(wire.ready())
        f.onStart = { f.emit(wire.cap()) }
        f.onStop = { fail("App must allow the helper's time-limit End and drain") }
        val ids = mutableListOf<Long>()
        val result = CellularFullSession(f, fullSelection(), 2, { now }, { 100 }, pause = {
            now += 10_000
            emitted++
            f.emit(wire.record(id = emitted, time = now * 1_000_000))
            if (now == 1_800_000L) {
                f.emit(wire.counters(listOf(emitted, 0, 0, 0, 0, emitted, emitted, 0, 0)) +
                    wire.end(reason = 7, assigned = emitted, emitted = emitted))
                f.alive = false
            }
        }, stopRequested = { null }).run { ids += it.recordId }
        assertEquals((1L..180L).toList(), ids)
        assertEquals(180L, result.helperFinal!!.byCode.single().emitted)
        assertEquals(FullEndReason.TimeLimit, result.end!!.reason)
        assertFalse(result.unsafe)
        assertEquals(1, f.controls.size)
    }

    @Test fun childExitRaceDoesNotDiscardItsFinalPipeBytes() {
        val f = FullFakeTransport(); val w = FullWire()
        f.emit(w.ready()); f.onStart = {
            f.emit(w.cap() + w.record() + w.counters(one) + w.end(assigned = 1, emitted = 1))
            f.hideAvailableOnce = true
            f.alive = false
        }
        val result = run(f)
        assertTrue(result.transportComplete)
        assertEquals(1L, result.received)
        assertNotNull(result.helperFinal)
    }

    @Test fun falseCounterValidityDoesNotTurnZeroExitIntoTrustedTotals() {
        val f = FullFakeTransport(); val w = FullWire()
        f.emit(w.ready()); f.onStart = {
            f.emit(w.cap() + w.error(5, 5) + w.counters() + w.end(release = 2, valid = false)); f.alive = false
        }
        val result = run(f)
        assertTrue(result.transportComplete); assertNull(result.helperFinal); assertTrue(result.unsafe)
    }
}
