package com.example.layanalyzer.capture.cellular

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Collections

internal enum class CellularFullItem(val id: String, val bit: Int, vararg codes: Int) {
    Lte("lte_rrc_full", 1, 0xb0c0),
    Eps("eps_nas_full", 2, 0xb0e2, 0xb0e3, 0xb0ec, 0xb0ed),
    Ims("ims_sip_full", 4, 0x156e),
    Nr("nr_rrc_full", 8, 0xb821),
    FiveGs("fivegs_nas_full", 16, 0xb800, 0xb801, 0xb80a, 0xb80b);

    val codes: List<Int> = Collections.unmodifiableList(codes.toList())
}

internal class CellularFullSelection private constructor(val items: List<CellularFullItem>) {
    val mask = items.fold(0) { bits, item -> bits or item.bit }
    val codes: List<Int> = Collections.unmodifiableList(items.flatMap { it.codes.toList() })

    companion object {
        const val AVAILABLE_MASK = 31
        fun resolve(ids: Collection<String>): CellularFullSelection? {
            if (ids.isEmpty() || ids.toSet().size != ids.size) return null
            val items = CellularFullItem.entries.filter { it.id in ids }
            if (items.size != ids.size || items.any { it.bit and AVAILABLE_MASK == 0 }) return null
            return CellularFullSelection(Collections.unmodifiableList(items))
        }
    }
}

internal sealed interface CellularFullFrame
internal data class FullReady(val backend: Int, val availableMask: Int) : CellularFullFrame
internal data class FullSubscription(val code: Int, val status: Int, val result: Int)
internal data class FullCapability(val subscriptions: List<FullSubscription>) : CellularFullFrame
internal class FullLogRecord(
    val recordId: Long, val receivedBoottimeNanos: Long, val code: Int, val flags: Int,
    val backend: Int, val source: Int, val callbackBytes: ByteArray, val numericSourceId: Int? = null
) : CellularFullFrame
internal data class FullCodeCounters(
    val code: Int, val targetReceived: Long, val oversize: Long, val contentionDropped: Long,
    val queueRecordDropped: Long, val queueByteDropped: Long, val enqueued: Long,
    val emitted: Long, val writeFailed: Long, val cancelledQueued: Long
) {
    internal fun values() = listOf(targetReceived, oversize, contentionDropped, queueRecordDropped,
        queueByteDropped, enqueued, emitted, writeFailed, cancelledQueued)
}
internal data class FullCounters(
    val callbacks: Long, val unassignable: Long, val excluded: Long,
    val lastAssignedRecordId: Long, val lastEmittedRecordId: Long,
    val queuePeakRecords: Long, val queuePeakBytes: Long, val byCode: List<FullCodeCounters>
) : CellularFullFrame
internal data class FullError(val code: Int, val phase: Int, val logCode: Int) : CellularFullFrame
internal enum class FullStopReason { User, StorageError, Quota, AppShutdown, InvalidIpc }
internal enum class FullEndReason {
    UserStop, ParentEof, Signal, BackendError, BadControl, OutputError, TimeLimit,
    StorageError, Quota, AppShutdown, InvalidIpc, ClockError, CounterOverflow
}
internal enum class FullCleanup { NotNeeded, Ok, Failed, Unknown }
internal data class FullEnd(
    val reason: FullEndReason, val unsubscribe: FullCleanup, val release: FullCleanup,
    val deinit: FullCleanup, val countersValid: Boolean,
    val lastAssignedRecordId: Long, val lastEmittedRecordId: Long
) : CellularFullFrame {
    val cleanupConfirmed get() = listOf(unsubscribe, release, deinit).all { it == FullCleanup.Ok || it == FullCleanup.NotNeeded }
}

private fun requireWire(ok: Boolean) { if (!ok) throw InvalidIpc() }
private fun ByteArray.le() = ByteBuffer.wrap(this).order(ByteOrder.LITTLE_ENDIAN)
private fun ByteBuffer.u16() = short.toInt() and 0xffff
private fun ByteBuffer.u8() = get().toInt() and 0xff
private fun ByteBuffer.count() = long.also { requireWire(it >= 0) }
private fun reconcile(total: Long, parts: List<Long>) {
    var remaining = total
    for (part in parts) { requireWire(part in 0..remaining); remaining -= part }
    requireWire(remaining == 0L)
}

internal class CellularFullIpc(private val selection: CellularFullSelection, private val expectedBackend: Int) {
    private val header = ByteArray(24)
    private var headerUsed = 0
    private var payload = ByteArray(0)
    private var payloadUsed = 0
    private var kind = 0
    private var session = 0
    private var sequence = 0L
    private var controlSequence = 0L
    private var started = false
    private var stopped = false
    private var anchor = 0L
    private var lastTime = 0L
    private var lastId = 0L
    private var errors = 0
    private var failed = false
    private var finished = false
    private val byCodeReceived = LongArray(selection.codes.size)
    var ready: FullReady? = null; private set
    var capability: FullCapability? = null; private set
    var diagnosticCounters: FullCounters? = null; private set
    var end: FullEnd? = null; private set
    var received = 0L; private set
    val trustedCounters: FullCounters? get() = diagnosticCounters.takeIf { !failed && finished && end?.countersValid == true }

    init { require(expectedBackend in 1..2) }

    fun start(boottimeStartNanos: Long): ByteArray {
        requireWire(!failed && ready != null && !started && !stopped && end == null && boottimeStartNanos >= 0)
        started = true
        anchor = boottimeStartNanos
        lastTime = anchor
        return control(0x80, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(selection.mask).putShort(1).putShort(0).array())
    }

    fun stop(reason: FullStopReason): ByteArray {
        requireWire(ready != null && !finished && end == null)
        stopped = true
        return control(0x81, ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
            .putShort((reason.ordinal + 1).toShort()).putShort(0).array())
    }

    private fun control(type: Int, bytes: ByteArray): ByteArray {
        requireWire(controlSequence < Long.MAX_VALUE)
        return ByteBuffer.allocate(24 + bytes.size).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(0x5049434c).put(4).put(type.toByte()).putShort(0).putInt(session)
            .putLong(controlSequence++).putInt(bytes.size).put(bytes).array()
    }

    fun feed(bytes: ByteArray, length: Int, onFrame: (CellularFullFrame) -> Unit) {
        try {
            requireWire(!failed && !finished && length in 0..bytes.size)
            var offset = 0
            while (offset < length) {
                requireWire(end == null)
                if (headerUsed < header.size) {
                    val n = minOf(length - offset, header.size - headerUsed)
                    bytes.copyInto(header, headerUsed, offset, offset + n)
                    headerUsed += n; offset += n
                    if (headerUsed < header.size) continue
                    readHeader()
                }
                val n = minOf(length - offset, payload.size - payloadUsed)
                bytes.copyInto(payload, payloadUsed, offset, offset + n)
                offset += n; payloadUsed += n
                if (payloadUsed == payload.size) {
                    val frame = accept()
                    headerUsed = 0
                    onFrame(frame)
                }
            }
        } catch (e: InvalidIpc) {
            failed = true
            throw e
        }
    }

    private fun readHeader() {
        val h = header.le()
        requireWire(h.int == 0x5049434c && h.u8() == 4)
        kind = h.u8()
        requireWire(h.u16() == 0)
        val id = h.int
        requireWire(id != 0 && (ready == null || id == session))
        requireWire(sequence < Long.MAX_VALUE && h.long == sequence++)
        session = id
        val size = h.int
        requireWire(size in 0..(131072 - 24))
        requireWire(when (kind) {
            0x10 -> ready == null && sequence == 1L && size == 32
            0x11 -> ready != null && started && capability == null && diagnosticCounters == null &&
                size == 8 + 8 * selection.codes.size
            0x12 -> capability?.subscriptions?.any { it.status == 1 } == true && diagnosticCounters == null && size in 36..65567
            0x13 -> ready != null && diagnosticCounters == null && (!started || capability != null) &&
                size == 64 + 80 * (if (started) selection.codes.size else 0)
            0x14 -> ready != null && diagnosticCounters == null && errors < 32 && size == 8
            0x15 -> diagnosticCounters != null && size == 24
            else -> false
        })
        payload = ByteArray(size)
        payloadUsed = 0
    }

    private fun accept(): CellularFullFrame {
        val b = payload.le()
        return when (kind) {
            0x10 -> {
                val backend = b.u16()
                requireWire(backend == expectedBackend && b.u16() == 1)
                val available = b.int
                requireWire(available != 0 && available and CellularFullSelection.AVAILABLE_MASK.inv() == 0 &&
                    selection.mask and available == selection.mask)
                for (limit in listOf(65535, 131072, 128, 4194304, 1800)) requireWire(b.int == limit)
                requireWire(b.u16() == 1 && b.u16() == 0)
                FullReady(backend, available).also { ready = it }
            }
            0x11 -> {
                requireWire(b.int == selection.mask && b.u16() == selection.codes.size && b.u16() == 0)
                val subscriptions = selection.codes.map { code ->
                    requireWire(b.u16() == code)
                    val status = b.u8()
                    requireWire(b.u8() == 0)
                    val result = b.int
                    requireWire(when (status) { 0 -> result == 0; 1 -> result == 1001; 2 -> result != 1001; else -> false })
                    FullSubscription(code, status, result)
                }
                FullCapability(subscriptions).also { capability = it }
            }
            0x12 -> {
                val id = b.count(); val time = b.count(); val code = b.u16(); val flags = b.u16()
                val backend = b.u16(); val source = b.u16(); val size = b.int
                requireWire(b.int == 0 && size in 4..65535 && size == b.remaining())
                requireWire(id > lastId && time >= lastTime && time >= anchor)
                requireWire(backend == ready!!.backend && source == 0 && flags in 0..1)
                val index = selection.codes.indexOf(code)
                requireWire(index >= 0 && capability!!.subscriptions[index].status == 1)
                val raw = ByteArray(size); b.get(raw)
                val r = raw.le()
                val declared = r.u16()
                requireWire(r.u16() == code && flags == if (size < 12 || declared != size) 1 else 0)
                requireWire(received < Long.MAX_VALUE && byCodeReceived[index] < Long.MAX_VALUE)
                lastId = id; lastTime = time; received++; byCodeReceived[index]++
                FullLogRecord(id, time, code, flags, backend, source, raw)
            }
            0x13 -> {
                val n = b.u16()
                requireWire(n == (if (started) selection.codes.size else 0) && b.u16() == 0 && b.int == 0)
                val callbacks = b.count(); val unassignable = b.count(); val excluded = b.count()
                val assigned = b.count(); val emitted = b.count(); val peakRecords = b.count(); val peakBytes = b.count()
                requireWire(emitted == lastId && assigned >= emitted && peakRecords <= 128 && peakBytes <= 4194304)
                val rows = (0 until n).map { index ->
                    val code = b.u16()
                    requireWire(code == selection.codes[index] && b.u16() == 0 && b.int == 0)
                    FullCodeCounters(code, b.count(), b.count(), b.count(), b.count(), b.count(), b.count(), b.count(), b.count(), b.count())
                        .also { if (capability!!.subscriptions[index].status != 1) requireWire(it.values().all { value -> value == 0L }) }
                }
                FullCounters(callbacks, unassignable, excluded, assigned, emitted, peakRecords, peakBytes, rows).also {
                    if (!started) requireWire(listOf(callbacks, unassignable, excluded, assigned, emitted, peakRecords, peakBytes).all { value -> value == 0L })
                    diagnosticCounters = it
                }
            }
            0x14 -> {
                val code = b.u16(); val phase = b.u16(); val logCode = b.u16()
                requireWire(code in 1..7 && phase in 1..5 && (logCode == 0 || started && logCode in selection.codes) && b.u16() == 0)
                errors++
                FullError(code, phase, logCode)
            }
            else -> {
                val reason = b.u16(); val unsubscribe = b.u8(); val release = b.u8(); val deinit = b.u8(); val valid = b.u8()
                requireWire(reason in 1..13 && unsubscribe in 0..3 && release in 0..3 && deinit in 0..3 && valid in 0..1 && b.u16() == 0)
                val assigned = b.count(); val emitted = b.count()
                val counters = diagnosticCounters!!
                requireWire(assigned == counters.lastAssignedRecordId && emitted == counters.lastEmittedRecordId && emitted == lastId)
                val subscribed = capability?.subscriptions?.any { it.status == 1 } == true
                requireWire(if (subscribed) unsubscribe != 0 && release != 0 && deinit != 0 else unsubscribe == 0)
                if (!started) requireWire(release == 0 && deinit == 0)
                if (valid == 1) {
                    requireWire(reason != 12 && reason != 13)
                    reconcile(counters.callbacks, listOf(counters.unassignable, counters.excluded) + counters.byCode.map { it.targetReceived })
                    reconcile(assigned, counters.byCode.flatMap { listOf(it.queueRecordDropped, it.queueByteDropped, it.enqueued) })
                    counters.byCode.forEachIndexed { index, row ->
                        reconcile(row.targetReceived, listOf(row.oversize, row.contentionDropped, row.queueRecordDropped, row.queueByteDropped, row.enqueued))
                        reconcile(row.enqueued, listOf(row.emitted, row.writeFailed, row.cancelledQueued))
                        requireWire(row.emitted == byCodeReceived[index])
                    }
                }
                FullEnd(FullEndReason.entries[reason - 1], FullCleanup.entries[unsubscribe], FullCleanup.entries[release],
                    FullCleanup.entries[deinit], valid == 1, assigned, emitted).also { end = it }
            }
        }
    }

    fun finish(exitCode: Int) {
        try {
            requireWire(!failed && !finished && headerUsed == 0 && end != null && exitCode == 0)
            finished = true
        } catch (e: InvalidIpc) {
            failed = true
            throw e
        }
    }
}
