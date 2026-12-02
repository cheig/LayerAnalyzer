package com.example.layanalyzer.capture.cellular

import java.nio.ByteBuffer
import java.nio.ByteOrder

internal data class CellularV5Ready(
    val backend: Int,
    val catalogVersion: Long,
    val catalogSha256: String,
    val availableNumericSourceIds: List<Int>,
    val maxRecordBytes: Int,
    val maxFrameBytes: Int,
    val queueMaxRecords: Int,
    val queueMaxBytes: Int,
    val captureMaxSeconds: Int,
    val maxSources: Int
) : CellularV5Frame

internal data class CellularV5Subscription(
    val numericSourceId: Int,
    val code: Int,
    val status: Int,
    val result: Int
)

internal data class CellularV5Capability(val subscriptions: List<CellularV5Subscription>) : CellularV5Frame

internal class CellularV5LogRecord(
    val recordId: Long,
    val receivedBoottimeNanos: Long,
    val code: Int,
    val flags: Int,
    val backend: Int,
    val radioSource: Int,
    val numericSourceId: Int,
    val callbackBytes: ByteArray
) : CellularV5Frame

internal data class CellularV5SourceCounters(
    val numericSourceId: Int,
    val targetReceived: Long,
    val oversize: Long,
    val contentionDropped: Long,
    val queueRecordDropped: Long,
    val queueByteDropped: Long,
    val enqueued: Long,
    val emitted: Long,
    val writeFailed: Long,
    val cancelledQueued: Long
) {
    fun values() = listOf(targetReceived, oversize, contentionDropped, queueRecordDropped,
        queueByteDropped, enqueued, emitted, writeFailed, cancelledQueued)
}

internal data class CellularV5Counters(
    val callbacks: Long,
    val unassignable: Long,
    val excluded: Long,
    val lastAssignedRecordId: Long,
    val lastEmittedRecordId: Long,
    val queuePeakRecords: Long,
    val queuePeakBytes: Long,
    val bySource: List<CellularV5SourceCounters>
) : CellularV5Frame

internal data class CellularV5Error(val code: Int, val phase: Int, val numericSourceId: Int) : CellularV5Frame
internal data class CellularV5End(
    val reason: Int,
    val unsubscribe: Int,
    val release: Int,
    val deinit: Int,
    val countersValid: Boolean,
    val lastAssignedRecordId: Long,
    val lastEmittedRecordId: Long
) : CellularV5Frame {
    val cleanupConfirmed get() = listOf(unsubscribe, release, deinit).all { it == 0 || it == 1 }
}

internal sealed interface CellularV5Frame
internal enum class CellularV5StopReason { User, StorageError, Quota, AppShutdown, InvalidIpc }

/**
 * Strict, incremental parser for LCIP v5. v4 remains in CellularFullIpc and is
 * intentionally not guessed or upgraded based on frame contents.
 */
internal class CellularIpcV5(
    private val request: CellularSubscriptionRequest,
    private val expectedBackend: Int
) {
    private val header = ByteArray(24)
    private var headerUsed = 0
    private var payload = ByteArray(0)
    private var payloadUsed = 0
    private var kind = 0
    private var sessionId = 0
    private var sequence = 0L
    private var controlSequence = 0L
    private var started = false
    private var stopped = false
    private var finished = false
    private var failed = false
    private var errors = 0
    private var lastRecordId = 0L
    private var lastTime = 0L
    private var received = 0L
    private val receivedBySource = LongArray(request.numericSourceIds.size)

    var ready: CellularV5Ready? = null; private set
    var capability: CellularV5Capability? = null; private set
    var diagnosticCounters: CellularV5Counters? = null; private set
    var end: CellularV5End? = null; private set
    val trustedCounters: CellularV5Counters?
        get() = diagnosticCounters.takeIf { finished && !failed && end?.countersValid == true }
    val receivedRecords get() = received

    init {
        require(expectedBackend in 1..request.catalogBackendCount)
        require(request.numericSourceIds.isNotEmpty() && request.numericSourceIds.size <= request.catalogLimits.maxSources)
        require(request.subscriptions.all { backendNumber(it.backend) == expectedBackend })
    }

    fun start(consentVersion: Int = 1): ByteArray {
        wire(!failed && ready != null && !started && !stopped && end == null && consentVersion == CONSENT_VERSION)
        started = true
        val body = ByteBuffer.allocate(40 + 2 * request.numericSourceIds.size).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(request.catalogVersion.toInt()).put(request.catalogSha256.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
            .putShort(request.numericSourceIds.size.toShort()).putShort(consentVersion.toShort())
        request.numericSourceIds.forEach { body.putShort(it.toShort()) }
        return control(0x80, body.array())
    }

    fun stop(reason: CellularV5StopReason): ByteArray {
        wire(ready != null && !finished && !stopped && end == null)
        stopped = true
        return control(0x81, ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
            .putShort((reason.ordinal + 1).toShort()).putShort(0).array())
    }

    private fun control(type: Int, body: ByteArray): ByteArray {
        wire(controlSequence < Long.MAX_VALUE && sessionId != 0)
        return ByteBuffer.allocate(24 + body.size).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(0x5049434c).put(5).put(type.toByte()).putShort(0).putInt(sessionId)
            .putLong(controlSequence++).putInt(body.size).put(body).array()
    }

    fun feed(bytes: ByteArray, length: Int = bytes.size, onFrame: (CellularV5Frame) -> Unit) {
        try {
            wire(!failed && !finished && length in 0..bytes.size)
            var offset = 0
            while (offset < length) {
                wire(end == null)
                if (headerUsed < header.size) {
                    val n = minOf(length - offset, header.size - headerUsed)
                    bytes.copyInto(header, headerUsed, offset, offset + n)
                    headerUsed += n
                    offset += n
                    if (headerUsed < header.size) continue
                    readHeader()
                }
                val n = minOf(length - offset, payload.size - payloadUsed)
                bytes.copyInto(payload, payloadUsed, offset, offset + n)
                payloadUsed += n
                offset += n
                if (payloadUsed == payload.size) {
                    val frame = accept()
                    headerUsed = 0
                    onFrame(frame)
                }
            }
        } catch (error: InvalidIpc) {
            failed = true
            throw error
        }
    }

    private fun readHeader() {
        val b = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        wire(b.int == 0x5049434c && u8(b) == 5)
        kind = u8(b)
        wire(u16(b) == 0)
        val id = b.int
        wire(id != 0 && (ready == null || id == sessionId))
        wire(sequence < Long.MAX_VALUE && b.long == sequence++)
        sessionId = id
        val size = b.int
        wire(size in 0..(request.catalogLimits.maxIpcFrameBytes - 24))
        wire(when (kind) {
            0x10 -> ready == null && sequence == 1L && size in 70..(68 + 2 * request.catalogLimits.maxSources)
            0x11 -> ready != null && started && capability == null && size == 8 + 12 * request.numericSourceIds.size
            0x12 -> capability?.subscriptions?.any { it.status == 1 } == true && diagnosticCounters == null && size in 36..(32 + 65535)
            0x13 -> ready != null && diagnosticCounters == null && (!started || capability != null) &&
                size == 64 + 80 * if (started) request.numericSourceIds.size else 0
            0x14 -> ready != null && diagnosticCounters == null && errors < 32 && size == 8
            0x15 -> diagnosticCounters != null && size == 24
            else -> false
        })
        payload = ByteArray(size)
        payloadUsed = 0
    }

    private fun accept(): CellularV5Frame {
        val b = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN)
        return when (kind) {
            0x10 -> acceptReady(b)
            0x11 -> acceptCapability(b)
            0x12 -> acceptRecord(b)
            0x13 -> acceptCounters(b)
            0x14 -> acceptError(b)
            else -> acceptEnd(b)
        }
    }

    private fun acceptReady(b: ByteBuffer): CellularV5Ready {
        val backend = u16(b); wire(backend == expectedBackend && u16(b) == 1)
        val version = u32(b); val digest = ByteArray(32); b.get(digest)
        val count = u16(b); wire(u16(b) == 0 && count <= request.catalogLimits.maxSources && b.remaining() == 24 + 2 * count)
        val ids = List(count) { u16(b) }
        val catalog = CellularSubscriptionCatalog.bundled
        wire(ids == ids.distinct().sorted() && ids.all { id ->
            val source = catalog.byNumericId[id]
            source != null && source.requestable && backendNumber(source.backend) == backend
        })
        wire(request.numericSourceIds.all { it in ids })
        val values = List(5) { b.int.also { wire(it >= 0) } }
        val maxSources = u16(b); wire(u16(b) == 0)
        wire(version == request.catalogVersion && digest.contentEquals(request.catalogSha256Bytes))
        wire(maxSources == request.catalogLimits.maxSources && values == listOf(request.catalogLimits.maxRecordBytes,
            request.catalogLimits.maxIpcFrameBytes, request.catalogLimits.queueMaxRecords,
            request.catalogLimits.queueMaxBytes, request.catalogLimits.captureMaxSeconds))
        return CellularV5Ready(backend, version, digest.toHex(), ids, values[0], values[1], values[2], values[3], values[4], maxSources)
            .also { ready = it }
    }

    private fun acceptCapability(b: ByteBuffer): CellularV5Capability {
        wire(u32(b) == request.catalogVersion && u16(b) == request.numericSourceIds.size && u16(b) == 0)
        val rows = request.numericSourceIds.map { id ->
            wire(u16(b) == id)
            val code = u16(b); val status = u8(b); wire(u8(b) == 0 && u16(b) == 0)
            val result = b.int
            val source = request.subscriptions.single { it.numericSourceId == id }
            wire(code == source.code && when (status) {
                0 -> result == 0
                1 -> result == 1001
                2 -> result != 0 && result != 1001
                else -> false
            })
            CellularV5Subscription(id, code, status, result)
        }
        return CellularV5Capability(rows).also { capability = it }
    }

    private fun acceptRecord(b: ByteBuffer): CellularV5LogRecord {
        val id = count(b); val time = count(b); val code = u16(b); val flags = u16(b)
        val backend = u16(b); val radioSource = u16(b); val sourceId = u16(b)
        wire(u16(b) == 0)
        val size = b.int
        wire(id > lastRecordId && time >= lastTime && backend == ready!!.backend && size in 4..65535 && size == b.remaining())
        val sourceIndex = request.numericSourceIds.indexOf(sourceId)
        wire(sourceIndex >= 0)
        val subscription = capability!!.subscriptions[sourceIndex]
        wire(subscription.status == 1 && subscription.code == code && flags in 0..1)
        val raw = ByteArray(size); b.get(raw)
        val record = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val declared = u16(record)
        wire(u16(record) == code && flags == if (size < 12 || declared != size) 1 else 0)
        wire(received < Long.MAX_VALUE && receivedBySource[sourceIndex] < Long.MAX_VALUE)
        lastRecordId = id; lastTime = time; received++; receivedBySource[sourceIndex]++
        return CellularV5LogRecord(id, time, code, flags, backend, radioSource, sourceId, raw)
    }

    private fun acceptCounters(b: ByteBuffer): CellularV5Counters {
        val n = u16(b); wire(n == (if (started) request.numericSourceIds.size else 0) && u16(b) == 0 && b.int == 0)
        val callbacks = count(b); val unassignable = count(b); val excluded = count(b)
        val assigned = count(b); val emitted = count(b); val peakRecords = count(b); val peakBytes = count(b)
        wire(peakRecords <= request.catalogLimits.queueMaxRecords &&
            peakBytes <= request.catalogLimits.queueMaxBytes)
        val rows = (0 until n).map { index ->
            val sourceId = u16(b); wire(sourceId == request.numericSourceIds[index] && u16(b) == 0 && b.int == 0)
            val values = List(9) { count(b) }
            val row = CellularV5SourceCounters(sourceId, values[0], values[1], values[2], values[3], values[4],
                values[5], values[6], values[7], values[8])
            if (capability!!.subscriptions[index].status != 1) wire(row.values().all { it == 0L })
            row
        }
        val result = CellularV5Counters(callbacks, unassignable, excluded, assigned, emitted, peakRecords, peakBytes, rows)
        if (!started) wire(listOf(callbacks, unassignable, excluded, assigned, emitted, peakRecords, peakBytes).all { it == 0L })
        return result.also { diagnosticCounters = it }
    }

    private fun acceptError(b: ByteBuffer): CellularV5Error {
        val code = u16(b); val phase = u16(b); val id = u16(b)
        wire(code in 1..7 && phase in 1..5 && (id == 0 || started && id in request.numericSourceIds) && u16(b) == 0)
        errors++
        return CellularV5Error(code, phase, id)
    }

    private fun acceptEnd(b: ByteBuffer): CellularV5End {
        val reason = u16(b); val unsubscribe = u8(b); val release = u8(b); val deinit = u8(b); val valid = u8(b)
        wire(reason in 1..13 && unsubscribe in 0..3 && release in 0..3 && deinit in 0..3 && valid in 0..1 && u16(b) == 0)
        val assigned = count(b); val emitted = count(b); val counters = diagnosticCounters!!
        wire(assigned == counters.lastAssignedRecordId && emitted == counters.lastEmittedRecordId)
        val subscribed = capability?.subscriptions?.any { it.status == 1 } == true
        wire(if (subscribed) unsubscribe != 0 && release != 0 && deinit != 0 else unsubscribe == 0)
        if (!started) wire(release == 0 && deinit == 0)
        if (valid == 1) {
            wire(reason != 12 && reason != 13)
            wire(emitted == lastRecordId && assigned >= emitted)
            counters.bySource.forEachIndexed { index, row ->
                wire(reconciles(row.targetReceived, listOf(row.oversize, row.contentionDropped,
                    row.queueRecordDropped, row.queueByteDropped, row.enqueued)))
                wire(reconciles(row.enqueued, listOf(row.emitted, row.writeFailed, row.cancelledQueued)))
                wire(row.emitted == receivedBySource[index])
            }
            wire(reconciles(counters.callbacks, listOf(counters.unassignable, counters.excluded) +
                counters.bySource.map { it.targetReceived }))
            wire(reconciles(assigned, counters.bySource.flatMap { listOf(it.queueRecordDropped, it.queueByteDropped, it.enqueued) }))
        }
        return CellularV5End(reason, unsubscribe, release, deinit, valid == 1, assigned, emitted).also { end = it }
    }

    fun finish(exitCode: Int) {
        try {
            wire(!failed && !finished && headerUsed == 0 && end != null && exitCode == 0)
            finished = true
        } catch (error: InvalidIpc) {
            failed = true
            throw error
        }
    }

    private fun wire(ok: Boolean) { if (!ok) throw InvalidIpc() }
    private fun u8(b: ByteBuffer) = b.get().toInt() and 0xff
    private fun u16(b: ByteBuffer) = b.short.toInt() and 0xffff
    private fun u32(b: ByteBuffer): Long = b.int.toLong() and 0xffffffffL
    private fun count(b: ByteBuffer) = b.long.also { wire(it >= 0) }
    private fun reconciles(total: Long, parts: List<Long>): Boolean {
        var remaining = total
        for (part in parts) {
            if (part < 0 || part > remaining) return false
            remaining -= part
        }
        return remaining == 0L
    }
    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it.toInt() and 0xff) }
    private fun backendNumber(id: String) = CellularSubscriptionCatalog.bundled.backends.keys.indexOf(id) + 1

    private val CellularSubscriptionRequest.catalogSha256Bytes
        get() = catalogSha256.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private companion object { const val CONSENT_VERSION = 1 }
}
