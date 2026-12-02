package com.example.layanalyzer.capture.cellular

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder

internal enum class CellularProfile(val mask: Int) { Lte(1), Ims(2), Both(3) }
internal data class Capability(val requested: Int, val lteResult: Int, val imsResult: Int) {
    val active = (if (lteResult == 1001) 1 else 0) or (if (imsResult == 1001) 2 else 0)
    val partial: Boolean get() = active != 0 && active != requested
}
internal data class RejectReasons(
    val envelope: Long, val lteLength: Long, val lteVersion: Long, val lteChannel: Long, val lteSegment: Long,
    val imsLength: Long, val imsVersion: Long, val imsTerminators: Long, val imsStartLine: Long, val imsHeadersBody: Long
)
internal data class CellularCounters(
    val received: Long,
    val rejected: Long,
    val excluded: Long,
    val imsUnclassified: Long,
    val queueDropped: Long,
    val writeFailed: Long,
    val cancelledQueued: Long,
    val emitted: Long,
    val imsReceived: Long,
    val reasons: RejectReasons? = null
) {
    val imsClassified get() = imsReceived - imsUnclassified
}
internal enum class CellularEndReason { Stop, ParentEof, Signal, BackendError, BadControl, OutputError, TimeLimit }
internal data class CellularEnd(val reason: CellularEndReason, val clean: Boolean)
internal class InvalidIpc : IOException("Invalid cellular IPC")
private fun valid(ok: Boolean) { if (!ok) throw InvalidIpc() }
private fun ByteArray.littleEndian() = ByteBuffer.wrap(this).order(ByteOrder.LITTLE_ENDIAN)

/** Incremental so a stalled partial header/body cannot block the stop deadline. */
internal class CellularIpc(private val profile: CellularProfile) {
    private val header = ByteArray(18)
    private var headerUsed = 0
    private var payload = ByteArray(0)
    private var used = 0
    private var session = 0
    private var sequence = 0
    private var kind = 0
    var ready = false; private set
    var capability: Capability? = null; private set
    var counters: CellularCounters? = null; private set
    var packets = 0L; private set
    private var summaries = 0L
    var lastSummary: SipSummary? = null; private set
    var end: CellularEnd? = null; private set
    private val errors = mutableSetOf<Int>()
    var lastTimestamp = 0L; private set

    fun feed(bytes: ByteArray, length: Int, onFrame: (Int, ByteArray) -> Unit) {
        valid(length in 0..bytes.size)
        var offset = 0
        while (offset < length) {
            valid(end == null)
            if (headerUsed < header.size) {
                val n = minOf(length - offset, header.size - headerUsed)
                bytes.copyInto(header, headerUsed, offset, offset + n)
                headerUsed += n
                offset += n
                if (headerUsed < header.size) continue
                val h = header.littleEndian()
                valid(h.int == 0x5049434c && h.get().toInt() == 3)
                kind = h.get().toInt()
                val id = h.int
                valid((!ready || id == session) && h.int == sequence++)
                session = id
                val size = h.int
                valid(when (kind) {
                    1 -> !ready && size == 0
                    2 -> ready && capability == null && errors.isEmpty() && counters == null && size == 9
                    3 -> capability?.active?.and(1) == 1 && errors.isEmpty() && counters == null && size in 9..(8 + LteRrcFrame.MAX_PDU)
                    4 -> capability?.active?.and(2) == 2 && errors.isEmpty() && counters == null && size == 10
                    5 -> ready && counters == null && size == 19 * 8
                    6 -> ready && counters == null && size == 1
                    7 -> counters != null && size == 2
                    else -> false
                })
                payload = ByteArray(size)
                used = 0
            }
            val n = minOf(length - offset, payload.size - used)
            bytes.copyInto(payload, used, offset, offset + n)
            offset += n
            used += n
            if (used == payload.size) {
                accept()
                onFrame(kind, payload)
                headerUsed = 0
            }
        }
    }

    private fun accept() {
        val b = payload.littleEndian()
        when (kind) {
            1 -> ready = true
            2 -> {
                val c = Capability(b.get().toInt(), b.int, b.int)
                valid(c.requested == profile.mask && (c.requested and 1 != 0 || c.lteResult == 0) &&
                    (c.requested and 2 != 0 || c.imsResult == 0))
                capability = c
            }
            3, 4 -> {
                val timestamp = b.long
                valid(timestamp >= lastTimestamp)
                if (kind == 4) {
                    lastSummary = SipSummary.fromWire(b.short.toInt())
                    summaries++
                }
                lastTimestamp = timestamp
                packets++
            }
            5 -> {
                val c = CellularCounters(b.long, b.long, b.long, b.long, b.long, b.long, b.long, b.long, b.long)
                val categories = listOf(c.rejected, c.excluded, c.imsUnclassified, c.queueDropped,
                    c.writeFailed, c.cancelledQueued, c.emitted)
                valid(c.received >= 0 && categories.all { it >= 0 } && c.emitted == packets)
                var remaining = c.received
                categories.forEach { valid(it <= remaining); remaining -= it }
                valid(remaining == 0L)
                valid(c.imsReceived in c.imsUnclassified..c.received)
                valid(c.imsReceived == 0L || capability?.active?.and(2) == 2)
                valid(c.imsClassified in summaries..(summaries + c.queueDropped + c.writeFailed + c.cancelledQueued))
                val r = RejectReasons(b.long, b.long, b.long, b.long, b.long, b.long, b.long, b.long, b.long, b.long)
                fun reconcile(total: Long, vararg parts: Long) {
                    var left = total
                    parts.forEach { valid(it in 0..left); left -= it }
                    valid(left == 0L)
                }
                reconcile(c.rejected, r.envelope, r.lteLength, r.lteVersion, r.lteChannel, r.lteSegment)
                reconcile(c.imsUnclassified, r.imsLength, r.imsVersion, r.imsTerminators, r.imsStartLine, r.imsHeadersBody)
                counters = c.copy(reasons = r)
            }
            6 -> {
                val error = b.get().toInt()
                valid(error in 3..7 && errors.add(error))
            }
            7 -> {
                val reason = b.get().toInt()
                val clean = b.get().toInt()
                valid(reason in 0..6 && clean in 0..1)
                val expectedErrors = mutableSetOf<Int>()
                if (reason >= 3) expectedErrors.add(reason)
                if (clean == 0) expectedErrors.add(7)
                valid(errors == expectedErrors)
                valid(capability?.active != 0 || reason == CellularEndReason.BackendError.ordinal)
                end = CellularEnd(CellularEndReason.entries[reason], clean == 1)
            }
        }
    }

    fun finish() { valid(headerUsed == 0 && end != null) }
}
