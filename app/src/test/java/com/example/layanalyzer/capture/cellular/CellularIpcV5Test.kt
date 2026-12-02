package com.example.layanalyzer.capture.cellular

import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Test

class CellularIpcV5Test {
    private val request = requireNotNull(requireNotNull(CellularSubscriptionSelection.selectAll()).resolveRequest())
    private val catalog = CellularSubscriptionCatalog.bundled
    private val sources = request.subscriptions
    private val sequence = intArrayOf(0)

    private fun frame(kind: Int, payload: ByteArray): ByteArray = ByteBuffer.allocate(24 + payload.size)
        .order(ByteOrder.LITTLE_ENDIAN).putInt(0x5049434c).put(5).put(kind.toByte()).putShort(0)
        .putInt(0x12345678).putLong(sequence[0]++.toLong()).putInt(payload.size).put(payload).array()

    private fun ready(digest: ByteArray = catalog.sha256Bytes, ids: List<Int> = request.availableNumericSourceIds.toList()): ByteArray {
        val b = ByteBuffer.allocate(68 + 2 * ids.size).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(1).putShort(1).putInt(catalog.version.toInt()).put(digest)
            .putShort(ids.size.toShort()).putShort(0)
        ids.forEach { b.putShort(it.toShort()) }
        val limits = catalog.limits
        return frame(0x10, b.putInt(limits.maxRecordBytes).putInt(limits.maxIpcFrameBytes)
            .putInt(limits.queueMaxRecords).putInt(limits.queueMaxBytes).putInt(limits.captureMaxSeconds)
            .putShort(limits.maxSources.toShort()).putShort(0).array())
    }

    private fun capability(failedId: Int? = null): ByteArray {
        val b = ByteBuffer.allocate(8 + 12 * sources.size).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(catalog.version.toInt()).putShort(sources.size.toShort()).putShort(0)
        sources.forEach { source ->
            val failed = source.numericSourceId == failedId
            b.putShort(source.numericSourceId.toShort()).putShort(source.code.toShort())
                .put(if (failed) 2 else 1).put(0).putShort(0).putInt(if (failed) 1002 else 1001)
        }
        return frame(0x11, b.array())
    }

    private fun record(id: Long = 1, sourceId: Int = sources.first().numericSourceId): ByteArray {
        val source = sources.single { it.numericSourceId == sourceId }
        val raw = ByteArray(40) { (it * 13 + 7).toByte() }
        ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).putShort(0, raw.size.toShort()).putShort(2, source.code.toShort())
        val b = ByteBuffer.allocate(32 + raw.size).order(ByteOrder.LITTLE_ENDIAN)
            .putLong(id).putLong(1000 + id).putShort(source.code.toShort()).putShort(0)
            .putShort(1).putShort(0).putShort(sourceId.toShort()).putShort(0).putInt(raw.size).put(raw)
        return frame(0x12, b.array())
    }

    private fun counters(includeRecord: Boolean = true): ByteArray {
        val b = ByteBuffer.allocate(64 + 80 * sources.size).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(sources.size.toShort()).putShort(0).putInt(0)
            .putLong(if (includeRecord) 1 else 0).putLong(0).putLong(0)
            .putLong(if (includeRecord) 1 else 0).putLong(if (includeRecord) 1 else 0)
            .putLong(if (includeRecord) 1 else 0).putLong(if (includeRecord) 72 else 0)
        sources.forEachIndexed { index, source ->
            b.putShort(source.numericSourceId.toShort()).putShort(0).putInt(0)
            val values = if (includeRecord && index == 0) listOf(1L, 0, 0, 0, 0, 1, 1, 0, 0) else List(9) { 0L }
            values.forEach(b::putLong)
        }
        return frame(0x13, b.array())
    }

    private fun end(valid: Boolean = true): ByteArray = frame(0x15, ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        .putShort(1).put(1).put(1).put(1).put(if (valid) 1 else 0).putShort(0).putLong(1).putLong(1).array())

    private fun consume(parser: CellularIpcV5, bytes: ByteArray, controls: MutableList<ByteArray>) {
        parser.feed(bytes) { if (it is CellularV5Ready) controls += parser.start() }
    }

    @Test fun v5FramesCanArriveOneByteAtATimeAndPreserveSourceAndRadioIdentity() {
        sequence[0] = 0
        val bytes = ready() + capability() + record() + counters() + end()
        val parser = CellularIpcV5(request, 1)
        val controls = mutableListOf<ByteArray>()
        bytes.forEach { consume(parser, byteArrayOf(it), controls) }
        parser.finish(0)
        assertEquals(request.numericSourceIds, parser.ready!!.availableNumericSourceIds)
        assertEquals(request.numericSourceIds.first(), parser.capability!!.subscriptions.first().numericSourceId)
        assertEquals(1, parser.receivedRecords)
        assertEquals(1, parser.trustedCounters!!.bySource.first().emitted)
        assertEquals(0x80, controls.single()[5].toInt() and 0xff) // Start is a control-direction frame.
        assertEquals(5, controls.single()[4].toInt())
        assertEquals(0, controls.single().size - 24 - (40 + 2 * request.numericSourceIds.size))

        val recordParser = CellularIpcV5(request, 1)
        val rows = mutableListOf<CellularV5LogRecord>()
        val other = mutableListOf<ByteArray>()
        sequence[0] = 0
        recordParser.feed(ready() + capability() + record()) {
            if (it is CellularV5Ready) other += recordParser.start()
            if (it is CellularV5LogRecord) rows += it
        }
        assertEquals(1, rows.size)
        assertEquals(request.numericSourceIds.first(), rows.single().numericSourceId)
        assertEquals(0, rows.single().radioSource)
        assertEquals(40, rows.single().callbackBytes.size)
    }

    @Test fun digestAndAvailableSourceSnapshotAreValidatedBeforeStart() {
        sequence[0] = 0
        val bad = ready(digest = ByteArray(32))
        val parser = CellularIpcV5(request, 1)
        assertThrows(InvalidIpc::class.java) { parser.feed(bad) {} }

        sequence[0] = 0
        val missing = ready(ids = request.availableNumericSourceIds.toList().dropLast(1))
        val second = CellularIpcV5(request, 1)
        assertThrows(InvalidIpc::class.java) { second.feed(missing) {} }
    }

    @Test fun partialCapabilityAcceptsOnlySuccessfulSourceRecords() {
        sequence[0] = 0
        val failedId = request.numericSourceIds.last()
        val parser = CellularIpcV5(request, 1)
        val controls = mutableListOf<ByteArray>()
        consume(parser, ready(), controls)
        parser.feed(capability(failedId)) {}
        assertEquals(2, parser.capability!!.subscriptions.last().status)

        sequence[0] = 2
        val invalid = record(id = 1, sourceId = failedId)
        assertThrows(InvalidIpc::class.java) { parser.feed(invalid) {} }
        assertNull(parser.trustedCounters)
    }

    @Test fun aCompleteEndIsRequiredForTrustedCounters() {
        sequence[0] = 0
        val parser = CellularIpcV5(request, 1)
        val controls = mutableListOf<ByteArray>()
        consume(parser, ready() + capability() + record() + counters(), controls)
        assertThrows(InvalidIpc::class.java) { parser.finish(0) }
        assertNull(parser.trustedCounters)
    }

    @Test fun invalidCounterSnapshotStaysDiagnosticWithoutGrantingTrust() {
        sequence[0] = 0
        val prefix = ready() + capability() + record()
        val malformedCounters = counters().also {
            ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putLong(24 + 64 + 8, 2)
        }
        val parser = CellularIpcV5(request, 1)
        val controls = mutableListOf<ByteArray>()
        consume(parser, prefix + malformedCounters + end(valid = false), controls)
        parser.finish(0)
        assertEquals(2, parser.diagnosticCounters!!.bySource.first().targetReceived)
        assertNull(parser.trustedCounters)
    }
}
