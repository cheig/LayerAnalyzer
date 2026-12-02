package com.example.layanalyzer.capture.cellular

import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Test

class CellularV5SessionTest {
    private class Transport(private val bytes: ByteArray) : CellularFullTransport {
        private var offset = 0
        val controls = mutableListOf<ByteArray>()
        var controlClosed = false
        override val alive get() = offset < bytes.size
        override fun available() = bytes.size - offset
        override fun read(bytes: ByteArray, length: Int): Int {
            val count = minOf(length, this.bytes.size - offset)
            this.bytes.copyInto(bytes, 0, offset, offset + count)
            offset += count
            return count
        }
        override fun writeControl(bytes: ByteArray) { controls += bytes }
        override fun closeControl() { controlClosed = true }
        override fun exitCode() = 0
        override fun close(graceMillis: Long) = true
    }

    private val catalog = CellularSubscriptionCatalog.bundled
    private val request = requireNotNull(requireNotNull(CellularSubscriptionSelection.fromIds(listOf("lte.rrc.ota"))).resolveRequest())

    private fun transcript(digest: ByteArray = catalog.sha256Bytes): ByteArray {
        val source = request.subscriptions.single()
        val sequence = intArrayOf(0)
        fun frame(kind: Int, payload: ByteArray) = ByteBuffer.allocate(24 + payload.size).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(0x5049434c).put(5).put(kind.toByte()).putShort(0).putInt(0x12345678)
            .putLong(sequence[0]++.toLong()).putInt(payload.size).put(payload).array()
        val limits = catalog.limits
        val ready = ByteBuffer.allocate(68 + 2 * request.availableNumericSourceIds.size).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(1).putShort(1).putInt(catalog.version.toInt()).put(digest)
            .putShort(request.availableNumericSourceIds.size.toShort()).putShort(0)
        request.availableNumericSourceIds.sorted().forEach { ready.putShort(it.toShort()) }
        ready.putInt(limits.maxRecordBytes).putInt(limits.maxIpcFrameBytes).putInt(limits.queueMaxRecords)
            .putInt(limits.queueMaxBytes).putInt(limits.captureMaxSeconds).putShort(limits.maxSources.toShort()).putShort(0)
        val capability = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(catalog.version.toInt()).putShort(1).putShort(0)
            .putShort(source.numericSourceId.toShort()).putShort(source.code.toShort()).put(1).put(0).putShort(0).putInt(1001)
        val raw = ByteArray(16).also {
            ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putShort(0, it.size.toShort()).putShort(2, source.code.toShort())
        }
        val record = ByteBuffer.allocate(32 + raw.size).order(ByteOrder.LITTLE_ENDIAN)
            .putLong(1).putLong(1000).putShort(source.code.toShort()).putShort(0).putShort(1).putShort(0)
            .putShort(source.numericSourceId.toShort()).putShort(0).putInt(raw.size).put(raw)
        val counters = ByteBuffer.allocate(144).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(1).putShort(0).putInt(0).putLong(1).putLong(0).putLong(0)
            .putLong(1).putLong(1).putLong(1).putLong(48)
            .putShort(source.numericSourceId.toShort()).putShort(0).putInt(0)
        listOf(1L, 0, 0, 0, 0, 1, 1, 0, 0).forEach(counters::putLong)
        val end = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(1).put(1).put(1).put(1).put(1).putShort(0).putLong(1).putLong(1)
        return frame(0x10, ready.array()) + frame(0x11, capability.array()) + frame(0x12, record.array()) +
            frame(0x13, counters.array()) + frame(0x15, end.array())
    }

    @Test fun v5SessionStartsAfterReadyAndDeliversPerSourceRecordsAndFinalCounters() {
        val transport = Transport(transcript())
        var ready = 0
        var capability: CellularV5Capability? = null
        val records = mutableListOf<CellularV5LogRecord>()
        val result = CellularV5Session(transport, request, 1, { 100L }, {}, { null },
            onReady = { ready++ }, onCapability = { capability = it }).run(records::add)

        assertEquals(1, ready)
        assertEquals(listOf(0x80), transport.controls.map { it[5].toInt() and 0xff })
        assertEquals(1, capability!!.subscriptions.single().status)
        assertEquals(1, records.size)
        assertEquals(request.numericSourceIds.single(), records.single().numericSourceId)
        assertEquals(1L, result.received)
        assertEquals(1L, result.counters!!.bySource.single().emitted)
        assertTrue(result.transportComplete && result.helperExited && result.startSent)
        assertFalse(result.unsafe)
        assertTrue(transport.controlClosed)
    }

    @Test fun incompatibleCatalogStopsBeforeSendingStart() {
        val transport = Transport(transcript(ByteArray(32)))
        val result = CellularV5Session(transport, request, 1, { 100L }, {}, { null }).run { }
        assertTrue(result.invalidReady)
        assertFalse(result.startSent)
        assertTrue(transport.controls.isEmpty())
    }
}
