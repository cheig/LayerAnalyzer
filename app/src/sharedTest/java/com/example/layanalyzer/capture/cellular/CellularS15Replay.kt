package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder.LITTLE_ENDIAN

internal class CellularS15Replay(private val partial: Boolean = false) {
    private val catalog = CellularSubscriptionCatalog.bundled
    private val sources = catalog.sources.filter { it.requestable }
    private val request = checkNotNull(CellularSubscriptionSelection.fromIds(sources.map { it.subscriptionId })?.resolveRequest())
    private val clock = CellularS15Fixture.clock
    val fixture = CellularS15Fixture.samples.filter { sample ->
        sample.id in request.numericSourceIds && (!partial || sample.id !in setOf(3, 67, 68))
    }
    private val samples = fixture + CellularS15Fixture.continuity
    val records = samples.mapIndexed { i, sample -> sample.record(i + 1L) } + fixture.mapIndexed { i, sample ->
        // One callback was assigned an ID but rejected by admission, before the boundary inputs.
        sample.record(samples.size + i + 1L + if (partial) 1 else 0, malformed = true)
    }
    val frameSamples get() = fixture.filter { it.dissector != null }
    fun frameNumber(sample: CellularS15Fixture.Sample) = frameSamples.indexOf(sample) + 1

    fun archive(repo: CellularRawRepository, onSaved: (FullLogRecord) -> Unit = {}): CellularRawManifest {
        val id = "cell-full-00112233-4455-6677-8899-aabbccddeeff"
        repo.create(cellularRawManifestForV5(id, 1, request, clock)).use { writer ->
            val transport = TranscriptTransport(transcript())
            val result = CellularV5Session(transport, request, 1, { 0 }, {}, { null },
                onCapability = writer::capability).run { record ->
                writer.append(record)
                onSaved(FullLogRecord(record.recordId, record.receivedBoottimeNanos, record.code, record.flags,
                    record.backend, record.radioSource, record.callbackBytes, record.numericSourceId))
            }
            check(transport.startSent && !result.unsafe && result.counters != null && result.received == records.size.toLong())
            writer.finishV5(result.received, result.deliveryFailed, result.counters, result.end,
                result.transportComplete, result.helperExited)
        }
        return CellularLteConversion(repo).convert(id)
    }

    private fun transcript(): ByteArray {
        val output = ByteArrayOutputStream()
        var sequence = 0L
        fun frame(type: Int, size: Int, payload: ByteBuffer.() -> Unit) {
            val buffer = ByteBuffer.allocate(24 + size).order(LITTLE_ENDIAN)
                .putInt(0x5049434c).put(5).put(type.toByte()).putShort(0).putInt(0x12345678)
                .putLong(sequence++).putInt(size)
            buffer.payload()
            check(!buffer.hasRemaining())
            output.write(buffer.array())
        }
        val ids = request.availableNumericSourceIds.sorted()
        val n = request.numericSourceIds.size
        val limits = catalog.limits
        frame(0x10, 68 + 2 * ids.size) {
            putShort(1).putShort(1).putInt(catalog.version.toInt()).put(catalog.sha256Bytes)
            putShort(ids.size.toShort()).putShort(0)
            ids.forEach { putShort(it.toShort()) }
            putInt(limits.maxRecordBytes).putInt(limits.maxIpcFrameBytes).putInt(limits.queueMaxRecords)
                .putInt(limits.queueMaxBytes).putInt(limits.captureMaxSeconds).putShort(limits.maxSources.toShort()).putShort(0)
        }
        frame(0x11, 8 + 12 * n) {
            putInt(catalog.version.toInt()).putShort(n.toShort()).putShort(0)
            request.subscriptions.forEach { source ->
                val (status, result) = when {
                    partial && source.numericSourceId == 3 -> 2 to 1002
                    partial && source.numericSourceId == 67 -> 0 to 0
                    else -> 1 to 1001
                }
                putShort(source.numericSourceId.toShort()).putShort(source.code.toShort()).put(status.toByte())
                    .put(0).putShort(0).putInt(result)
            }
        }
        records.forEach { r ->
            frame(0x12, 32 + r.callbackBytes.size) {
                putLong(r.recordId).putLong(r.receivedBoottimeNanos).putShort(r.code.toShort()).putShort(r.flags.toShort())
                    .putShort(r.backend.toShort()).putShort(r.source.toShort()).putShort(r.numericSourceId!!.toShort())
                    .putShort(0).putInt(r.callbackBytes.size).put(r.callbackBytes)
            }
        }
        val last = records.last().recordId
        frame(0x13, 64 + 80 * n) {
            putShort(n.toShort()).putShort(0).putInt(0).putLong(last).putLong(0).putLong(0)
                .putLong(last).putLong(last).putLong(1).putLong(records.maxOf { it.callbackBytes.size.toLong() })
            request.numericSourceIds.forEach { id ->
                val emitted = records.count { it.numericSourceId == id }.toLong()
                val drop = if (partial && id == 63) 1L else 0L
                putShort(id.toShort()).putShort(0).putInt(0)
                listOf(emitted + drop, 0, 0, drop, 0, emitted, emitted, 0, 0).forEach(::putLong)
            }
        }
        frame(0x15, 24) { putShort(1).put(1).put(1).put(1).put(1).putShort(0).putLong(last).putLong(last) }
        return output.toByteArray()
    }

    private class TranscriptTransport(private val bytes: ByteArray) : CellularFullTransport {
        private var offset = 0
        var startSent = false; private set
        override val alive get() = offset < bytes.size
        override fun available() = minOf(bytes.size - offset, 37)
        override fun read(bytes: ByteArray, length: Int): Int {
            this.bytes.copyInto(bytes, 0, offset, offset + length)
            offset += length
            return length
        }
        override fun writeControl(bytes: ByteArray) {
            check(!startSent && bytes[5].toInt() and 0xff == 0x80)
            startSent = true
        }
        override fun closeControl() = Unit
        override fun exitCode() = 0
        override fun close(graceMillis: Long) = true
    }
}
