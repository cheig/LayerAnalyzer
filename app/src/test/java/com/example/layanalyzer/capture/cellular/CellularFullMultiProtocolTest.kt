package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import org.junit.Assert.*
import org.junit.Assume.assumeNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder

class CellularFullMultiProtocolTest {
    @get:Rule val temporary = TemporaryFolder()
    private fun buffer(size: Int) = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN)
    private fun selection(mask: Int) = CellularFullSelection.resolve(
        CellularFullItem.entries.filter { it.bit and mask != 0 }.map { it.id })!!

    private fun wire(selection: CellularFullSelection, failed: Set<Int> = emptySet()): Pair<ByteArray, List<ByteArray>> {
        val w = FullWire()
        val cap = buffer(8 + 8 * selection.codes.size).putInt(selection.mask)
            .putShort(selection.codes.size.toShort()).putShort(0)
        selection.codes.forEach { code -> cap.putShort(code.toShort())
            .put(if (code in failed) 2 else 1).put(0).putInt(if (code in failed) 1002 else 1001) }
        var bytes = w.ready() + w.frame(0x11, cap.array())
        val records = selection.codes.filter { it !in failed }.map { code ->
            if (code == 0xb0c0) LteFullFixtures.record().callbackBytes
            else fullRaw().apply { fullBuffer().putShort(2, code.toShort()); this[12] = -1 }
        }
        records.forEachIndexed { index, raw -> bytes += w.record(raw, index + 1L) }
        val n = records.size.toLong()
        val counters = buffer(64 + 80 * selection.codes.size).putShort(selection.codes.size.toShort()).putShort(0).putInt(0)
        listOf(n, 0L, 0L, n, n, if (n > 0) 1L else 0L, if (n > 0) 72L else 0L).forEach(counters::putLong)
        selection.codes.forEach { code ->
            val count = if (code in failed) 0L else 1L
            counters.putShort(code.toShort()).putShort(0).putInt(0)
            listOf(count, 0L, 0L, 0L, 0L, count, count, 0L, 0L).forEach(counters::putLong)
        }
        bytes += w.frame(0x13, counters.array()) + w.end(assigned = n, emitted = n,
            reason = if (n > 0) 1 else 4, unsubscribe = if (n > 0) 1 else 0)
        return bytes to records
    }

    @Test fun allSelectionsKeepCodeAttributionAndControlMask() {
        for (mask in 1..31) {
            val selection = selection(mask)
            val (bytes, expected) = wire(selection)
            val ipc = CellularFullIpc(selection, 2)
            val records = mutableListOf<FullLogRecord>()
            bytes.asList().chunked(17).forEach { chunk ->
                val part = chunk.toByteArray()
                ipc.feed(part, part.size) {
                    if (it is FullReady) assertEquals(mask, ipc.start(100).fullBuffer().getInt(24))
                    if (it is FullLogRecord) records += it
                }
            }
            ipc.finish(0)
            assertEquals(selection.codes, records.map { it.code })
            assertEquals(selection.codes, ipc.trustedCounters!!.byCode.map { it.code })
            expected.zip(records).forEach { (raw, record) -> assertArrayEquals(raw, record.callbackBytes) }
        }
    }

    @Test fun mixedAndNrOnlySessionsSurviveArchiveHistoryAndOfflineConversion() {
        for ((mask, failed) in listOf(31 to emptySet(), 31 to setOf(0xb0e3, 0x156e), 8 to emptySet(), 8 to setOf(0xb821))) {
            val selection = selection(mask)
            val (bytes, expected) = wire(selection, failed)
            val repository = CellularRawRepository(temporary.newFolder(), temporary.newFolder(),
                object : CellularRawIo() { override fun syncDirectory(directory: File) {} })
            val manifest = CellularRawManifest("cell-full-${UUID.randomUUID()}", 2, selection.items, LteFullFixtures.clock)
            val ipc = CellularFullIpc(selection, 2)
            val saved = repository.create(manifest).use { writer ->
                ipc.feed(bytes, bytes.size) {
                    when (it) {
                        is FullReady -> ipc.start(100)
                        is FullCapability -> writer.capability(it)
                        is FullLogRecord -> writer.append(it)
                        else -> Unit
                    }
                }
                ipc.finish(0)
                writer.finish(CellularFullResult(ipc.received, 0, ipc.capability, ipc.trustedCounters, ipc.end, true, true))
            }
            val converted = CellularLteConversion(repository).convert(saved.captureId)
            assertEquals(selection.items, repository.read(saved.captureId).selectedItems)
            assertEquals(failed.isEmpty(), converted.complete)
            assertEquals(expected.size.toLong(), converted.archived)
            assertEquals(if (mask and 1 != 0) 1L else 0L, converted.conversion.frameCount)
            assertEquals(converted.archived - converted.conversion.frameCount, converted.undecodedRecords)
            assertEquals(saved.rawSegments, converted.rawSegments)
            val records = repository.page(saved.captureId)
            expected.zip(records).forEach { (raw, record) -> assertArrayEquals(raw, record.callbackBytes) }
            assertEquals(expected.size, records.size)
            assertEquals(1, repository.history().size)
            if (mask == 8) assertTrue(converted.decodedArtifacts.isEmpty())
        }
    }

    @Test fun helperCapabilitiesAndFailedOrUnselectedRecordsCannotBroadenSelection() {
        val request = selection(8)
        val ipc = CellularFullIpc(request, 2)
        val w = FullWire()
        val ready = w.ready().also { it.fullBuffer().putInt(28, 1) }
        assertThrows(InvalidIpc::class.java) { ipc.feed(ready, ready.size) {} }
        for (status in listOf(1, 2)) {
            val parser = CellularFullIpc(request, 2)
            val wire = FullWire()
            val cap = buffer(16).putInt(8).putShort(1).putShort(0).putShort(0xb821.toShort())
                .put(status.toByte()).put(0).putInt(if (status == 1) 1001 else 1002).array()
            val prefix = wire.ready() + wire.frame(0x11, cap)
            parser.feed(prefix, prefix.size) { if (it is FullReady) parser.start(100) }
            val record = wire.record(fullRaw().apply { if (status == 2) fullBuffer().putShort(2, 0xb821.toShort()) })
            assertThrows(InvalidIpc::class.java) { parser.feed(record, record.size) {} }
        }
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun nativeAllCodeTranscriptReachesKotlinWithoutLosingRecords() {
        val path = System.getenv("CELLULAR_FULL_MULTI_WIRE_FIXTURE")
        assumeNotNull(path)
        val ipc = CellularFullIpc(selection(31), 2)
        val records = mutableListOf<FullLogRecord>()
        val bytes = File(path!!).readBytes()
        ipc.feed(bytes, bytes.size) {
            if (it is FullReady) ipc.start(0)
            if (it is FullLogRecord) records += it
        }
        ipc.finish(0)
        assertEquals(selection(31).codes, records.map { it.code })
        records.forEach { record ->
            val expected = fullRaw().apply { fullBuffer().putShort(2, record.code.toShort()); this[12] = -1 }
            assertArrayEquals(expected, record.callbackBytes)
        }
        assertEquals(11L, ipc.trustedCounters!!.byCode.sumOf { it.emitted })
    }
}
