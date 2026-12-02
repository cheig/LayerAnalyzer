package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CellularRawRepository
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

class CellularRawStorageTest {
    private fun record(id: Long, size: Int = 40): FullLogRecord {
        val raw = ByteArray(size) { (it * 17 + 3).toByte() }
        ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).putShort(size.toShort()).putShort(0xb0c0.toShort())
        if (size > 26) { raw[12] = -1; raw[26] = 99 }
        return FullLogRecord(id, 1000 + id, 0xb0c0, if (size < 12) 1 else 0, 2, 0, raw)
    }
    private fun manifest() = CellularRawManifest("cell-full-${UUID.randomUUID()}", 2, listOf(CellularFullItem.Lte), RawClock(0, 0),
        subscriptionResults = listOf(FullSubscription(0xb0c0, 1, 1001)))
    private fun result(n: Long) = CellularFullResult(n, 0, FullCapability(listOf(FullSubscription(0xb0c0, 1, 1001))),
        FullCounters(n, 0, 0, n, n, 1, 72, listOf(FullCodeCounters(0xb0c0, n, 0, 0, 0, 0, n, n, 0, 0))),
        FullEnd(FullEndReason.UserStop, FullCleanup.Ok, FullCleanup.Ok, FullCleanup.Ok, true, n, n), true, true)

    @Test fun androidSyncRenameNoBackupAndRawOnlyHistory() {
        NativeTestSupport.awaitApplicationEngine()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val r = CellularRawRepository(context); val m = manifest()
        val keep = InstrumentationRegistry.getArguments().getString("CELLULAR_RAW_UI_FIXTURE") == "true"
        try {
            r.create(m).use { writer ->
                repeat(52) { i -> writer.append(record(i + 1L, if (i == 0) 65535 else 40)) }
                writer.finish(result(52))
            }
            val stored = r.read(m.captureId)
            assertEquals(true, stored.rawComplete); assertTrue(stored.complete); assertEquals(52L, stored.archived)
            assertTrue(r.directory(m.captureId).toPath().startsWith(context.noBackupFilesDir.toPath()))
            val history = r.history().single { it.cellularRaw?.captureId == m.captureId }
            assertEquals(0, history.frameCount); assertEquals(52L, history.cellularRaw!!.recordCount)
            assertEquals(50, r.page(m.captureId).size); assertEquals(2, r.page(m.captureId, 50).size)
            assertArrayEquals(record(1, 65535).callbackBytes, r.page(m.captureId).first().callbackBytes)
            assertTrue(r.directory(m.captureId).listFiles()!!.none { it.extension == "pcap" })
        } finally { if (!keep) r.purge(m.captureId) }
    }

    @Test fun androidInterruptedTailRecoveryAndStrictJson() {
        NativeTestSupport.awaitApplicationEngine()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val r = CellularRawRepository(context); val m = manifest()
        try {
            r.create(m).use { writer -> writer.append(record(1)); writer.append(record(2)) }
            val partial = r.asset(m.captureId, "raw-0001.lacd.partial")
            RandomAccessFile(partial, "rw").use { it.setLength(it.length() - 2) }
            val recovered = r.recover(m.captureId)
            assertEquals(1L, recovered.archived); assertEquals(false, recovered.rawComplete); assertNull(recovered.helperFinal)
            assertTrue(recovered.interrupted); assertFalse(recovered.complete)
            assertEquals(1, r.page(m.captureId).size)
            val text = CellularRawManifestCodec.encode(recovered)
            assertThrows(RawArchiveException::class.java) {
                CellularRawManifestCodec.decode(m.captureId, text.replace("\"schemaVersion\":3", "\"schemaVersion\":3,\"schemaVersion\":3"))
            }
        } finally { r.purge(m.captureId) }
    }

    @Test fun v5QuotaPreservesTheVerifiedPrefixWithoutFillingTheDevice() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val temp = Files.createTempDirectory(context.cacheDir.toPath(), "cellular-quota-").toFile()
        val legacy = File(temp, "captures").apply { assertTrue(mkdir()) }
        val repository = CellularRawRepository(temp, legacy)
        val source = CellularSubscriptionCatalog.bundled.byNumericId.getValue(1)
        val selection = CellularSubscriptionSelection.fromIds(listOf(source.subscriptionId))!!
        val initial = cellularRawManifestForV5("cell-full-${UUID.randomUUID()}", 2, selection.resolveRequest()!!, RawClock(0, 0))
        fun sample(id: Long): CellularV5LogRecord = record(id).let {
            CellularV5LogRecord(id, it.receivedBoottimeNanos, it.code, it.flags, it.backend, it.source,
                source.numericSourceId, it.callbackBytes)
        }
        val first = sample(1)
        val subtotal = File(legacy, "test-sparse-budget")
        try {
            // One record fits. The next append must open a second segment and recheck the budget.
            repository.create(initial, segmentLimit = 160).use { writer ->
                writer.capability(CellularV5Capability(listOf(CellularV5Subscription(source.numericSourceId, source.code, 1, 1001))))
                writer.append(first)
                // A hole-only file counts toward the app's logical budget without consuming that disk space.
                RandomAccessFile(subtotal, "rw").use { it.setLength(CellularRawLimits.HISTORY) }
                val rejected = assertThrows(RawArchiveException::class.java) { writer.append(sample(2)) }
                assertEquals(RawFailure.Quota, rejected.reason)
                assertEquals(FullStopReason.Quota, writer.stopReason)
                val counters = CellularV5Counters(2, 0, 0, 2, 2, 1, 72,
                    listOf(CellularV5SourceCounters(source.numericSourceId, 2, 0, 0, 0, 0, 2, 2, 0, 0)))
                val end = CellularV5End(FullEndReason.Quota.ordinal + 1, 1, 1, 1, true, 2, 2)
                assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) {
                    writer.finishV5(2, 1, counters, end, transportComplete = true, helperExited = true)
                }.reason)
            }
            assertTrue(subtotal.delete())
            val recovered = repository.recover(initial.captureId)
            assertEquals("quota", recovered.stopReason)
            assertTrue(recovered.finalized && recovered.interrupted)
            assertFalse(recovered.complete)
            assertEquals(false, recovered.rawComplete)
            assertEquals(1L, recovered.archived)
            assertArrayEquals(first.callbackBytes, repository.page(initial.captureId).single().callbackBytes)
        } finally {
            temp.deleteRecursively()
        }
    }

    @Test fun androidSymlinkCannotRedirectRawInputOrDeletion() {
        NativeTestSupport.awaitApplicationEngine()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val r = CellularRawRepository(context); val m = manifest()
        val outside = File.createTempFile("raw-outside-", ".bin", context.noBackupFilesDir)
        try {
            r.create(m).use { it.append(record(1)); it.finish(result(1)) }
            val target = r.asset(m.captureId, "raw-0001.lacd")
            Files.delete(target.toPath()); Files.createSymbolicLink(target.toPath(), outside.toPath())
            assertThrows(java.io.IOException::class.java) { r.page(m.captureId) }
            assertThrows(java.io.IOException::class.java) { r.purge(m.captureId) }
            assertTrue(outside.exists())
            Files.delete(target.toPath())
        } finally { r.purge(m.captureId); outside.delete() }
    }
}
