package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

/** Synthetic mixed records only, including one failed EPS code; never subscribes to modem logs. */
class CellularFullMultiProtocolStorageTest {
    @Test fun androidMixedArchiveKeepsEverySuccessfulCodeAndReportsPartialSubscription() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val repository = CellularRawRepository(context)
        val codes = CellularFullItem.entries.flatMap { it.codes }
        val failed = 0xb0e3
        val cap = FullCapability(codes.map { FullSubscription(it, if (it == failed) 2 else 1, if (it == failed) 1002 else 1001) })
        val records = codes.filter { it != failed }.mapIndexed { index, code ->
            if (code == 0xb0c0) LteFullFixtures.record(index + 1L)
            else {
                val body = "synthetic-full-record-$code".toByteArray()
                val bytes = ByteBuffer.allocate(12 + body.size).order(ByteOrder.LITTLE_ENDIAN)
                    .putShort((12 + body.size).toShort()).putShort(code.toShort()).putLong(0).put(body).array()
                FullLogRecord(index + 1L, LteFullFixtures.clock.boottimeStartNanos + (index + 1L) * 1234567,
                    code, 0, 2, 0, bytes)
            }
        }
        val count = records.size.toLong()
        val result = CellularFullResult(count, 0, cap,
            FullCounters(count, 0, 0, count, count, 1, 128, codes.map { code ->
                val n = if (code == failed) 0L else 1L
                FullCodeCounters(code, n, 0, 0, 0, 0, n, n, 0, 0)
            }), FullEnd(FullEndReason.UserStop, FullCleanup.Ok, FullCleanup.Ok, FullCleanup.Ok, true, count, count), true, true)
        val manifest = CellularRawManifest("cell-full-${UUID.randomUUID()}", 2, CellularFullItem.entries.toList(), LteFullFixtures.clock)
        try {
            repository.create(manifest).use { writer ->
                writer.capability(cap)
                records.forEach(writer::append)
                writer.finish(result)
            }
            val converted = CellularLteConversion(repository).convert(manifest.captureId)
            assertEquals(true, converted.rawComplete)
            assertFalse(converted.complete)
            assertEquals(10L, converted.archived)
            assertEquals(1L, converted.conversion.frameCount)
            assertEquals(9L, converted.undecodedRecords)
            assertEquals(cap.subscriptions, repository.read(manifest.captureId).subscriptionResults)
            val actual = repository.page(manifest.captureId)
            assertEquals(records.map { it.code }, actual.map { it.code })
            records.zip(actual).forEach { (expected, received) -> assertArrayEquals(expected.callbackBytes, received.callbackBytes) }
            assertEquals(10, repository.recordStatuses(manifest.captureId, records.map { it.recordId }.toSet()).size)
            assertEquals(1, repository.history().single { it.cellularRaw?.captureId == manifest.captureId }.frameCount)
        } finally { repository.purge(manifest.captureId) }
    }
}
