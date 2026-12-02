package com.example.layanalyzer.data

import com.example.layanalyzer.capture.cellular.RawArchiveException
import com.example.layanalyzer.capture.cellular.RawFailure
import java.io.ByteArrayOutputStream
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.StringReader
import java.util.zip.GZIPOutputStream
import org.junit.Assert.*
import org.junit.Test

class CellularStructuredInputTest {
    private fun gzip(bytes: ByteArray) = ByteArrayOutputStream().also { output ->
        GZIPOutputStream(output).use { it.write(bytes) }
    }.toByteArray()

    @Test fun compressedAndLegacyRowsMatchAcrossBufferBoundaries() {
        val text = "小区\n" + "x".repeat(8191) + "\n" + "y".repeat(16384) + "\n"
        for (compressed in listOf(false, true)) {
            val bytes = text.toByteArray()
            val stored = if (compressed) gzip(bytes) else bytes
            boundedCellularStructuredInput(stored.inputStream(), compressed, CellularStructuredBudget(bytes.size.toLong())).reader().use {
                val rows = BoundedCellularLines(it, 16384)
                assertEquals("小区", rows.next())
                assertEquals("x".repeat(8191), rows.next())
                assertEquals("y".repeat(16384), rows.next())
                assertNull(rows.next())
                assertNull(rows.next())
            }
        }
    }

    @Test fun expandedLimitAndTruncatedCompressedInputAreRejected() {
        val packed = gzip(ByteArray(100_000) { 65 })
        assertTrue(packed.size < 1024)
        assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) {
            boundedCellularStructuredInput(packed.inputStream(), true, CellularStructuredBudget(1024)).use { it.readBytes() }
        }.reason)
        assertThrows(java.io.IOException::class.java) {
            boundedCellularStructuredInput(packed.copyOf(packed.size - 5).inputStream(), true).use { it.readBytes() }
        }
    }

    @Test fun linesRequireTerminatorAndEnforceLimitIncludingAtChunkEdges() {
        for (size in listOf(0, 8191, 8192, 8193, 16384)) {
            val row = "a".repeat(size)
            assertEquals(row, BoundedCellularLines(StringReader("$row\n"), size).next())
            assertThrows(RawArchiveException::class.java) {
                BoundedCellularLines(StringReader("${row}b\n"), size).next()
            }
            if (size > 0) assertThrows(RawArchiveException::class.java) {
                BoundedCellularLines(StringReader(row), size).next()
            }
        }
    }

    @Test fun interleavedSingleAndBulkReadsChargeOneBudgetWithoutRefundOnClose() {
        val budget = CellularStructuredBudget(5)
        boundedCellularStructuredInput(gzip(byteArrayOf(1, 2, 3)).inputStream(), true, budget).use { first ->
            boundedCellularStructuredInput(byteArrayOf(4, 5, 6).inputStream(), false, budget).use { second ->
                assertEquals(1, first.read())
                val bytes = ByteArray(3)
                assertEquals(2, first.read(bytes))
                assertEquals(2, bytes[0].toInt())
                assertEquals(3, bytes[1].toInt())
                assertEquals(4, second.read())
                assertEquals(5, second.read())
                assertEquals(-1, first.read())
                assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) { second.read() }.reason)
            }
        }
        boundedCellularStructuredInput(byteArrayOf(7).inputStream(), false, budget).use {
            assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) { it.read() }.reason)
        }
    }

    @Test fun emptyStreamsAtZeroBudgetAndLargeInjectedLimitsDoNotOverflow() {
        for (compressed in listOf(false, true)) {
            val empty = if (compressed) gzip(byteArrayOf()) else byteArrayOf()
            boundedCellularStructuredInput(empty.inputStream(), compressed, CellularStructuredBudget(0)).use {
                assertEquals(0, it.read(ByteArray(1), 0, 0))
                assertEquals(-1, it.read())
            }
            val stored = if (compressed) gzip(byteArrayOf(1)) else byteArrayOf(1)
            boundedCellularStructuredInput(stored.inputStream(), compressed, CellularStructuredBudget(Long.MAX_VALUE)).use {
                assertArrayEquals(byteArrayOf(1), it.readBytes())
            }
            boundedCellularStructuredInput(stored.inputStream(), compressed, CellularStructuredBudget(0)).use {
                assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) { it.readBytes() }.reason)
            }
        }
    }

    @Test fun badHeaderClosesInputAndPreservesTheOriginalErrorIfCloseAlsoFails() {
        var closed = false
        val input = object : ByteArrayInputStream(byteArrayOf(1, 2, 3)) {
            override fun close() { closed = true; throw IOException("synthetic close failure") }
        }
        val error = assertThrows(java.util.zip.ZipException::class.java) {
            boundedCellularStructuredInput(input, true)
        }
        assertTrue(closed)
        assertEquals("synthetic close failure", error.suppressed.single().message)
    }

    @Test fun cancellationBeforeOpeningOrDuringReadingClosesTheOwnedInput() {
        for (beforeOpen in listOf(false, true)) {
            var closed = false
            var cancelled = beforeOpen
            val input = object : ByteArrayInputStream(gzip(ByteArray(100_000) { 65 })) {
                override fun close() { closed = true; super.close() }
            }
            assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
                boundedCellularStructuredInput(input, true, cancelled = { cancelled }).use {
                    assertEquals(65, it.read())
                    cancelled = true
                    it.readBytes()
                }
            }.reason)
            assertTrue(closed)
        }
    }
}
