package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CellularReadableProtocolsTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test fun mixedArchiveExportsAllFiveProtocolsAndKeepsUnverifiedFragments() {
        val repository = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
            override fun syncDirectory(directory: File) {}
        })
        val samples = CellularReadableFixtures.samples
        val records = samples.mapIndexed { i, s -> CellularReadableFixtures.record(i + 1L, s) }.toMutableList()
        records += CellularReadableFixtures.record(6, samples[1]).also { it.callbackBytes[46] = 1 }
        records += CellularReadableFixtures.record(7, samples[2]).also { it.callbackBytes[it.callbackBytes.lastIndex] = 1 }
        val id = "cell-full-${UUID.randomUUID()}"
        CellularReadableFixtures.write(repository, id, records)
        val converted = CellularLteConversion(repository).convert(id)
        assertEquals(5L, converted.conversion.frameCount)
        assertEquals(2L, converted.undecodedRecords)
        val statuses = repository.recordStatuses(id, records.map { it.recordId }.toSet())
        assertEquals(RawRecordStatus.FragmentIncomplete, statuses.getValue(6).first)
        assertEquals(RawRecordStatus.TruncatedBySource, statuses.getValue(7).first)
        val pcap = ByteBuffer.wrap(repository.readable(id).readBytes()).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(252, pcap.getInt(20))
        pcap.position(24)
        samples.forEachIndexed { index, sample ->
            assertEquals(listOf(index + 1L), statuses.getValue(index + 1L).second)
            pcap.long
            val size = pcap.int
            assertEquals(size, pcap.int)
            val frame = ByteBuffer.wrap(ByteArray(size).also(pcap::get))
            assertEquals(12, frame.short.toInt())
            val padded = frame.short.toInt()
            assertEquals(sample.dissector, ByteArray(padded).also(frame::get).toString(Charsets.US_ASCII).trimEnd('\u0000'))
            val direction = listOf(1, 1, null, 1, 0)[index]
            if (direction != null) {
                assertEquals(35, frame.short.toInt())
                assertEquals(4, frame.short.toInt())
                assertEquals(direction, frame.int)
            }
            assertEquals(0, frame.int)
            assertArrayEquals(sample.pdu, ByteArray(frame.remaining()).also(frame::get))
        }
        assertFalse(pcap.hasRemaining())
        records.zip(repository.page(id)).forEach { (expected, saved) ->
            assertArrayEquals(expected.callbackBytes, saved.callbackBytes)
        }
    }
}
