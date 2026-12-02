package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.RawPcapWriter
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Test

class LteRrcRecordTest {
    private fun status(r: FullLogRecord) = (LteRrcRecord.parse(r) as LteRrcResult.Undecoded).status

    @Test fun v30ChannelNumbersAndGsmtapSubtypesAreSeparateAndDirectionIsExplicit() {
        val numbers = listOf(1, 3, 7, 8, 9, 10, 11)
        val subtypes = listOf(4, 5, 6, 0, 1, 2, 3)
        LteFullFixtures.samples.forEachIndexed { i, sample ->
            val r = LteFullFixtures.record(i + 1L, numbers[i], sample.pdu)
            val before = r.callbackBytes.copyOf()
            val parsed = LteRrcRecord.parse(r) as LteRrcResult.CompletePdu
            assertEquals(i + 1L, parsed.recordId); assertEquals(sample.channel, parsed.channel)
            assertArrayEquals(sample.pdu, parsed.bytes)
            val frame = LteRrcFrame.encode(parsed.channel, parsed.bytes)
            assertEquals(subtypes[i], frame[40].toInt()); assertEquals(if (i >= 5) 0x40 else 0, frame[32].toInt())
            assertArrayEquals(sample.pdu, frame.copyOfRange(44, frame.size))
            parsed.bytes[0] = -1
            assertArrayEquals(before, r.callbackBytes)
        }
    }

    @Test fun unknownVersionsChannelsAndEveryFragmentAreNotGuessed() {
        for (version in listOf(0, 19, 25, 29, 31, 255))
            assertEquals(RawRecordStatus.UnsupportedVersion, status(LteFullFixtures.record(version = version)))
        for (channel in 0..255) {
            if (channel !in LteRrcChannel.entries.map { it.v30Number })
                assertEquals(RawRecordStatus.UnsupportedChannel, status(LteFullFixtures.record(channel = channel)))
        }
        for (fragment in 1..255)
            assertEquals(RawRecordStatus.FragmentIncomplete, status(LteFullFixtures.record(fragment = fragment)))
    }

    @Test fun truncatedHeadersAndDeclaredPduLengthsNeverProducePartialPdus() {
        for (length in 4..35) {
            val bytes = LteFullFixtures.record().callbackBytes.copyOf(length)
            ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putShort(length.toShort())
            val r = FullLogRecord(1, 1234667, 0xb0c0, if (length < 12) 1 else 0, 2, 0, bytes)
            assertEquals(if (length <= 12) RawRecordStatus.MalformedRecord else RawRecordStatus.TruncatedBySource, status(r))
        }
        assertEquals(RawRecordStatus.MalformedRecord, status(LteFullFixtures.record(pdu = byteArrayOf())))
        assertEquals(RawRecordStatus.MalformedRecord, status(LteFullFixtures.record(pdu = byteArrayOf(0, 1), declaredLength = 1)))
        assertEquals(RawRecordStatus.TruncatedBySource, status(LteFullFixtures.record(declaredLength = 65535)))
        val bytes = LteFullFixtures.record().callbackBytes.also { it[0] = 0 }
        assertEquals(RawRecordStatus.MalformedRecord, status(FullLogRecord(1, 1234667, 0xb0c0, 1, 2, 0, bytes)))
        assertEquals(RawRecordStatus.MalformedRecord, status(FullLogRecord(1, 1234667, 0xb0c0, 0, 2, 0, bytes)))
        assertEquals(RawRecordStatus.MalformedRecord, status(FullLogRecord(1, 1234667, 0x156e, 1, 2, 0, bytes)))
    }

    @Test fun sizeLimitAndClassificationPriorityPreserveAllBytes() {
        val bytes = ByteArray(65491) { (it * 31).toByte() }
        val parsed = LteRrcRecord.parse(LteFullFixtures.record(pdu = bytes)) as LteRrcResult.CompletePdu
        assertArrayEquals(bytes, parsed.bytes); assertEquals(65535, LteRrcFrame.encode(parsed.channel, bytes).size)
        assertEquals(RawRecordStatus.ResourceLimit, status(LteFullFixtures.record(pdu = ByteArray(65492), fragment = 1)))
        assertEquals(RawRecordStatus.ResourceLimit, status(LteFullFixtures.record(pdu = ByteArray(65499))))
        assertEquals(RawRecordStatus.UnsupportedChannel, status(LteFullFixtures.record(channel = 99, fragment = 1)))
        assertEquals(RawRecordStatus.TruncatedBySource, status(LteFullFixtures.record(channel = 99, declaredLength = 2)))
        assertEquals(RawRecordStatus.MalformedRecord, status(LteFullFixtures.record(channel = 99, declaredLength = 0)))
    }

    @Test fun microsecondClockHasExplicitUnitsAndUnsignedPcapBounds() {
        assertEquals(1_700_000_000_001_234L, LteRrcRecord.timestampMicros(LteFullFixtures.clock, 1234667))
        assertNull(LteRrcRecord.timestampMicros(LteFullFixtures.clock, 99))
        assertNull(LteRrcRecord.timestampMicros(RawClock(Long.MAX_VALUE, 0), 0))
        assertNull(LteRrcRecord.timestampMicros(RawClock(4_294_967_296_000, 0), 0))
        assertEquals(4_294_967_295_999_999L, LteRrcRecord.timestampMicros(RawClock(4_294_967_295_999, 0), 999000))
        val output = ByteArrayOutputStream()
        RawPcapWriter(output).use { w ->
            w.writeHeader(); w.writePacketMicros(4_294_967_295_999_999, byteArrayOf(1), 1)
        }
        val b = ByteBuffer.wrap(output.toByteArray()).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(-1, b.getInt(24)); assertEquals(999999, b.getInt(28))
        for (time in listOf(-1L, 4_294_967_296_000_000L)) assertThrows(IllegalArgumentException::class.java) {
            RawPcapWriter(ByteArrayOutputStream()).writePacketMicros(time, byteArrayOf(1), 1)
        }
    }
}
