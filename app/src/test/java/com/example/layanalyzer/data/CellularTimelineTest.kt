package com.example.layanalyzer.data

import com.example.layanalyzer.CellularTimelineFixture as Fixture
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CancellationException
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CellularTimelineTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun threeSourcesAlignAndKeepNormalizedAndOriginalTimestamps() {
        val inputs = Fixture.inputs(temp.root, aligned = true)
        val inputBytes = inputs.map { it.file.readBytes() }
        val output = File(temp.root, "aligned.pcapng")
        assertEquals(CellularTimeline.Result(6, 4), CellularTimeline.merge(inputs.reversed(), output, "shared-marker"))
        val blocks = blocks(output)
        assertEquals(listOf(0x0a0d0d0a, 1, 1, 1, 1, 6, 6, 6, 6, 6, 6), blocks.map { it.first })
        val idbs = blocks.filter { it.first == 1 }.map { it.second }
        assertEquals(listOf(252, 101, 1, 1), idbs.map { buf(it).short.toInt() })
        assertEquals(listOf(65535, 65535, 512, 1024), idbs.map { buf(it).getInt(4) })
        assertTrue(idbs[2].decodeToString().contains("input_tsoffset_s=1"))
        assertTrue(idbs[1].decodeToString().contains("offset_us=100000; uncertainty_us=50"))
        val frames = frames(output)
        assertEquals(listOf(2, 2, 2, 0, 1, 3), frames.map { it.id })
        assertEquals(listOf(1700000000150000, 1700000000160000, 1700000000170000, 1700000000175000,
            1700000000200000123, 1700000000250000), frames.map { it.ticks })
        assertEquals(Fixture.phone.size + 8, frames[4].length)
        val bytes = listOf(Fixture.invite, Fixture.rtp, Fixture.rtcp, Fixture.modem, Fixture.phone, Fixture.pfcp)
        bytes.zip(frames).forEach { (data, frame) -> assertArrayEquals(data, frame.payload) }
        assertTrue(frames[4].body.decodeToString().contains("source_frame=1; input_ticks=1700000000100000123"))
        assertTrue(frames.last().body.decodeToString().contains("source_frame=4"))
        assertFalse(output.readBytes().decodeToString().contains(Fixture.secret))
        inputs.zip(inputBytes).forEach { (input, before) -> assertArrayEquals(before, input.file.readBytes()) }
    }

    @Test fun unsynchronizedDualSourceRetainsBackwardsTimesAndFilterRetainsMapping() {
        val inputs = Fixture.inputs(temp.root).take(2)
        val output = File(temp.root, "by-source.pcapng")
        CellularTimeline.merge(inputs, output)
        assertTrue(CellularTimeline.isTimeline(output))
        assertTrue(blocks(output).first().second.decodeToString().contains("unsynchronized"))
        assertEquals(listOf(1700000000200000, 1700000000100000123), frames(output).map { it.ticks })
        val filter = File(temp.root, "by-source-filtered.pcapng")
        CellularTimeline.filter(output, filter, intArrayOf(1), 2)
        assertTrue(CellularTimeline.isTimeline(filter))
        assertArrayEquals(frames(output)[1].body, frames(filter).single().body)
        blocks(output).take(3).zip(blocks(filter)).forEach { (original, filtered) ->
            assertEquals(original.first, filtered.first)
            assertArrayEquals(original.second, filtered.second)
        }
        assertThrows(IOException::class.java) { CellularTimeline.filter(output, filter, intArrayOf(1, 0), 2) }
        assertThrows(IOException::class.java) { CellularTimeline.filter(output, filter, intArrayOf(1), 3) }
        assertThrows(IOException::class.java) { CellularTimeline.filter(output, output, intArrayOf(1), 2) }
        assertArrayEquals(frames(output)[1].body, frames(filter).single().body)
    }

    @Test fun filteredExportRefusesAnUnexpectedSecretsBlock() {
        val source = File(temp.root, "timeline.pcapng")
        CellularTimeline.merge(Fixture.inputs(temp.root).take(2), source)
        source.appendBytes(buf(ByteArray(20)).putInt(10).putInt(20).putInt(0x544c534b).putInt(0).putInt(20).array())
        val target = File(temp.root, "filtered.pcapng")
        assertThrows(IOException::class.java) { CellularTimeline.filter(source, target, intArrayOf(0), 2) }
        assertFalse(target.exists())
    }

    @Test fun truncatedInputAndCancellationNeverReplacePreviousResult() {
        val inputs = Fixture.inputs(temp.root)
        val output = File(temp.root, "previous.pcapng").apply { writeText("previous") }
        val network = inputs.last().file
        val original = network.readBytes()
        network.writeBytes(original.copyOf(original.size - 1))
        assertThrows(IOException::class.java) { CellularTimeline.merge(inputs, output) }
        assertEquals("previous", output.readText())
        network.writeBytes(original)
        assertThrows(CancellationException::class.java) {
            CellularTimeline.merge(inputs, output) {
                if (temp.root.listFiles()!!.any { it.extension == "partial" }) throw CancellationException()
            }
        }
        assertEquals("previous", output.readText())
        assertTrue(temp.root.listFiles()!!.none { it.extension == "partial" })
    }

    @Test fun repeatedPacketsAreNotDeduplicatedAcrossSources() {
        val inputs = Fixture.inputs(temp.root)
        val phone = inputs[1]
        val network = inputs[2]
        network.file.writeBytes(Fixture.classic(101, Fixture.phone, 300_000))
        val output = File(temp.root, "repeated.pcapng")
        CellularTimeline.merge(inputs, output)
        val packets = frames(output)
        assertEquals(listOf(0, 1, 2), packets.map { it.id })
        assertArrayEquals(packets[1].payload, packets[2].payload)
        assertTrue(packets[1].body.decodeToString().contains("source=${phone.source.label}; source_frame=1"))
        assertTrue(packets[2].body.decodeToString().contains("source=${network.source.label}; source_frame=1"))
    }

    @Test fun rejectsDuplicateInputsUnsupportedPhoneLinkAndUnsubstantiatedAlignment() {
        val inputs = Fixture.inputs(temp.root)
        val output = File(temp.root, "refused.pcapng")
        assertThrows(IOException::class.java) { CellularTimeline.merge(inputs, output, "reference-with-no-offsets") }
        assertThrows(IOException::class.java) { CellularTimeline.merge(inputs, inputs[0].file) }
        inputs[1].file.writeBytes(Fixture.classic(1, Fixture.phone, 120_000))
        assertThrows(IOException::class.java) { CellularTimeline.merge(inputs, output) }
        val copied = inputs[1].file
        copied.writeBytes(Fixture.classic(101, Fixture.phone, 120_000))
        inputs[2].file.writeBytes(copied.readBytes())
        assertThrows(IOException::class.java) { CellularTimeline.merge(inputs, output) }
        assertFalse(output.exists())
    }

    private data class Frame(val id: Int, val ticks: Long, val length: Int, val payload: ByteArray, val body: ByteArray)
    private fun frames(file: File) = blocks(file).filter { it.first == 6 }.map { (_, data) ->
        val b = buf(data)
        val id = b.int
        val ticks = (b.int.toLong() shl 32) or b.int.toUInt().toLong()
        val captured = b.int
        val length = b.int
        Frame(id, ticks, length, ByteArray(captured).also { b.get(it) }, data)
    }
    private fun blocks(file: File): List<Pair<Int, ByteArray>> = buildList {
        val b = buf(file.readBytes())
        while (b.hasRemaining()) {
            val type = b.int
            val length = b.int
            add(type to ByteArray(length - 12).also { b.get(it) })
            assertEquals(length, b.int)
        }
    }
    private fun buf(bytes: ByteArray) = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
}
