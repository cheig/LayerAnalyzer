package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.CellularReadableFixtures
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CellularUpperPduExportTest {
    private val samples = CellularReadableFixtures.samples

    @Test fun exportsAllFiveProtocolsFromStoppedHistory() =
        verifyExport("", samples.indices.toList(), "full")

    @Test fun exportsOnlySelectedUpperPdusInOriginalFrameOrder() =
        verifyExport("lte-rrc.dl_Bandwidth || sip || nas-5gs", listOf(0, 2, 4), "filtered")

    private fun verifyExport(filter: String, expectedIndices: List<Int>, name: String) {
        NativeTestSupport.awaitApplicationEngine()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val repo = CellularRawRepository(context)
        val id = "cell-full-${UUID.randomUUID()}"
        val export = File.createTempFile("upper-pdu-export-", ".pcap", context.cacheDir)
        try {
            CellularReadableFixtures.write(repo, id, samples.mapIndexed { index, sample ->
                CellularReadableFixtures.record(index + 1L, sample)
            })
            val manifest = CellularLteConversion(repo).convert(id)
            assertEquals(252, manifest.decodedArtifacts.single().linkType)

            val history = CellularRawRepository(context)
            assertEquals(samples.size, history.history().single { it.cellularRaw?.captureId == id }.frameCount)
            val source = history.readable(id)
            val original = source.readBytes()
            withCapture(source) { handle ->
                assertEquals(samples.size, NativeEngine.getFrameCount(handle))
                if (filter.isNotEmpty()) assertEquals(expectedIndices.size, filterCount(handle, filter))
                val result = JSONObject(NativeEngine.exportVisibleCapture(handle, export.path))
                assertTrue(result.optString("error"), result.getBoolean("success"))
                assertEquals(expectedIndices.size, result.getInt("count"))
            }
            assertArrayEquals(original, source.readBytes())
            assertEquals(manifest.decodedArtifacts, history.read(id).decodedArtifacts)

            val exported = export.readBytes()
            assertArrayEquals(original.copyOfRange(0, 24), exported.copyOfRange(0, 24))
            val originalRecords = pcapRecords(original)
            val exportedRecords = pcapRecords(exported)
            assertEquals(expectedIndices.size, exportedRecords.size)
            expectedIndices.forEachIndexed { index, sourceIndex ->
                // Compare the timestamp, both lengths, TLVs, and complete PDU byte-for-byte.
                assertArrayEquals(originalRecords[sourceIndex], exportedRecords[index])
            }

            // Remove the history artifact before opening the independent file.
            history.purge(id)
            withCapture(export) { handle ->
                assertEquals(expectedIndices.size, NativeEngine.getFrameCount(handle))
                assertEquals(0, filterCount(handle, "_ws.malformed"))
                expectedIndices.forEachIndexed { index, sourceIndex ->
                    assertEquals(1, filterCount(handle, "frame.number == ${index + 1} && (${samples[sourceIndex].filter})"))
                }
            }
            // Only synthetic files from this test may be staged for desktop verification.
            if (InstrumentationRegistry.getArguments().getString("CELLULAR_UPPER_PDU_DESKTOP") == "true") {
                export.copyTo(File(context.cacheDir, "cell-x03-synthetic-$name.pcap"), overwrite = true)
            }
        } finally {
            export.delete()
            repo.purge(id)
        }
    }

    private fun pcapRecords(bytes: ByteArray): List<ByteArray> {
        val input = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(252, input.getInt(20))
        input.position(24)
        return buildList {
            while (input.hasRemaining()) {
                val start = input.position()
                val length = input.getInt(start + 8)
                assertTrue(length in 1..(input.remaining() - 16))
                input.position(start + 16 + length)
                add(bytes.copyOfRange(start, input.position()))
            }
        }
    }

    private fun filterCount(handle: Long, filter: String): Int {
        val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
        assertTrue(result.optString("error"), result.getBoolean("success"))
        return result.getInt("count")
    }

    private fun withCapture(file: File, check: (Long) -> Unit) {
        val handle = NativeEngine.openFile(file.path, null)
        assertTrue("Unable to open ${file.name}", handle != 0L)
        try {
            check(handle)
        } finally {
            NativeEngine.closeFile(handle)
        }
    }
}
