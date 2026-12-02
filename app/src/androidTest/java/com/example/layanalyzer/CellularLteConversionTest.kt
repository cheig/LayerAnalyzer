package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class CellularLteConversionTest {
    /** Explicitly named, already-stopped local session only; never starts a helper or scans history. */
    @Test fun authorizedStoppedPagingSessionAndExportCopy() {
        val args = InstrumentationRegistry.getArguments()
        org.junit.Assume.assumeTrue(args.getString("CELLULAR_VERIFY_STOPPED_LTE") == "true")
        val id = args.getString("CELLULAR_VERIFY_SESSION") ?: error("Missing explicit session")
        require(Regex("cell-full-[0-9a-f-]{36}").matches(id))
        // Caller stages only the explicitly authorized SAF output in app cache, after verifying its hash.
        // Do not rely on a transient document grant surviving an APK update/instrumentation restart.
        val exportName = args.getString("CELLULAR_VERIFY_EXPORT") ?: error("Missing independent export copy")
        require(Regex("cell-full-export-[a-z0-9-]+\\.pcap").matches(exportName))
        NativeTestSupport.awaitApplicationEngine()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val repository = CellularRawRepository(context)
        val manifest = repository.read(id)
        assertTrue("Stopped session missing from history", repository.history().any { it.cellularRaw?.captureId == id })
        assertTrue("Legacy history enumeration failed", runCatching { com.example.layanalyzer.data.CaptureArtifactRepository(context).cellularHistory() }.isSuccess)
        assertTrue(manifest.finalized && manifest.rawComplete == true && manifest.conversionComplete)
        val records = mutableListOf<FullLogRecord>()
        var after = 0L
        do {
            val page = repository.page(id, after)
            records.addAll(page)
            if (page.isEmpty()) break
            after = page.last().recordId
        } while (true)
        assertTrue(records.isNotEmpty() && records.size.toLong() == manifest.archived)
        val statuses = repository.recordStatuses(id, records.map { it.recordId }.toSet())
        val input = repository.readable(id)
        val copy = File.createTempFile("stopped-lte-check-", ".pcap", context.cacheDir)
        var handle = 0L
        try {
            File(context.cacheDir, exportName).inputStream().use { source -> copy.outputStream().use { source.copyTo(it) } }
            // Only booleans reach JUnit: a failed comparison must not print PDU or tree contents.
            assertTrue("SAF complete-file bytes differ", copy.readBytes().contentEquals(input.readBytes()))
            for (file in listOf(input, copy)) {
                handle = NativeEngine.openFile(file.path, null)
                assertTrue(handle != 0L)
                assertEquals(records.size, NativeEngine.getFrameCount(handle))
                records.forEach { record ->
                    val pdu = LteRrcRecord.parse(record) as LteRrcResult.CompletePdu
                    assertTrue(pdu.channel == LteRrcChannel.Pcch)
                    val status = statuses.getValue(record.recordId)
                    assertTrue(status.first == RawRecordStatus.Converted && status.second.size == 1)
                    val index = status.second.single().toInt() - 1
                    val bytes = NativeEngine.getPacketBytes(handle, index)
                    assertTrue("Full PDU bytes differ", pdu.bytes.contentEquals(bytes.copyOfRange(44, bytes.size)))
                    val fields = mutableSetOf<String>()
                    fun visit(node: JSONObject) {
                        fields += node.optString("filter")
                        val children = node.optJSONArray("children") ?: return
                        for (n in 0 until children.length()) visit(children.getJSONObject(n))
                    }
                    visit(JSONObject(NativeEngine.getPacketDetails(handle, index)))
                    assertTrue("Paging fields missing", "lte-rrc.paging_element" in fields && "lte-rrc.pagingRecordList" in fields)
                    assertTrue("Malformed real frame", "_ws.malformed" !in fields)
                    assertTrue(bytes[40].toInt() == 6 && bytes[32].toInt() == 0)
                }
                NativeEngine.closeFile(handle); handle = 0
            }
        } finally {
            if (handle != 0L) NativeEngine.closeFile(handle)
            copy.delete()
        }
    }

    @Test fun fullSessionOfflineUiFixture() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val r = CellularRawRepository(context)
        val m = LteFullFixtures.manifest()
        val keep = InstrumentationRegistry.getArguments().getString("CELLULAR_FULL_UI_FIXTURE") == "true"
        try {
            r.create(m).use { w ->
                LteFullFixtures.samples.forEachIndexed { i, s -> w.append(LteFullFixtures.record(i + 1L, s.channel.v30Number, s.pdu)) }
                w.append(LteFullFixtures.record(8, version = 31))
                w.append(LteFullFixtures.record(9, fragment = 1))
                w.finish(LteFullFixtures.result(9))
            }
            CellularLteConversion(r).convert(m.captureId)
            assertEquals(9, r.recordStatuses(m.captureId, (1L..9L).toSet()).size)
            assertTrue(r.readable(m.captureId).isFile)
        } finally { if (!keep) r.purge(m.captureId) }
    }

    @Test fun allSevenChannelsArchiveConvertDecodeFilterAndExportWithoutRoot() {
        NativeTestSupport.awaitApplicationEngine()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val repository = CellularRawRepository(context)
        val original = LteFullFixtures.manifest()
        val id = original.captureId
        val export = File(context.noBackupFilesDir, "lte-full-synthetic-${original.uuid}.pcap")
        var handle = 0L
        try {
            repository.create(original).use { writer ->
                LteFullFixtures.samples.forEachIndexed { i, sample ->
                    writer.append(LteFullFixtures.record(i + 1L, sample.channel.v30Number, sample.pdu))
                }
                writer.append(LteFullFixtures.record(8, version = 31))
                writer.append(LteFullFixtures.record(9, fragment = 1))
                writer.finish(LteFullFixtures.result(9))
            }
            val m = CellularLteConversion(repository).convert(id)
            assertEquals(true, m.rawComplete); assertEquals(9L, m.archived)
            assertTrue(m.conversionComplete); assertEquals(2L, m.undecodedRecords)
            assertEquals(7, repository.history().single { it.cellularRaw?.captureId == id }.frameCount)
            val lines = repository.asset(id, m.conversionIndex!!.file).readLines().drop(1).map(::JSONObject)
            assertEquals(9, lines.size)
            val input = repository.readable(id)
            handle = NativeEngine.openFile(input.path, null)
            assertTrue(handle != 0L); assertEquals(7, NativeEngine.getFrameCount(handle))
            LteFullFixtures.samples.forEachIndexed { i, sample ->
                val fields = mutableSetOf<String>()
                fun visit(node: JSONObject) {
                    fields += node.optString("filter")
                    val children = node.optJSONArray("children") ?: return
                    for (n in 0 until children.length()) visit(children.getJSONObject(n))
                }
                visit(JSONObject(NativeEngine.getPacketDetails(handle, i)))
                assertTrue("Missing ${sample.channel}", sample.field in fields)
                assertFalse("Malformed ${sample.channel}", "_ws.malformed" in fields)
                val bytes = NativeEngine.getPacketBytes(handle, i)
                assertArrayEquals(sample.pdu, bytes.copyOfRange(44, bytes.size))
                assertEquals(sample.channel.subtype, bytes[40]); assertEquals(if (sample.channel.uplink) 0x40 else 0, bytes[32].toInt())
                assertEquals(i + 1L, lines[i].getLong("recordId"))
                assertEquals(i + 1L, lines[i].getJSONArray("pdus").getJSONObject(0).getJSONArray("frames").getJSONObject(0).getLong("frame"))
                val filter = JSONObject(NativeEngine.applyDisplayFilter(handle,
                    "${sample.field} && !_ws.malformed && gsmtap.uplink == ${if (sample.channel.uplink) 1 else 0}"))
                assertTrue(filter.getBoolean("success")); assertEquals(1, filter.getInt("count"))
            }
            val selected = JSONObject(NativeEngine.applyDisplayFilter(handle, "gsmtap.uplink == 1"))
            assertTrue(selected.getBoolean("success")); assertEquals(2, selected.getInt("count"))
            val exported = JSONObject(NativeEngine.exportVisibleCapture(handle, export.path))
            assertTrue(exported.toString(), export.isFile && export.length() > 24)
            NativeEngine.closeFile(handle); handle = 0
            repository.purge(id)
            handle = NativeEngine.openFile(export.path, null)
            assertTrue(handle != 0L); assertEquals(2, NativeEngine.getFrameCount(handle))
            LteFullFixtures.samples.takeLast(2).forEachIndexed { i, s ->
                val bytes = NativeEngine.getPacketBytes(handle, i)
                assertArrayEquals(s.pdu, bytes.copyOfRange(44, bytes.size))
            }
        } finally {
            if (handle != 0L) NativeEngine.closeFile(handle)
            if (repository.directory(id).exists()) repository.purge(id)
            export.delete()
        }
    }

    @Test fun unknownOnlyConversionCommitsReasonsWithoutEmptyPcap() {
        NativeTestSupport.awaitApplicationEngine()
        val r = CellularRawRepository(InstrumentationRegistry.getInstrumentation().targetContext)
        val m = LteFullFixtures.manifest()
        try {
            r.create(m).use { it.append(LteFullFixtures.record(version = 255)); it.finish(LteFullFixtures.result(1)) }
            val converted = CellularLteConversion(r).convert(m.captureId)
            assertTrue(converted.conversionComplete); assertEquals(1L, converted.undecodedRecords)
            assertTrue(converted.decodedArtifacts.isEmpty()); assertEquals(1, r.page(m.captureId).size)
            assertEquals("unsupported_version", JSONObject(r.asset(m.captureId, converted.conversionIndex!!.file).readLines()[1]).getString("status"))
        } finally { r.purge(m.captureId) }
    }
}
