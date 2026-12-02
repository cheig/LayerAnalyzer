package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.tls.TlsAssetException
import com.example.layanalyzer.data.CaptureFileAccess
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.data.CellularSessionBundle
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.junit.runners.Parameterized

@RunWith(Parameterized::class)
class CellularReadableCacheTest(private val schemaVersion: Int) {
    @get:Rule val temporary = TemporaryFolder()

    private class TestIo : CellularRawIo() {
        var afterMove: (File) -> Unit = {}
        var beforeDirectorySync: (File) -> Unit = {}
        override fun move(from: File, to: File) {
            super.move(from, to)
            afterMove(to)
        }
        override fun syncDirectory(directory: File) = beforeDirectorySync(directory)
    }

    private inner class Harness {
        val io = TestIo()
        val repository = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), io)
        val original = if (schemaVersion == 4) CellularStorageFixtures.save(repository) else {
            repository.create(LteFullFixtures.manifest(LteFullFixtures.clock)).use { writer ->
                writer.append(LteFullFixtures.record(1))
                writer.finish(LteFullFixtures.result(1, 1))
            }
        }
        val id = original.captureId
        val directory = repository.directory(id)
        val rawBytes = original.rawSegments.associate { it.file to File(directory, it.file).readBytes() }

        fun convert(cancelled: () -> Boolean = { false }) =
            CellularLteConversion(repository).convert(id, cancelled = cancelled)

        fun open() = repository.readable(id)
        fun snapshot() = directory.listFiles()!!.filter { it.isFile }.associate { it.name to it.readBytes() }
        fun assertFiles(expected: Map<String, ByteArray>) {
            expected.forEach { (name, bytes) -> assertArrayEquals(name, bytes, File(directory, name).readBytes()) }
        }
        fun assertRawUnchanged() {
            assertEquals(original.rawSegments, repository.read(id).rawSegments)
            assertFiles(rawBytes)
        }
        fun assertSize() {
            assertEquals(directory.walkTopDown().filter { it.isFile }.sumOf { it.length() },
                repository.historyEntry(id)!!.sizeBytes)
        }
        fun orphan() = File(directory, "readable-decoded-9000.pcap").apply { writeText("old synthetic cache") }
    }

    private fun failure(reason: RawFailure, action: () -> Unit) {
        assertEquals(reason, assertThrows(RawArchiveException::class.java) { action() }.reason)
    }

    @Test fun repeatedConvertAndOpenRetainsOnlyCurrentCacheAfterCommit() {
        val h = Harness()
        var previous: File? = null
        repeat(5) {
            val converted = h.convert()
            previous?.let { assertFalse("old cache must be reclaimed at commit: ${it.name}", it.exists()) }
            val current = h.open()
            assertEquals("readable-${converted.decodedArtifacts.single().id}.pcap", current.name)
            assertEquals(24 + converted.decodedArtifacts.single().segments.sumOf { it.lengthBytes - 24 }, current.length())
            assertEquals(listOf(current.name), h.directory.listFiles()!!.filter { it.name.startsWith("readable-") }.map { it.name })
            h.repository.validateTransfer(converted) { false }
            h.assertSize()
            h.assertRawUnchanged()
            previous = current
        }
    }

    @Test fun recoveryRemovesOnlyExactOrphanCacheNamesAndKeepsCurrentGeneration() {
        val h = Harness()
        h.convert()
        val current = h.open()
        val orphan = h.orphan()
        val protected = listOf(current.name, "readable-decoded-0001.pcap.partial", "readable-decoded-9000.pcap.bak",
            "readable-decoded-90000.pcap", "readable-other.pcap", "raw-9000.lacd", "raw-9001.lacd.partial", "notes.txt")
        protected.drop(1).forEach { File(h.directory, it).writeText("keep synthetic file") }
        val namedDirectory = File(h.directory, "readable-decoded-8000.pcap").apply { assertTrue(mkdir()) }
        val nested = File(namedDirectory, "keep.txt").apply { writeText("keep directory") }
        val before = h.snapshot()
        val revision = CellularRawRepository.revision.value
        assertNull(h.repository.recoverAtStartup().single().second)
        assertFalse(orphan.exists())
        h.assertFiles(before.filterKeys { it != orphan.name })
        assertEquals("keep directory", nested.readText())
        assertTrue(CellularRawRepository.revision.value > revision)
        h.assertSize()
        h.assertRawUnchanged()
    }

    @Test fun fileAndSessionLeasesProtectCachesUntilReleased() {
        val h = Harness()
        h.convert()
        val current = h.open()
        // Protect both current/old files retained by analysis, and the session retained by export.
        for (leased in listOf(current, h.directory, File(h.directory, "readable-decoded-9000.pcap"))) {
            val orphan = h.orphan()
            val before = h.snapshot()
            CaptureFileAccess.retain(leased).use {
                assertEquals(RawFailure.InUse, h.repository.recoverAtStartup().single().second)
                failure(RawFailure.InUse) { h.convert() }
                failure(RawFailure.InUse) { h.open() }
                assertEquals(before.keys, h.snapshot().keys)
                h.assertFiles(before)
            }
            assertNull(h.repository.recoverAtStartup().single().second)
            assertFalse(orphan.exists())
            assertTrue(current.isFile)
        }
        h.assertRawUnchanged()
    }

    @Test fun cancelledConversionPreservesUsableCurrentCache() {
        val h = Harness()
        val previous = h.convert()
        h.open()
        val before = h.snapshot()
        var cancelledAfterPublication = false
        failure(RawFailure.Cancelled) {
            h.convert {
                File(h.directory, "record-frame-index-0002.jsonl").exists().also {
                    if (it) cancelledAfterPublication = true
                }
            }
        }
        assertTrue(cancelledAfterPublication)
        assertEquals(previous, h.repository.read(h.id))
        assertEquals(before.keys, h.snapshot().keys)
        h.assertFiles(before)
        h.repository.validateTransfer(previous) { false }
        h.assertRawUnchanged()
    }

    @Test fun invalidCandidatePreservesUsableCurrentCache() {
        val h = Harness()
        val previous = h.convert()
        h.open()
        val before = h.snapshot()
        var corrupted = false
        h.io.afterMove = { file ->
            if (file.name == "record-frame-index-0002.jsonl") {
                RandomAccessFile(file, "rw").use { it.write('!'.code) }
                corrupted = true
            }
        }
        failure(RawFailure.Corrupt) { h.convert() }
        assertTrue(corrupted)
        assertEquals(previous, h.repository.read(h.id))
        assertEquals(before.keys, h.snapshot().keys)
        h.assertFiles(before)
        h.repository.validateTransfer(previous) { false }
        h.assertRawUnchanged()
    }

    @Test fun failedSyncBeforeManifestSwitchPreservesCurrentCache() {
        val h = Harness()
        val previous = h.convert()
        h.open()
        val before = h.snapshot()
        h.io.beforeDirectorySync = {
            if (File(h.directory, "record-frame-index-0002.jsonl").exists()) throw IOException("injected sync failure")
        }
        failure(RawFailure.Io) { h.convert() }
        assertEquals(previous, h.repository.read(h.id))
        assertEquals(before.keys, h.snapshot().keys)
        h.assertFiles(before)
        h.assertRawUnchanged()
    }

    @Test fun failedSyncAfterManifestSwitchKeepsOldCacheUntilDurableRecovery() {
        val h = Harness()
        val previous = h.convert()
        val oldCache = h.open()
        val before = h.snapshot()
        h.io.beforeDirectorySync = {
            if (h.repository.read(h.id).conversionIndex != previous.conversionIndex) throw IOException("injected sync failure")
        }
        failure(RawFailure.Io) { h.convert() }
        val current = h.repository.read(h.id)
        assertNotEquals(previous.conversionIndex, current.conversionIndex)
        h.assertFiles(before.filterKeys { it != "manifest.json" })
        assertEquals(RawFailure.Io, h.repository.recoverAtStartup().single().second)
        assertTrue(oldCache.isFile)

        var synced = false
        h.io.beforeDirectorySync = {
            assertThrows(TlsAssetException::class.java) { CaptureFileAccess.retain(h.directory).use {} }
            if (!synced) assertTrue("old cache must survive until the first successful sync", oldCache.isFile)
            synced = true
        }
        assertNull(h.repository.recoverAtStartup().single().second)
        assertTrue(synced)
        assertFalse(oldCache.exists())
        h.io.beforeDirectorySync = {}
        assertTrue(h.open().isFile)
        h.repository.validateTransfer(current) { false }
        h.assertSize()
        h.assertRawUnchanged()
    }

    @Test fun successfulOpenReclaimsHistoricalCacheButCancelledMergePreservesExistingFiles() {
        val h = Harness()
        h.convert()
        val current = h.open()
        val orphan = h.orphan()
        val before = h.snapshot()
        failure(RawFailure.Cancelled) { h.repository.readable(h.id) { true } }
        assertEquals(before.keys, h.snapshot().keys)
        h.assertFiles(before)
        assertEquals(current, h.open())
        assertFalse(orphan.exists())
        h.assertFiles(before.filterKeys { it != orphan.name })
        h.assertRawUnchanged()
    }

    @Test fun cleanupFailureDoesNotRollBackCommittedResultAndOpenRetriesIt() {
        val h = Harness()
        val previous = h.convert()
        val oldCache = h.open()
        var syncsAfterSwitch = 0
        h.io.beforeDirectorySync = {
            if (h.repository.read(h.id).conversionIndex != previous.conversionIndex && ++syncsAfterSwitch == 2)
                throw IOException("injected post-commit cleanup failure")
        }
        val current = h.convert()
        assertNotEquals(previous.conversionIndex, current.conversionIndex)
        assertEquals(2, syncsAfterSwitch)
        assertTrue(oldCache.isFile)
        h.repository.validateTransfer(current) { false }

        h.io.beforeDirectorySync = {}
        val readable = h.open()
        assertFalse(oldCache.exists())
        assertTrue(readable.isFile)
        assertEquals(current, h.repository.read(h.id))
        h.assertSize()
        h.assertRawUnchanged()
    }

    @Test fun committedGenerationWithoutReadableFramesReclaimsPreviousCache() {
        val h = Harness()
        h.convert()
        val oldCache = h.open()
        val current = CellularLteConversion(h.repository, createParser = { manifest ->
            CellularRecordParser(manifest.subscriptionSnapshot.takeIf { manifest.schemaVersion == 4 }, emptyMap())
        }).convert(h.id)
        assertTrue(current.conversionComplete)
        assertEquals(0L, current.conversion.frameCount)
        assertTrue(current.decodedArtifacts.isEmpty())
        assertFalse(oldCache.exists())
        h.repository.validateTransfer(current) { false }
        h.assertRawUnchanged()
    }

    @Test fun actualBundleExportProtectsCacheDuringOutputAndAllowsCleanupAfterClose() {
        val h = Harness()
        h.convert()
        val current = h.open()
        val orphan = h.orphan()
        val before = h.snapshot()
        var checked = false
        val output = object : ByteArrayOutputStream() {
            override fun write(bytes: ByteArray, offset: Int, length: Int) {
                if (!checked) {
                    checked = true
                    assertEquals(RawFailure.InUse, h.repository.recoverAtStartup().single().second)
                    failure(RawFailure.InUse) { h.convert() }
                    h.assertFiles(before)
                }
                super.write(bytes, offset, length)
            }
        }
        CellularSessionBundle(h.repository).export(h.id, output)
        assertTrue(checked)
        assertTrue(output.size() > 0)
        assertNull(h.repository.recoverAtStartup().single().second)
        assertFalse(orphan.exists())
        assertTrue(current.isFile)
        h.assertRawUnchanged()
    }

    companion object {
        @JvmStatic @Parameterized.Parameters(name = "schema-v{0}")
        fun schemas() = listOf(arrayOf(3), arrayOf(4))
    }
}
