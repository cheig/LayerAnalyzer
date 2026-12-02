package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.tls.TlsAssetException
import com.example.layanalyzer.data.CaptureFileAccess
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import java.io.File
import java.io.IOException
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CellularDerivativeRecoveryTest {
    @get:Rule val temporary = TemporaryFolder()
    private val id = "cell-full-00112233-4455-6677-8899-aabbccddeeff"

    private enum class SyncFault { None, BeforeManifest, AfterManifest, Always }

    private class FaultIo(private val id: String) : CellularRawIo() {
        var fault = SyncFault.None
        var replacementPublished = false
        var manifestReplaced = false
        var beforeDirectorySync: (() -> Unit)? = null

        override fun move(from: File, to: File) {
            super.move(from, to)
            if (to.name == "record-frame-index-0002.jsonl") replacementPublished = true
            if (to.name == "manifest.json" && replacementPublished) manifestReplaced = true
        }

        override fun syncDirectory(directory: File) {
            if (directory.name != id) return
            beforeDirectorySync?.invoke()
            val fail = when (fault) {
                SyncFault.None -> false
                SyncFault.BeforeManifest -> replacementPublished && !manifestReplaced
                SyncFault.AfterManifest -> manifestReplaced
                SyncFault.Always -> true
            }
            if (fail) throw IOException("injected directory sync failure")
        }
    }

    private inner class Harness {
        val io = FaultIo(id)
        val repository = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), io)
        val directory get() = repository.directory(id)
        val original: CellularRawManifest
        val rawBytes: Map<String, ByteArray>

        init {
            val catalog = CellularSubscriptionCatalog.bundled
            val source = catalog.byCode.getValue(0xb0c0).single()
            val request = CellularSubscriptionRequest(catalog, setOf(source.subscriptionId), listOf(source),
                listOf(source.numericSourceId))
            repository.create(cellularRawManifestForV5(id, 2, request, LteFullFixtures.clock)).use { writer ->
                writer.capability(CellularV5Capability(listOf(
                    CellularV5Subscription(source.numericSourceId, source.code, 1, 1001))))
                val record = LteFullFixtures.record(1)
                writer.append(CellularV5LogRecord(record.recordId, record.receivedBoottimeNanos, record.code,
                    record.flags, record.backend, record.source, source.numericSourceId, record.callbackBytes))
            }
            original = repository.recover(id)
            rawBytes = original.rawSegments.associate { it.file to repository.asset(id, it.file).readBytes() }
        }

        fun convert(beforeParser: () -> Unit = {}): CellularRawManifest =
            CellularLteConversion(repository, createParser = { manifest ->
                beforeParser()
                val source = manifest.subscriptionSnapshot.single()
                // Exercise all three derivative types with a small synthetic callback.
                CellularRecordParser(manifest.subscriptionSnapshot, mapOf(source.parserId to CellularRecordAdapter { _, emit ->
                    val range = CellularByteRange(12, 3, 3)
                    emit(CellularParsedEntry(range, "complete_pdu", RawRecordStatus.Converted,
                        CellularCompleteness.Complete, fields = listOf(CellularField("fixture_count", 1)),
                        pdus = listOf(CellularParsedPdu(range, CellularCompleteness.Complete,
                            CellularEncapsulation("lte-rrc.bcch.bch")))))
                }))
            }).convert(id)

        fun assertRawUnchanged() {
            assertEquals(original.rawSegments, repository.read(id).rawSegments)
            rawBytes.forEach { (name, bytes) -> assertArrayEquals(name, bytes, repository.asset(id, name).readBytes()) }
        }

        fun snapshot() = directory.listFiles()!!.filter { it.isFile }.associate { it.name to it.readBytes() }

        fun assertFiles(expected: Map<String, ByteArray>) {
            expected.forEach { (name, bytes) -> assertArrayEquals(name, bytes, File(directory, name).readBytes()) }
        }

        fun assertDerivatives(manifest: CellularRawManifest) {
            val refs = manifest.decodedArtifacts.flatMap { a -> a.segments.map { it.file to it.sha256 } } +
                manifest.structuredArtifacts.map { it.file to it.sha256 } +
                listOfNotNull(manifest.conversionIndex?.let { it.file to it.sha256 })
            assertEquals(3, refs.size)
            refs.forEach { (name, hash) -> assertEquals(name, hash, LacdArchive.sha256(repository.asset(id, name))) }
        }
    }

    private fun derivativeNames(manifest: CellularRawManifest) =
        manifest.decodedArtifacts.flatMap { a -> a.segments.map { it.file } } +
            manifest.structuredArtifacts.map { it.file } + listOfNotNull(manifest.conversionIndex?.file)

    private fun failIo(action: () -> Unit) {
        assertEquals(RawFailure.Io, assertThrows(RawArchiveException::class.java) { action() }.reason)
    }

    @Test fun directorySyncFailureBeforeManifestSwitchPreservesPreviousGeneration() {
        val h = Harness()
        val previous = h.convert()
        val saved = h.snapshot()
        h.io.fault = SyncFault.BeforeManifest

        failIo { h.convert() }

        assertTrue(h.io.replacementPublished)
        assertFalse(h.io.manifestReplaced)
        assertEquals(previous, h.repository.read(id))
        assertEquals(saved.keys, h.snapshot().keys)
        h.assertFiles(saved)
        h.assertDerivatives(previous)
        h.assertRawUnchanged()
        h.repository.validateTransfer(previous) { false }
    }

    @Test fun startupRecoveryRequiresSuccessfulSyncBeforeDeletingOldGeneration() {
        val h = Harness()
        val previous = h.convert()
        h.io.fault = SyncFault.AfterManifest
        failIo { h.convert() }
        assertTrue(h.io.manifestReplaced)
        val current = h.repository.read(id)
        assertNotEquals(previous.conversionIndex, current.conversionIndex)
        h.assertDerivatives(previous)
        h.assertDerivatives(current)

        val orphans = listOf("decoded-0009-0001.pcap.partial", "record-frame-index-0009.jsonl.partial",
            "structured-0009.jsonl", "structured-0009.jsonl.partial", "structured-0009.jsonl.gz.partial")
        val protectedNames = listOf("raw-0009.lacd", "raw-0010.lacd.partial", "manifest.json.tmp",
            "structured-0009.jsonl.backup", "notes.txt")
        (orphans + protectedNames).forEach { File(h.directory, it).writeText("synthetic orphan sentinel") }
        val namedDirectory = File(h.directory, "decoded-0010-0001.pcap").apply { assertTrue(mkdir()) }
        val nested = File(namedDirectory, "keep.txt").apply { writeText("keep directory contents") }
        val beforeCleanup = h.snapshot()
        h.io.fault = SyncFault.Always
        assertEquals(RawFailure.Io, h.repository.recoverAtStartup().single().second)
        assertEquals(beforeCleanup.keys, h.snapshot().keys)
        h.assertFiles(beforeCleanup)

        var syncs = 0
        h.io.fault = SyncFault.None
        h.io.beforeDirectorySync = {
            // Every cleanup sync must hold the exclusive session lease.
            assertThrows(TlsAssetException::class.java) { CaptureFileAccess.retain(h.directory).use {} }
            if (syncs++ == 0) h.assertFiles(beforeCleanup)
        }
        assertNull(h.repository.recoverAtStartup().single().second)
        assertTrue("sync both before deletion and after unlinking", syncs >= 2)
        h.io.beforeDirectorySync = null

        (derivativeNames(previous) + orphans).forEach { assertFalse(it, File(h.directory, it).exists()) }
        h.assertFiles(beforeCleanup.filterKeys { it in protectedNames || it == "manifest.json" })
        assertEquals("keep directory contents", nested.readText())
        assertEquals(current, h.repository.read(id))
        h.assertDerivatives(current)
        h.assertRawUnchanged()
        h.repository.validateTransfer(current) { false }
    }

    @Test fun reconversionReclaimsOldGenerationOnlyAfterRetryingDirectorySync() {
        val h = Harness()
        val previous = h.convert()
        h.io.fault = SyncFault.AfterManifest
        failIo { h.convert() }
        val current = h.repository.read(id)
        val beforeRetry = h.snapshot()
        h.io.fault = SyncFault.Always
        var parsers = 0

        failIo { h.convert { parsers++ } }
        assertEquals("failed cleanup must stop before parsing or staging", 0, parsers)
        assertEquals(beforeRetry.keys, h.snapshot().keys)
        h.assertFiles(beforeRetry)

        h.io.fault = SyncFault.None
        val result = h.convert {
            parsers++
            derivativeNames(previous).forEach { assertFalse(it, File(h.directory, it).exists()) }
            h.assertDerivatives(current)
        }
        assertEquals(1, parsers)
        assertEquals("record-frame-index-0003.jsonl", result.conversionIndex!!.file)
        (derivativeNames(previous) + derivativeNames(current)).forEach { assertFalse(it, File(h.directory, it).exists()) }
        h.assertDerivatives(result)
        h.assertRawUnchanged()
        h.repository.validateTransfer(result) { false }
    }

    @Test fun startupRecoveryCannotCleanAnInUseFinalizedSession() {
        val h = Harness()
        val current = h.convert()
        val orphan = File(h.directory, "structured-0009.jsonl.gz.partial").apply { writeText("synthetic") }
        val saved = h.snapshot()
        var syncs = 0
        h.io.beforeDirectorySync = { syncs++ }

        CaptureFileAccess.retain(h.directory).use {
            assertEquals(RawFailure.InUse, h.repository.recoverAtStartup().single().second)
            assertEquals(0, syncs)
            assertEquals(saved.keys, h.snapshot().keys)
            h.assertFiles(saved)
        }
        assertNull(h.repository.recoverAtStartup().single().second)
        assertFalse(orphan.exists())
        assertEquals(current, h.repository.read(id))
        h.assertDerivatives(current)
        h.assertRawUnchanged()
    }
}
