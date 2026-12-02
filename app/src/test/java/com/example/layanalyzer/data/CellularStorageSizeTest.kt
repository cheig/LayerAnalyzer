package com.example.layanalyzer.data

import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.model.*
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.collect
import org.junit.Assert.*
import org.junit.Rule
import com.example.layanalyzer.capture.cellular.OptionalExternalCellularTest
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder

class CellularStorageSizeTest {
    @get:Rule val temporary = TemporaryFolder()
    private fun repository() = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
        override fun syncDirectory(directory: File) {}
    })
    private fun bytes(directory: File) = directory.walkTopDown().filter { it.isFile }.sumOf { it.length() }
    private fun row(repository: CellularRawRepository, id: String) = requireNotNull(repository.historyEntry(id))

    @Test fun convertedHistoryIncludesIndexStructuredMetadataAndReadableCache() {
        val repository = repository()
        val initial = CellularStorageFixtures.save(repository)
        val converted = CellularLteConversion(repository).convert(initial.captureId)
        assertTrue(converted.structuredArtifacts.isNotEmpty())
        assertNotNull(converted.conversionIndex)
        repository.readable(initial.captureId)
        repository.rename(initial.captureId, "Synthetic storage")
        val cache = File(repository.directory(initial.captureId), "local-cache").apply { mkdir() }
        File(cache, "page-index.bin").writeBytes(ByteArray(4096))
        val expected = bytes(repository.directory(initial.captureId))
        assertTrue(expected > converted.rawSegments.sumOf { it.lengthBytes } +
            converted.decodedArtifacts.sumOf { a -> a.segments.sumOf { it.lengthBytes } })
        assertEquals(expected, row(repository, initial.captureId).sizeBytes)
        assertEquals(initial.rawSegments.sumOf { it.lengthBytes }, row(repository, initial.captureId).cellularRaw!!.rawSizeBytes)
    }

    @Test fun zeroRecordSessionStillCountsItsManifestAndLocalName() {
        val repository = repository()
        val manifest = LteFullFixtures.manifest(LteFullFixtures.clock)
        repository.create(manifest).use { it.finish(LteFullFixtures.result(0, 0)) }
        repository.rename(manifest.captureId, "Empty session")
        val entry = row(repository, manifest.captureId)
        assertEquals(0L, entry.cellularRaw!!.recordCount)
        assertEquals(bytes(repository.directory(manifest.captureId)), entry.sizeBytes)
        assertTrue(entry.sizeBytes > 0)
        assertEquals(0L, entry.cellularRaw!!.rawSizeBytes)
    }

    @Test fun sizeOrderAndBatchTotalMatchTheActualDeletionScope() = runBlocking {
        val repository = repository()
        val first = CellularStorageFixtures.save(repository)
        val second = CellularStorageFixtures.save(repository)
        // First has far more derived data, even though both raw inputs have the same length.
        File(repository.directory(first.captureId), "record-frame-index-9999.jsonl").writeBytes(ByteArray(32768))
        File(repository.directory(first.captureId), "readable-decoded-9999.pcap").writeBytes(ByteArray(8192))
        File(repository.directory(second.captureId), "structured-9999.jsonl.gz").writeBytes(ByteArray(1024))
        val outside = File(repository.root.parentFile, "${first.captureId}.pcap").apply { writeBytes(ByteArray(65536)) }
        val expected = bytes(repository.directory(first.captureId)) + bytes(repository.directory(second.captureId))
        val rows = filterCaptureHistory(repository.history(), "", CaptureHistorySort.Size, false)
        assertEquals(listOf(first.captureId, second.captureId), rows.map { it.cellularRaw!!.captureId })
        assertEquals(expected, rows.sumOf { it.sizeBytes })
        val result = deleteCaptureHistory(rows, { null }) { repository.purge(it.cellularRaw!!.captureId) }
        assertTrue(result.failures.isEmpty())
        assertEquals(2, result.deletedPaths.size)
        assertTrue(repository.history().isEmpty())
        assertEquals(65536L, outside.length())
    }

    @Test fun readableCreationPublishesTheNewTotalToHistoryObservers() = runBlocking {
        val repository = repository()
        val id = CellularStorageFixtures.save(repository).captureId
        CellularLteConversion(repository).convert(id)
        var observed = -1L
        val collector = launch(Dispatchers.Unconfined) {
            CellularRawRepository.revision.collect { observed = row(repository, id).sizeBytes }
        }
        try {
            val before = observed
            val readable = repository.readable(id)
            assertEquals(before + readable.length(), observed)
            assertEquals(bytes(repository.directory(id)), observed)
        } finally { collector.cancelAndJoin() }
    }

    @Test fun oldGenerationCleanupAndReconversionPublishTheirFinalSize() = runBlocking {
        val repository = repository()
        val id = CellularStorageFixtures.save(repository).captureId
        val previous = CellularLteConversion(repository).convert(id)
        val orphan = File(repository.directory(id), "structured-9999.jsonl").apply { writeBytes(ByteArray(16384)) }
        var observed = -1L
        val collector = launch(Dispatchers.Unconfined) {
            CellularRawRepository.revision.collect { observed = row(repository, id).sizeBytes }
        }
        try {
            CaptureFileAccess.idle(listOf(repository.directory(id))) {
                repository.cleanupOrphanDerivativesWhileIdle(previous)
            }
            assertFalse(orphan.exists())
            assertEquals(bytes(repository.directory(id)), observed)
            val replacement = CellularLteConversion(repository).convert(id)
            assertNotEquals(previous.conversionIndex!!.file, replacement.conversionIndex!!.file)
            assertFalse(repository.asset(id, previous.conversionIndex.file).exists())
            assertEquals(bytes(repository.directory(id)), observed)
        } finally { collector.cancelAndJoin() }
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun historyCannotCountOrDeleteAssetsThroughRedirectedDirectories() {
        val repository = repository()
        val id = CellularStorageFixtures.save(repository).captureId
        val outside = temporary.newFolder()
        File(outside, "unrelated.bin").writeBytes(ByteArray(32768))
        val link = File(repository.directory(id), "redirect")
        // Windows without symlink privileges is exercised by the Android companion test.
        org.junit.Assume.assumeTrue(runCatching { Files.createSymbolicLink(link.toPath(), outside.toPath()); true }.getOrDefault(false))
        try {
            assertThrows(java.io.IOException::class.java) { repository.historyEntry(id) }
            assertTrue(repository.history().isEmpty())
            assertEquals(32768L, File(outside, "unrelated.bin").length())
        } finally { Files.deleteIfExists(link.toPath()) }
    }

    @Test fun storageUnitsUseBinaryPrefixesConsistently() {
        assertEquals("Unknown size", (-1L).formatStorageSize())
        assertEquals("0 B", 0L.formatStorageSize())
        assertEquals("1023 B", 1023L.formatStorageSize())
        assertEquals("1.0 KiB", 1024L.formatStorageSize())
        assertEquals("1.0 MiB", (1024L * 1024).formatStorageSize())
        assertEquals("10.0 GiB", (10L * 1024 * 1024 * 1024).formatStorageSize())
    }
}
