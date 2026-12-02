package com.example.layanalyzer

import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.*
import java.io.File
import java.nio.file.Files
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

class CellularStorageDeviceTest {
    @Test fun syntheticStorageMatchesDeletionAndRejectsSymlinksOnAndroid() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val temp = Files.createTempDirectory(context.cacheDir.toPath(), "cell-storage-").toFile()
        val repository = CellularRawRepository(temp, File(temp, "captures").apply { mkdir() })
        try {
            val id = CellularStorageFixtures.save(repository).captureId
            val manifest = CellularLteConversion(repository).convert(id)
            repository.readable(id)
            assertTrue(manifest.structuredArtifacts.isNotEmpty())
            assertEquals(repository.directory(id).walkTopDown().filter { it.isFile }.sumOf { it.length() },
                repository.historyEntry(id)!!.sizeBytes)
            val outside = File(temp, "outside").apply { mkdir() }
            val unrelated = File(outside, "unrelated.bin").apply { writeBytes(ByteArray(32768)) }
            val link = File(repository.directory(id), "redirect")
            Files.createSymbolicLink(link.toPath(), outside.toPath())
            try {
                assertThrows(java.io.IOException::class.java) { repository.historyEntry(id) }
                assertThrows(java.io.IOException::class.java) { repository.purge(id) }
                assertEquals(32768L, unrelated.length())
            } finally { Files.delete(link.toPath()) }
            repository.purge(id)
            assertTrue(repository.history().isEmpty())
            assertEquals(32768L, unrelated.length())
        } finally { temp.deleteRecursively() }
    }

    /** Explicit opt-in; reads file metadata and hashes only, never converts or deletes user archives. */
    @Test fun existingLongArchiveIncludesIndexStructuredResultsAndAllLocalCaches() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("cellularStorageExisting") == "true")
        val runner = InstrumentationRegistry.getInstrumentation()
        val repository = CellularRawRepository(runner.targetContext)
        val entry = repository.history().maxBy { it.cellularRaw!!.recordCount }
        val id = entry.cellularRaw!!.captureId
        val manifest = repository.read(id)
        assertTrue("Expected the retained long archive", manifest.archived >= 100_000)
        val files = repository.directory(id).walkTopDown().filter { it.isFile }.toList()
        val before = files.associate { it.name to LacdArchive.sha256(it) }
        val total = files.sumOf { it.length() }
        val raw = manifest.rawSegments.sumOf { repository.asset(id, it.file).length() }
        val index = repository.asset(id, requireNotNull(manifest.conversionIndex).file).length()
        val structured = manifest.structuredArtifacts.sumOf { repository.asset(id, it.file).length() }
        assertTrue(index > 0 && structured > 0)
        assertEquals(total, entry.sizeBytes)
        assertEquals(raw, entry.cellularRaw!!.rawSizeBytes)
        assertEquals(total, repository.historyEntry(id)!!.sizeBytes)
        assertEquals(before, files.associate { it.name to LacdArchive.sha256(it) })
        runner.sendStatus(2, Bundle().apply {
            putString("stream", "records=${manifest.archived} files=${files.size} totalBytes=$total rawBytes=$raw " +
                "indexBytes=$index structuredBytes=$structured hashesUnchanged=true\n")
        })
    }
}
