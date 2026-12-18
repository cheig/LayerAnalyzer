package com.example.layanalyzer.data.reference.download

import java.io.File
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ReferenceStagingTest {
    @get:Rule val directory = TemporaryFolder()

    @Test
    fun reopeningRemovesAbandonedJobsAndPreservesInstalledFiles() {
        val installed = directory.newFile("reference.db").apply { writeText("old database") }
        val previous = File(directory.root, "artifacts/old/manifest.json").apply {
            parentFile!!.mkdirs()
            writeText("ready")
        }
        val leftAfterCreation = File(directory.root, "staging/job-created").apply { mkdirs() }
        val leftAfterDownload = File(directory.root, "staging/job-crashed").apply { mkdirs() }
        File(leftAfterDownload, ".lease").createNewFile()
        File(leftAfterDownload, "download.tmp").writeText("partial")
        val unrelated = File(directory.root, "staging/unmanaged").apply { mkdirs() }

        ReferenceStaging(directory.root).recover()

        assertFalse(leftAfterCreation.exists())
        assertFalse(leftAfterDownload.exists())
        assertTrue(unrelated.isDirectory)
        assertEquals("ready", previous.readText())
        assertEquals("old database", installed.readText())
    }

    @Test
    fun secondOwnerPreservesLiveJobsUntilTheirLeaseCloses() {
        val first = ReferenceStaging(directory.root)
        val second = ReferenceStaging(directory.root)
        val live = first.open()
        val partial = File(live.directory, "download.tmp").apply { writeText("still downloading") }
        second.open().use { other ->
            assertNotEquals(live.directory, other.directory)
            assertEquals("still downloading", partial.readText())
        }
        live.close()
        live.close()
        assertFalse(live.directory.exists())
    }

    @Test
    fun cleansNestedOutputOnFailureAndAllowsImmediateRetry() {
        val staging = ReferenceStaging(directory.root)
        var failedDirectory: File? = null
        val failure = runCatching {
            staging.open().use { job ->
                failedDirectory = job.directory
                File(job.directory, "artifact/sections/1.html").apply {
                    parentFile!!.mkdirs()
                    writeText("unpublished")
                }
                throw IOException("installation interrupted")
            }
        }.exceptionOrNull()
        assertEquals("installation interrupted", failure?.message)
        assertFalse(checkNotNull(failedDirectory).exists())
        staging.open().use { job -> assertEquals(listOf(".lease"), job.directory.list()?.toList()) }
    }
}
