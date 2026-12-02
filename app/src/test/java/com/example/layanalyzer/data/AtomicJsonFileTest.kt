// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.data

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class AtomicJsonFileTest {
    @get:Rule val folder = TemporaryFolder()
    private val target get() = File(folder.root, "history.json")
    private val temp get() = File(folder.root, "history.json.tmp")
    private val old = "{ \"version\": \"旧\" }\n".toByteArray(Charsets.UTF_8)
    private val next = """{"version":"新"}"""

    @Test fun partialWriteFailureLeavesCommittedBytesAndCleansTemp() {
        target.writeBytes(old)
        val fault = IOException("partial write")
        val thrown = assertThrows(IOException::class.java) {
            writeJsonAtomically(target, next, write = { stream, _ ->
                stream.write('{'.code)
                assertArrayEquals(old, target.readBytes())
                throw fault
            })
        }
        assertSame(fault, thrown)
        assertArrayEquals(old, target.readBytes())
        assertFalse(temp.exists())
    }

    @Test fun syncFailureDoesNotReachReplace() {
        target.writeBytes(old)
        val fault = IOException("sync failed")
        val thrown = assertThrows(IOException::class.java) {
            writeJsonAtomically(target, next, sync = { channel ->
                assertEquals(next.toByteArray().size.toLong(), channel.size())
                throw fault
            }, replace = { _, _ -> error("must not publish unsynced data") })
        }
        assertSame(fault, thrown)
        assertArrayEquals(old, target.readBytes())
        assertFalse(temp.exists())
    }

    @Test fun unsupportedAtomicReplaceAfterSyncFailsClosed() {
        target.writeBytes(old)
        var synced = false
        val fault = AtomicMoveNotSupportedException(temp.path, target.path, "injected")
        val thrown = assertThrows(AtomicMoveNotSupportedException::class.java) {
            writeJsonAtomically(target, next, sync = {
                it.force(true)
                synced = true
            }, replace = { from, to ->
                assertTrue(synced)
                assertEquals(temp.canonicalFile, from.toFile())
                assertEquals(target.canonicalFile, to.toFile())
                assertEquals(next, from.toFile().readText())
                assertArrayEquals(old, to.toFile().readBytes())
                throw fault
            })
        }
        assertSame(fault, thrown)
        assertArrayEquals(old, target.readBytes())
        assertFalse(temp.exists())
        writeJsonAtomically(target, next)
        assertEquals(next, target.readText())
    }

    @Test fun restartIgnoresEvenDecodableTempWithOrWithoutACommittedCheckpoint() {
        val job = AnalysisJobCheckpoint(conversationId = "conv", runId = "run", captureFingerprint = "fp", captureLocalPath = "sample")
        val store = AnalysisJobStore(folder.root)
        assertTrue(store.write(job.copy(question = "old")))
        val file = folder.root.listFiles()!!.single()
        val committed = file.readBytes()
        val orphan = File(folder.root, file.name + ".tmp")
        assertTrue(store.write(job.copy(question = "never committed")))
        // Model the disk at process death just before the move; no finally block ran.
        file.copyTo(orphan)
        assertTrue(file.delete())
        val restarted = AnalysisJobStore(folder.root)
        assertTrue(restarted.list().isEmpty())
        file.writeBytes(committed)
        assertEquals("old", restarted.list().single().question)
        assertTrue(restarted.write(job.copy(question = "retry")))
        assertEquals("retry", restarted.list().single().question)
        assertFalse(orphan.exists())
    }

    @Test fun sameTargetWritersSerializeThroughCommitEvenViaPathAlias() {
        target.writeBytes(old)
        val firstReady = CountDownLatch(1)
        val releaseFirst = CountDownLatch(1)
        val secondStarted = CountDownLatch(1)
        val secondWriting = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val first = pool.submit {
                writeJsonAtomically(target, next, sync = {
                    it.force(true)
                    firstReady.countDown()
                    check(releaseFirst.await(10, TimeUnit.SECONDS))
                })
            }
            assertTrue(firstReady.await(10, TimeUnit.SECONDS))
            val alias = File(File(folder.root, "."), target.name)
            val last = """{"version":"last"}"""
            val second = pool.submit {
                secondStarted.countDown()
                writeJsonAtomically(alias, last, write = { stream, text ->
                    secondWriting.countDown()
                    assertEquals(next, target.readText())
                    stream.write(text.toByteArray())
                })
            }
            assertTrue(secondStarted.await(10, TimeUnit.SECONDS))
            assertFalse(secondWriting.await(200, TimeUnit.MILLISECONDS))
            assertArrayEquals(old, target.readBytes())
            releaseFirst.countDown()
            first.get(10, TimeUnit.SECONDS)
            second.get(10, TimeUnit.SECONDS)
            assertEquals(last, target.readText())
            assertFalse(temp.exists())
        } finally {
            releaseFirst.countDown()
            pool.shutdownNow()
        }
    }
}
