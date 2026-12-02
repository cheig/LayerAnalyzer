// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.data

import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder.LITTLE_ENDIAN
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit.SECONDS
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.*
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class OrdinaryCaptureImportTest {
    @get:Rule val tmp = TemporaryFolder()
    private val dir get() = tmp.root
    private val pcap = ByteBuffer.allocate(24).order(LITTLE_ENDIAN).putInt(0xa1b2c3d4.toInt())
        .putShort(2).putShort(4).putInt(0).putInt(0).putInt(65535).putInt(1).array()
    private val pcapng = ByteBuffer.allocate(28).order(LITTLE_ENDIAN).putInt(0x0a0d0d0a).putInt(28)
        .putInt(0x1a2b3c4d).putShort(1).putShort(0).putLong(-1).putInt(28).array()

    private fun importer(limit: Long, free: () -> Long = { Long.MAX_VALUE }, reserve: Long = 16) =
        OrdinaryCaptureImport(dir, { limit - dir.listFiles()!!.sumOf { it.length() } }, free,
            reserve, "quota", "space", "format", "publish")

    private suspend fun OrdinaryCaptureImport.copy(
        data: ByteArray = pcap, source: () -> InputStream = { data.inputStream() },
        open: suspend (File, Long) -> Unit = { _, _ -> fail("unexpected publication") }
    ) = copyAndOpen("old.pcapng", source, {}) { file, actual, _ -> open(file, actual) }

    @Test fun metadataHintsNeverSupplyAnAdmissionBudget() {
        for (bad in listOf(null, "", "unknown", "-9", "9223372036854775808"))
            assertEquals(-1L, OrdinaryCaptureImport.sizeHint(bad))
        assertEquals(1L, OrdinaryCaptureImport.sizeHint("1"))
        assertEquals(Long.MAX_VALUE, OrdinaryCaptureImport.sizeHint(Long.MAX_VALUE.toString()))
    }

    @Test fun standardPcapngFitsExactlyAlongsideExistingFileAndIsOpenedByActualSize() = runBlocking {
        val old = File(dir, "old.pcapng").apply { writeBytes(pcapng) }
        importer(56, { Long.MAX_VALUE }, Long.MAX_VALUE - 28).copy(pcapng) { file, actual ->
            assertEquals("old-1.pcapng", file.name)
            assertArrayEquals(pcapng, file.readBytes())
            assertEquals(28L, actual)
        }
        assertArrayEquals(pcapng, old.readBytes())
        assertEquals(2, dir.list()!!.size)
    }

    @Test fun reservedLivePathIsNotUsedEvenBeforeWriterCreatesIt() = runBlocking {
        val live = File(dir, "old.pcapng")
        CaptureFileAccess.retainWriting(live).use {
            importer(24).copy { file, _ ->
                assertFalse(live.exists())
                assertEquals("old-1.pcapng", file.name)
                assertArrayEquals(pcap, file.readBytes())
            }
        }
    }

    @Test fun providerNameCannotClaimTheLiveCaptureNamespace() = runBlocking {
        importer(24).copyAndOpen("live-123.pcap", { pcap.inputStream() }, {}) { file, _, _ ->
            assertEquals("import-live-123.pcap", file.name)
            assertFalse(File(dir, "live-123.pcap").exists())
        }
    }

    @Test fun rejectsBeforeCrossingQuotaOrDiskReserve() = runBlocking {
        val other = File(dir, ".live.partial").apply { writeText("keep") }
        for (reason in listOf("quota", "space")) {
            // First 12 bytes fit. Inspect the actual staging file on close, before cleanup.
            val input = object : ByteArrayInputStream(pcap) {
                override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(12, len))
                override fun close() {
                    assertEquals(12L, dir.listFiles()!!.single { it != other }.length())
                }
            }
            var free = 39L
            val imp = importer(if (reason == "quota") 27 else 28, { free })
            val error = runCatching {
                imp.copyAndOpen("x", { input }, { free = 27L }) { _, _, _ -> fail() }
            }.exceptionOrNull()
            assertEquals(reason, error?.message)
            assertEquals(listOf(other.name), dir.list()!!.toList())
            assertEquals("keep", other.readText())
        }
    }

    @Test fun rejectsTruncatedHeaderAndProviderFailureWithoutRemovingSiblings() = runBlocking {
        val other = File(dir, "old.pcapng").apply { writeBytes(pcapng) }
        val imp = importer(100)
        assertEquals("format", runCatching { imp.copy(pcap.copyOf(3)) }.exceptionOrNull()?.message)
        assertEquals("format", runCatching { imp.copy(ByteArray(8)) }.exceptionOrNull()?.message)
        val input = object : ByteArrayInputStream(pcap) {
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (available() == 0) throw IOException("provider")
                return super.read(b, off, len)
            }
        }
        assertEquals("provider", runCatching { imp.copy(source = { input }) }.exceptionOrNull()?.message)
        assertEquals("index", runCatching { imp.copy { _, _ -> throw IOException("index") } }.exceptionOrNull()?.message)
        assertEquals(listOf(other.name), dir.list()!!.toList())
        assertArrayEquals(pcapng, other.readBytes())
    }

    @Test fun finalRecheckCountsStagingOnceAndNoticesOtherUsage() = runBlocking {
        val other = File(dir, "live.pcap")
        val failure = runCatching {
            importer(24).copyAndOpen("x", { pcap.inputStream() }, { other.writeBytes(pcap) }) { _, _, _ -> fail() }
        }.exceptionOrNull()
        assertEquals("quota", failure?.message)
        assertArrayEquals(pcap, other.readBytes())
        assertEquals(1, dir.list()!!.size)
    }

    @Test fun cancelledBlockedReadCannotWriteOrPublishIntoSuccessor() = runBlocking {
        val reading = CompletableDeferred<Unit>()
        val unblock = CountDownLatch(1)
        val input = object : ByteArrayInputStream(pcap) {
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                reading.complete(Unit)
                check(unblock.await(10, SECONDS))
                return super.read(b, off, len)
            }
            override fun close() { assertEquals(0L, dir.listFiles()!!.single().length()) }
        }
        val old = launch { importer(28).copy(source = { input }) }
        withTimeout(10000) { reading.await() }
        old.cancel()
        val next = launch(start = CoroutineStart.UNDISPATCHED) {
            importer(28).copy(pcapng) { file, size ->
                assertEquals("old.pcapng", file.name)
                assertEquals(28L, size)
            }
        }
        unblock.countDown()
        joinAll(old, next)
        assertArrayEquals(pcapng, dir.listFiles()!!.single().readBytes())
    }

    @Test fun cancellationWhilePublishedResultIsQueuedRollsBackOnlyThisImport() = runBlocking {
        val queue = LinkedBlockingQueue<Runnable>()
        val caller = object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) { queue.add(block) }
        }
        val sentinel = File(dir, ".other.partial").apply { writeText("keep") }
        // 确保 withContext(Dispatchers.IO) 先挂起再完成，避免快速路径跳过 caller.dispatch()。
        val allowFinish = CountDownLatch(1)
        val source = object : ByteArrayInputStream(pcap) {
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                check(allowFinish.await(10, SECONDS))
                return super.read(b, off, len)
            }
        }
        val job = launch(caller, start = CoroutineStart.UNDISPATCHED) { importer(28).copy(source = { source }) }
        allowFinish.countDown()
        // IO finished and queued its return. The file exists but has not been handed to open().
        val resume = checkNotNull(queue.poll(10, SECONDS))
        assertArrayEquals(pcap, File(dir, "old.pcapng").readBytes())
        job.cancel()
        resume.run()
        while (!job.isCompleted) checkNotNull(queue.poll(10, SECONDS)).run()
        assertEquals(listOf(sentinel.name), dir.list()!!.toList())
        assertEquals("keep", sentinel.readText())
    }

    @Test fun cancellationAfterNativeAdoptionDoesNotDeleteActiveFile() = runBlocking {
        val adopted = CompletableDeferred<File>()
        val job = launch {
            importer(24).copyAndOpen("active.pcap", { pcap.inputStream() }, {}) { file, _, accept ->
                accept()
                adopted.complete(file)
                awaitCancellation()
            }
        }
        val file = withTimeout(10000) { adopted.await() }
        job.cancelAndJoin()
        assertArrayEquals(pcap, file.readBytes())
        assertFalse(file.canonicalFile in CaptureFileAccess.writingPaths.value)
    }
}
