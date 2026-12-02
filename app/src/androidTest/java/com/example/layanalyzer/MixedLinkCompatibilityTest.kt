// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.CaptureSessionCoordinator
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.data.StaleCaptureAnalysisException
import kotlinx.coroutines.runBlocking
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit.SECONDS
import com.example.layanalyzer.model.TimeDisplayFormat
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/** Two ordinary interfaces, three UDP datagrams. File order is deliberately not clock order. */
class MixedLinkCompatibilityTest {
    private val timesUs = listOf(6_000_000, 9_625_000, 8_125_000)
    private val interfaceIds = listOf(0, 1, 0)
    private val packets = (1..3).map { frame ->
        // IPv4 (192.0.2.1 -> 192.0.2.2), UDP (40000 -> 40001), four payload bytes.
        val ip = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN)
            .putInt(0x45000020).putInt(0).putInt(0x4011f6c9).putInt(0xc0000201.toInt()).putInt(0xc0000202.toInt())
            .putShort(40000.toShort()).putShort(40001.toShort()).putShort(12).putShort(0)
            .put(byteArrayOf(65, 66, 67, frame.toByte())).array()
        if (frame == 2) byteArrayOf(2,0,0,0,0,2, 2,0,0,0,0,1, 8,0) + ip + ByteArray(14) else ip
    }

    private fun le(n: Int) = ByteBuffer.allocate(n).order(ByteOrder.LITTLE_ENDIAN)
    private fun capture() = ByteArrayOutputStream().apply {
        write(le(28).putInt(0x0a0d0d0a).putInt(28).putInt(0x1a2b3c4d).putShort(1).putShort(0).putLong(-1).putInt(28).array())
        for (link in listOf(101, 1)) {
            write(le(20).putInt(1).putInt(20).putShort(link.toShort()).putShort(0).putInt(65535).putInt(20).array())
        }
        packets.forEachIndexed { index, bytes ->
            val size = 32 + bytes.size // Both packet lengths are multiples of four.
            write(le(size).putInt(6).putInt(size).putInt(interfaceIds[index]).putInt(0).putInt(timesUs[index])
                .putInt(bytes.size).putInt(bytes.size).put(bytes).putInt(size).array())
        }
    }.toByteArray()

    @Before fun ready() { NativeTestSupport.awaitApplicationEngine() }
    private fun withFile(runTest: (File) -> Unit) {
        val dir = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "mixed-${UUID.randomUUID()}")
        check(dir.mkdir())
        try { runTest(File(dir, "input.pcapng").apply { writeBytes(capture()) }) } finally { dir.deleteRecursively() }
    }

    @Test fun visibleOrderSearchAndExportKeepPhysicalFrameIdentity() = withFile { input ->
        val handle = NativeEngine.openFile(input.path, null)
        assertNotEquals(NativeEngine.getLastError(), 0L, handle)
        try {
            val summaries = NativeEngine.getPacketSummaries(handle, 0, 3)
            assertEquals(interfaceIds, summaries.map { it.interfaceId })
            assertEquals(timesUs.map { it / 1e6 }, summaries.map { it.time })
            fun filter(expression: String) = JSONObject(NativeEngine.applyDisplayFilter(handle, expression))
            assertEquals(2, filter("frame.number > 1").getInt("count"))
            assertFalse(filter("udp &&").getBoolean("success")) // No failed-filter commit.
            assertEquals(listOf(2, 3), NativeEngine.getPacketSummaries(handle, 0, 5).map { it.num })
            assertArrayEquals(intArrayOf(), NativeEngine.searchPackets(handle, "number", "1"))
            assertArrayEquals(intArrayOf(2, 3), NativeEngine.searchPackets(handle, "hex", "41 42 43"))
            assertArrayEquals(packets[1], NativeEngine.getPacketBytes(handle, 1)) // Not visible offset 1.
            assertEquals(2, JSONObject(NativeEngine.buildStatistics(handle, 1.0)).getInt("packetCount"))

            val out = File(input.parentFile, "visible.pcap")
            fun export() = JSONObject(NativeEngine.exportVisibleCapture(handle, out.path))
            val mixed = export()
            assertFalse(mixed.getBoolean("success"))
            assertEquals(0, mixed.getInt("count"))
            assertTrue(mixed.getString("error").contains("Mixed link-layer"))
            assertFalse(out.exists())
            assertEquals(2, filter("frame.interface_id == 0").getInt("count"))
            val homogeneous = export()
            assertTrue(homogeneous.toString(), homogeneous.getBoolean("success"))
            assertEquals(2, homogeneous.getInt("count"))
            val data = ByteBuffer.wrap(out.readBytes()).order(ByteOrder.LITTLE_ENDIAN)
            assertEquals(0xa1b2c3d4.toInt(), data.getInt(0))
            assertEquals(101, data.getInt(20))
            data.position(24)
            for (index in listOf(0, 2)) {
                assertEquals(timesUs[index] / 1_000_000, data.int)
                assertEquals(timesUs[index] % 1_000_000, data.int)
                assertEquals(packets[index].size, data.int)
                assertEquals(packets[index].size, data.int)
                assertArrayEquals(packets[index], ByteArray(packets[index].size).also { data.get(it) })
            }
            assertFalse(data.hasRemaining())
            assertArrayEquals(capture(), input.readBytes())
        } finally { NativeEngine.closeFile(handle) }
    }

    @Test fun statisticsTicketsValidateScopeSessionAndVisibleGolden() = withFile { file ->
        val e = NativeEngine
        val h = e.openFile(file.path, null)
        assertNotEquals(0L, h)
        val ids = mutableListOf<Long>()
        val filter = "frame.number > 1"
        fun ticket() = e.registerStatistics(h, 1, filter).also { assertTrue(it > 0); ids += it }
        fun scan(id: Long, scope: Int = 1) = JSONObject(e.buildStatisticsV2(h, id, scope, 1.0))
        try {
            assertEquals(2, JSONObject(e.applyDisplayFilter(h, filter)).getInt("count"))
            val legacy = JSONObject(e.buildStatistics(h, 1.0))
            assertEquals(2, legacy.getInt("packetCount"))
            assertEquals(92, legacy.getInt("byteCount"))
            assertEquals(-2L, e.registerStatistics(h, 2, filter))
            assertEquals(-1L, e.registerStatistics(h, 1, ""))
            val a = ticket(); val b = ticket()
            e.cancelStatisticsOperation(h, a) // before scan entry
            val cancelled = scan(a)
            assertEquals(-4, cancelled.getInt("statisticsStatus"))
            assertFalse(cancelled.has("packetCount"))
            assertEquals(-2, scan(b, 2).getInt("statisticsStatus"))
            e.cancelStatisticsOperation(h + 1, b) // wrong owner must not affect B
            assertEquals(legacy.toString(), scan(b).toString()) // all fields, in their original order
            assertEquals(-3, scan(b).getInt("statisticsStatus"))
            val stale = ticket()
            e.applyDisplayFilter(h, "")
            e.applyDisplayFilter(h, filter)
            assertEquals(-1, scan(stale).getInt("statisticsStatus"))
            val global = ticket()
            e.cancelLongRunningOperations()
            assertEquals(-4, scan(global).getInt("statisticsStatus"))
            val fresh = ticket()
            assertEquals(legacy.toString(), scan(fresh).toString())
        } finally {
            e.closeFile(h)
            ids.forEach { e.finishStatisticsOperation(h, it) }
        }
        assertEquals(-1L, e.registerStatistics(h, 1, filter))
        assertEquals(-1, scan(ids.last()).getInt("statisticsStatus"))
        assertEquals(-3, e.statisticsStatus(h, ids.last()))
    }

    @Test fun expertAndStatisticsTicketsCannotBeUsedAcrossOperations() = withFile { file ->
        val e = NativeEngine
        val h = e.openFile(file.path, null)
        assertNotEquals(0L, h)
        fun expert(id: Long) = JSONObject(e.getExpertInfoSummaryV2(h, id, 1))
        val a = e.registerExpert(h, 1, "")
        val b = e.registerStatistics(h, 1, "")
        try {
            assertTrue(a > 0 && b > 0)
            assertEquals(-3, expert(b).getInt("expertStatus"))
            assertEquals(-3, JSONObject(e.buildStatisticsV2(h, a, 1, 1.0)).getInt("statisticsStatus"))
            assertEquals(-3, e.expertStatus(h, b))
            assertEquals(-3, e.statisticsStatus(h, a))
            e.cancelExpertOperation(h, b); e.finishExpertOperation(h, b)
            e.cancelStatisticsOperation(h, a); e.finishStatisticsOperation(h, a)
            assertEquals(0, e.statisticsStatus(h, b))
            assertEquals(0, e.expertStatus(h, a))
            e.cancelStatisticsOperation(h, b)
            assertEquals(e.getExpertInfoSummary(h), expert(a).toString())
            val stale = e.registerExpert(h, 1, "")
            try {
                assertTrue(JSONObject(e.applyDisplayFilter(h, "frame.number == 99")).getBoolean("success"))
                assertTrue(JSONObject(e.applyDisplayFilter(h, "")).getBoolean("success"))
                assertEquals(-1, expert(stale).getInt("expertStatus"))
            } finally { e.finishExpertOperation(h, stale) }
        } finally {
            e.finishExpertOperation(h, a); e.finishStatisticsOperation(h, b)
            e.closeFile(h)
        }
    }

    @Test fun cancelExpertAfterFirstFrameLeavesStatisticsReadable() = withFile { file ->
        file.appendOutputStreamForTest(capture().let { it.copyOfRange(68, it.size) })
        val e = NativeEngine
        val h = e.openFile(file.path, null)
        assertNotEquals(0L, h)
        val a = e.registerExpert(h, 1, "")
        val b = e.registerStatistics(h, 1, "")
        val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
        try {
            val scan = worker.submit<String> { e.getExpertInfoSummaryV2(h, a, 1) }
            val deadline = android.os.SystemClock.elapsedRealtime() + 10000
            while (e.expertStatus(h, a) == 0 && !scan.isDone && android.os.SystemClock.elapsedRealtime() < deadline) Thread.yield()
            assertEquals(1, e.expertStatus(h, a))
            e.cancelExpertOperation(h, a)
            val reply = JSONObject(scan.get(10, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals(-4, reply.getInt("expertStatus"))
            assertFalse(reply.has("items"))
            assertEquals(12003, JSONObject(e.buildStatisticsV2(h, b, 1, 1.0)).getInt("packetCount"))
        } finally {
            e.cancelExpertOperation(h, a)
            worker.shutdown()
            check(worker.awaitTermination(30, java.util.concurrent.TimeUnit.SECONDS))
            e.finishExpertOperation(h, a); e.finishStatisticsOperation(h, b)
            e.closeFile(h)
        }
    }

    @Test fun cancelStatisticsAfterFirstDissectedFrame() = withFile { file ->
        // Repeat just the three Enhanced Packet Blocks after the two IDBs.
        val frames = capture().let { it.copyOfRange(68, it.size) }
        file.appendOutputStreamForTest(frames)
        val h = NativeEngine.openFile(file.path, null)
        assertNotEquals(0L, h)
        val a = NativeEngine.registerStatistics(h, 1, "")
        val b = NativeEngine.registerStatistics(h, 1, "")
        val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
        try {
            val result = worker.submit<String> { NativeEngine.buildStatisticsV2(h, a, 1, 1.0) }
            val deadline = android.os.SystemClock.elapsedRealtime() + 10000
            while (NativeEngine.statisticsStatus(h, a) == 0 && !result.isDone && android.os.SystemClock.elapsedRealtime() < deadline) Thread.yield()
            assertEquals(1, NativeEngine.statisticsStatus(h, a)) // read actually started dissecting
            NativeEngine.cancelStatisticsOperation(h, a)
            val reply = JSONObject(result.get(10, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals(-4, reply.getInt("statisticsStatus"))
            assertFalse(reply.has("packetCount"))
            assertEquals(12003, JSONObject(NativeEngine.buildStatisticsV2(h, b, 1, 1.0)).getInt("packetCount"))
        } finally {
            NativeEngine.cancelStatisticsOperation(h, a)
            worker.shutdown()
            check(worker.awaitTermination(30, java.util.concurrent.TimeUnit.SECONDS))
            NativeEngine.finishStatisticsOperation(h, a); NativeEngine.finishStatisticsOperation(h, b)
            NativeEngine.closeFile(h)
        }
    }

    private fun File.appendOutputStreamForTest(frames: ByteArray) = java.io.FileOutputStream(this, true).buffered().use { out ->
        repeat(4000) { out.write(frames) }
    }

    @Test fun repositorySelectsOncePerOpenAndReturnsSameStatistics() = withFile { file ->
        val repo = PacketRepository()
        fun readSession(v2: Boolean): com.example.layanalyzer.model.CaptureStatistics {
            repo.scopedReadsForNextSession = v2
            repo.openFile(file.path).getOrThrow()
            try {
                repo.scopedReadsForNextSession = !v2 // must not change this session
                assertEquals(v2, repo.usesScopedReads()) // UI cancel selects even before any job exists
                val coordinator = com.example.layanalyzer.data.CaptureSessionCoordinator(repo)
                coordinator.onSessionOpened(repo.currentFile()!!)
                return kotlinx.coroutines.runBlocking {
                    assertTrue(coordinator.applyUserFilter("frame.number > 1").success)
                    val stamp = coordinator.visibleReadSnapshot()!!
                    val expert = repo.registerExpert(stamp)
                    try {
                        expert.cancel()
                        if (v2) {
                            val error = runCatching { expert.read(Unit) }.exceptionOrNull()
                            assertEquals("CANCELLED", (error as com.example.layanalyzer.data.ExpertFailure).code)
                        } else assertEquals(repo.getExpertInfoSummary(), expert.read(Unit))
                    } finally { expert.finish() }
                    val freshExpert = repo.registerExpert(stamp)
                    try { assertEquals(repo.getExpertInfoSummary(), freshExpert.read(Unit)) } finally { freshExpert.finish() }
                    val a = repo.registerStatistics(stamp)
                    try {
                        a.cancel() // replacement: v2 aborts just A; legacy has no targeted JNI cancel
                        if (v2) {
                            val error = runCatching { a.read(0.5) }.exceptionOrNull()
                            assertEquals("CANCELLED", (error as com.example.layanalyzer.data.StatisticsFailure).code)
                        } else assertEquals(2, a.read(0.5).packetCount)
                    } finally { a.finish() }
                    val b = repo.registerStatistics(stamp)
                    try { b.read(0.5) } finally { b.finish() }
                }
            } finally { repo.closeFile() }
        }
        val legacy = readSession(false)
        assertEquals(2, legacy.packetCount)
        assertEquals(legacy, readSession(true))
    }

    @Test fun scopedCloseDrainsBeforeLegacyReopen() = withFile { input ->
        val original = input.readBytes()
        val repo = PacketRepository().apply { scopedReadsForNextSession = true }
        val coordinator = CaptureSessionCoordinator(repo)
        coordinator.onSessionOpened(repo.openFile(input.path).getOrThrow())
        val old = coordinator.visibleReadSnapshot()!!
        val ticket = repo.registerStatistics(old)
        val workers = Executors.newFixedThreadPool(2)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        try {
            // Model an already-started output: close must wait, never invoke the write again.
            val output = File(input.parentFile, "derived")
            val export = workers.submit { repo.withCaptureExport(old.analysis) {
                entered.countDown()
                check(release.await(10, SECONDS))
                output.appendBytes(byteArrayOf(42))
            } }
            assertTrue(entered.await(10, SECONDS))
            repo.scopedReadsForNextSession = false
            assertTrue(repo.usesScopedReads())
            coordinator.invalidateSession()
            ticket.cancel()
            val close = workers.submit { repo.closeFile() }
            val deadline = System.nanoTime() + SECONDS.toNanos(5)
            while (runCatching { repo.getFrameCount() }.exceptionOrNull() !is StaleCaptureAnalysisException) {
                check(System.nanoTime() < deadline) { "close did not bar new readers" }
                Thread.yield()
            }
            assertFalse(close.isDone)
            assertThrows(StaleCaptureAnalysisException::class.java) { repo.registerStatistics(old).finish() }
            assertThrows(StaleCaptureAnalysisException::class.java) { repo.registerExpert(old).finish() }
            release.countDown()
            export.get(10, SECONDS)
            close.get(10, SECONDS)
            coordinator.onSessionOpened(repo.openFile(input.path).getOrThrow())
            assertFalse(repo.usesScopedReads())
            val fresh = coordinator.visibleReadSnapshot()!!
            assertNotEquals(old.session, fresh.session)
            ticket.finish() // Late scoped retirement must not touch the new handle.
            val stats = repo.registerStatistics(fresh)
            val expert = repo.registerExpert(fresh)
            try { runBlocking {
                stats.cancel(); expert.cancel() // Legacy has no targeted cancel.
                assertEquals(3, stats.read(1.0).packetCount)
                assertEquals(repo.getExpertInfoSummary(), expert.read(Unit))
            } } finally { stats.finish(); expert.finish() }
            assertArrayEquals(original, input.readBytes())
            assertArrayEquals(byteArrayOf(42), output.readBytes())
        } finally {
            release.countDown()
            workers.shutdown()
            check(workers.awaitTermination(15, SECONDS))
            ticket.finish()
            repo.closeFile()
        }
    }

    @Test fun relativeAndPagedDeltaUseDifferentOrigins() = withFile { file ->
        val repo = PacketRepository()
        repo.openFile(file.path).getOrThrow()
        try {
            assertTrue(repo.applyDisplayFilter("frame.number != 2").success)
            repo.setTimeDisplayFormat(TimeDisplayFormat.Delta)
            assertEquals("+2.125000", repo.getPacketSummaries(1, 1).single().time) // Previous visible, not frame 2.
            assertTrue(repo.applyDisplayFilter("frame.number == 3").success)
            assertEquals("+0.000000", repo.getPacketSummaries(0, 1).single().time)
            repo.setTimeDisplayFormat(TimeDisplayFormat.Relative)
            assertEquals("+2.125000", repo.getPacketSummaries(0, 1).single().time) // Relative to first physical frame.
        } finally { repo.closeFile() }
    }

    @Test fun incompleteFinalRecordDoesNotPublishAPartialSession() = withFile { file ->
        val complete = file.readBytes()
        file.writeBytes(complete.copyOf(complete.size - 8)) // Ordinary interrupted copy, not a snaplen-truncated packet.
        val handle = NativeEngine.openFile(file.path, null)
        try {
            assertEquals(0L, handle)
            assertTrue(NativeEngine.getLastError().startsWith("Stopped scanning capture after 2 frames:"))
        } finally { if (handle != 0L) NativeEngine.closeFile(handle) }
    }
}
