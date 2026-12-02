package com.example.layanalyzer.data

import com.example.layanalyzer.capture.LiveCaptureStore
import com.example.layanalyzer.capture.RotatingPcapWriter
import com.example.layanalyzer.model.LiveCaptureManifestConfig
import com.example.layanalyzer.model.RecentCapture
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CaptureActiveHistoryTest {
    @get:Rule val temporary = TemporaryFolder()

    @After fun detachStore() {
        LiveCaptureStore.stop()
        LiveCaptureStore.installArtifactRepository(null)
    }

    private fun row(file: File) = RecentCapture(file.name, file.length(), file.path, 1L)

    private suspend fun Channel<List<RecentCapture>>.awaitPaths(vararg files: File): List<RecentCapture> =
        withTimeout(5000) {
            val paths = files.map { it.path }.toSet()
            var rows = receive()
            while (rows.map { it.localPath }.toSet() != paths) rows = receive()
            rows
        }

    @Test fun activeOrdinaryOutputCannotReturnThroughEitherHistorySource() = runBlocking {
        val root = temporary.newFolder()
        val output = File(root, "live-100.pcap")
        val imported = File(root, "imported.pcap").apply { writeBytes(byteArrayOf(1)) }
        RotatingPcapWriter(output, 1024).use {
            LiveCaptureStore.start(output.path)
            val history = withTimeout(5000) {
                observeCaptureHistory(MutableStateFlow(listOf(row(output))), MutableStateFlow(0)) {
                    CaptureArtifactRepository(root).history()
                }.first()
            }
            assertEquals(listOf(imported.path), history.map { it.localPath })
        }
    }

    @Test fun activeDirectoryExcludesRememberedAnalysisButKeepsSameNamedIndependentFile() = runBlocking {
        val root = temporary.newFolder()
        val repository = CaptureArtifactRepository(root)
        val id = "live-directory"
        val directory = repository.captureDirectory(id).apply { mkdirs() }
        val output = File(directory, "$id.pcap").apply { writeBytes(byteArrayOf(1)) }
        val independent = File(root, "$id.pcap").apply { writeBytes(byteArrayOf(2)) }
        LiveCaptureStore.installArtifactRepository(repository)
        LiveCaptureStore.start(output.path, LiveCaptureManifestConfig(id))
        val history = withTimeout(5000) {
            observeCaptureHistory(MutableStateFlow(listOf(row(repository.analysisFile(id)), row(output))),
                MutableStateFlow(0), loadStored = repository::history).first()
        }
        assertEquals(listOf(independent.path), history.map { it.localPath })
    }

    @Test fun stopNotificationSeesTheCommittedDirectory() = runBlocking {
        val root = temporary.newFolder()
        val repository = CaptureArtifactRepository(root)
        val id = "live-stop"
        val output = File(repository.captureDirectory(id).apply { mkdirs() }, "$id.pcap")
            .apply { writeBytes(byteArrayOf(1)) }
        LiveCaptureStore.installArtifactRepository(repository)
        LiveCaptureStore.start(output.path, LiveCaptureManifestConfig(id))
        val observed = Channel<List<RecentCapture>>(Channel.UNLIMITED)
        val collector = launch(Dispatchers.Unconfined) {
            LiveCaptureStore.state.collect { state ->
                if (!state.isCapturing) observed.send(repository.history())
            }
        }
        try {
            LiveCaptureStore.recordWritersDrained()
            LiveCaptureStore.stop()
            assertEquals(listOf(repository.analysisFile(id).path),
                withTimeout(5000) { observed.receive() }.map { it.localPath })
        } finally { collector.cancel(); observed.close() }
    }

    @Test fun failedDirectoryBecomesVisibleAsIncompleteAfterSealing() = runBlocking {
        val root = temporary.newFolder()
        val repository = CaptureArtifactRepository(root)
        val id = "live-failure"
        val output = File(repository.captureDirectory(id).apply { mkdirs() }, "$id.pcap")
            .apply { writeBytes(byteArrayOf(1)) }
        LiveCaptureStore.installArtifactRepository(repository)
        LiveCaptureStore.start(output.path, LiveCaptureManifestConfig(id))
        LiveCaptureStore.fail("synthetic writer failure")
        val history = withTimeout(5000) {
            observeCaptureHistory(MutableStateFlow(emptyList()), MutableStateFlow(0), loadStored = repository::history).first()
        }
        assertEquals(listOf(repository.analysisFile(id).path), history.map { it.localPath })
        assertFalse((repository.read(id) as CaptureArtifactState.Present).isComplete)
    }

    @Test fun ordinaryStartRotationStopAndFailureRefreshWithoutChangingRecentIndex() = runBlocking<Unit> {
        val root = temporary.newFolder()
        val repository = CaptureArtifactRepository(root)
        val imported = File(root, "imported.pcap").apply { writeBytes(byteArrayOf(1)) }
        val output = File(root, "live-refresh.pcap")
        val recent = MutableStateFlow(listOf(row(imported)))
        val observed = Channel<List<RecentCapture>>(Channel.UNLIMITED)
        val collector = launch {
            observeCaptureHistory(recent, MutableStateFlow(0), loadStored = repository::history).collect { observed.send(it) }
        }
        try {
            observed.awaitPaths(imported)
            val segments = RotatingPcapWriter(output, 45) { LiveCaptureStore.recordSegment(it.path) }.use { writer ->
                LiveCaptureStore.start(output.path)
                repeat(3) { writer.writePacket(1L, byteArrayOf(1, 2, 3, 4), 4) }
                observed.awaitPaths(imported)
                // Re-introducing all segments through the recent-file index must not bypass exclusion.
                recent.value = listOf(row(imported)) + writer.segmentFiles().map(::row)
                observed.awaitPaths(imported)
                writer.segmentFiles()
            }
            // The writer closed, but the session has not sealed yet.
            assertTrue(CaptureFileAccess.writingPaths.value.containsAll(segments.map { it.canonicalFile }))
            LiveCaptureStore.recordWritersDrained()
            LiveCaptureStore.stop()
            // The newly visible row may first reuse recent metadata while the IO
            // refresh is running. Its final size must arrive without another event.
            withTimeout(5000) {
                var stopped = observed.awaitPaths(imported, *segments.toTypedArray())
                while (stopped.any { it.localPath != imported.path && it.sizeBytes != 44L }) {
                    stopped = observed.awaitPaths(imported, *segments.toTypedArray())
                }
            }

            val failed = File(root, "live-failed.pcap")
            RotatingPcapWriter(failed, 1024).use {
                LiveCaptureStore.start(failed.path)
                observed.awaitPaths(imported, *segments.toTypedArray())
            }
            LiveCaptureStore.fail("synthetic failure")
            observed.awaitPaths(imported, failed, *segments.toTypedArray())
        } finally { collector.cancelAndJoin(); observed.close() }
    }

    @Test fun directoryWriterRemainsHiddenUntilCloseEvenIfSessionAlreadyFailed() = runBlocking<Unit> {
        val repository = CaptureArtifactRepository(temporary.newFolder())
        val id = "late-writer"
        val directory = repository.captureDirectory(id).apply { mkdirs() }
        val output = File(directory, "$id.pcap")
        LiveCaptureStore.installArtifactRepository(repository)
        val observed = Channel<List<RecentCapture>>(Channel.UNLIMITED)
        val collector = launch {
            observeCaptureHistory(MutableStateFlow(listOf(row(repository.analysisFile(id)))),
                MutableStateFlow(0), loadStored = repository::history).collect { observed.send(it) }
        }
        try {
            RotatingPcapWriter(output, 1024, captureDirectory = directory).use {
                LiveCaptureStore.start(output.path, LiveCaptureManifestConfig(id))
                observed.awaitPaths()
                LiveCaptureStore.fail("synthetic shutdown timeout")
                assertTrue(CaptureFileAccess.writingPaths.value.contains(directory.canonicalFile))
                // A fresh subscriber must also exclude the remembered analysis path.
                val cold = withTimeout(5000) {
                    observeCaptureHistory(MutableStateFlow(listOf(row(repository.analysisFile(id)))),
                        MutableStateFlow(0), loadStored = repository::history).first()
                }
                assertTrue(cold.isEmpty())
            }
            observed.awaitPaths(repository.analysisFile(id))
        } finally { collector.cancelAndJoin(); observed.close() }
    }

    @Test fun writerBeforeStartIsExcludedButReadLeaseAndSamePrefixSiblingStayVisible() = runBlocking {
        val root = temporary.newFolder()
        val output = File(root, "live.pcap")
        val sibling = File(root, "live.pcap-copy.pcap").apply { writeBytes(byteArrayOf(2)) }
        val repository = CaptureArtifactRepository(root)
        CaptureFileAccess.retain(sibling).use {
            RotatingPcapWriter(output, 1024).use {
                val alias = File(root, "./${output.name}")
                val rows = withTimeout(5000) {
                    observeCaptureHistory(MutableStateFlow(listOf(row(alias))), MutableStateFlow(0), loadStored = repository::history).first()
                }
                assertEquals(listOf(sibling.path), rows.map { it.localPath })
            }
        }
        assertTrue(CaptureFileAccess.writingPaths.value.isEmpty())
    }

    @Test fun slowStoredRefreshCannotReintroduceAnActiveRecentOutput() = runBlocking<Unit> {
        val root = temporary.newFolder()
        val output = File(root, "live-slow.pcap").apply { writeBytes(byteArrayOf(1)) }
        val repository = CaptureArtifactRepository(root)
        val recent = MutableStateFlow(listOf(row(output)))
        val scans = AtomicInteger()
        val refreshing = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val observed = Channel<List<RecentCapture>>(Channel.UNLIMITED)
        val collector = launch {
            observeCaptureHistory(recent, MutableStateFlow(0)) {
                if (scans.incrementAndGet() == 2) {
                    refreshing.complete(Unit)
                    release.await()
                }
                repository.history()
            }.collect { observed.send(it) }
        }
        try {
            observed.awaitPaths(output)
            RotatingPcapWriter(output, 1024).use {
                withTimeout(5000) { refreshing.await() }
                // Removal is independent of the still-blocked filesystem refresh.
                observed.awaitPaths()
                recent.value = listOf(row(output).copy(displayName = "Remembered active output"))
                assertTrue(withTimeout(5000) { observed.receive() }.isEmpty())
                release.complete(Unit)
            }
            observed.awaitPaths(output)
        } finally { release.complete(Unit); collector.cancelAndJoin(); observed.close() }
    }

    @Test fun failedWriterConstructionReleasesItsHistoryExclusion() {
        val directory = temporary.newFolder()
        assertThrows(java.io.IOException::class.java) { RotatingPcapWriter(directory, 1024) }
        assertTrue(CaptureFileAccess.writingPaths.value.isEmpty())
    }

    @Test fun directoryStopAndFailurePublishNewHistoryWithoutAnotherUiEvent() = runBlocking<Unit> {
        val repository = CaptureArtifactRepository(temporary.newFolder())
        LiveCaptureStore.installArtifactRepository(repository)
        val observed = Channel<List<RecentCapture>>(Channel.UNLIMITED)
        val collector = launch {
            observeCaptureHistory(MutableStateFlow(emptyList()), MutableStateFlow(0), loadStored = repository::history)
                .collect { observed.send(it) }
        }
        try {
            observed.awaitPaths()
            for (id in listOf("normal", "failed")) {
                val directory = repository.captureDirectory(id).apply { mkdirs() }
                val output = File(directory, "$id.pcap")
                RotatingPcapWriter(output, 1024, captureDirectory = directory).use {
                    LiveCaptureStore.start(output.path, LiveCaptureManifestConfig(id))
                    if (id == "normal") observed.awaitPaths() else observed.awaitPaths(repository.analysisFile("normal"))
                }
                LiveCaptureStore.recordWritersDrained()
                if (id == "normal") {
                    LiveCaptureStore.stop()
                    observed.awaitPaths(repository.analysisFile(id))
                } else {
                    LiveCaptureStore.fail("synthetic failure")
                    observed.awaitPaths(repository.analysisFile("normal"), repository.analysisFile(id))
                }
            }
        } finally { collector.cancelAndJoin(); observed.close() }
    }
}
