package com.example.layanalyzer.data

import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.model.*
import java.io.File
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CaptureHistoryRepositoryTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test fun retainedImportsBeyondTheOldRecentLimitSurviveRestartAndKeepSavedMetadata() {
        val root = temporary.newFolder()
        val files = (1..15).map { n -> File(root, "import-$n.pcap").apply { writeBytes(byteArrayOf(1, 2, 3)) } }
        File(root, ".unfinished.pcap.partial").writeText("pending")
        assertTrue(File(root, "interrupted.pcapng").createNewFile())
        File(root, "keylog.txt").writeText("not a capture")
        val recent = files.takeLast(10).map { RecentCapture("Saved ${it.name}", it.length(), it.path,
            Long.MAX_VALUE, frameCount = 21, hasSavedWorkspace = true) }
        val restored = mergeCaptureHistory(recent, CaptureArtifactRepository(root).history())
        assertEquals(15, restored.size)
        assertEquals(files.map { it.path }.toSet(), restored.map { it.localPath }.toSet())
        assertEquals("Saved import-15.pcap", restored.single { it.localPath == files.last().path }.displayName)
        assertTrue(restored.take(10).all { it.frameCount == 21 && it.hasSavedWorkspace })
        assertTrue(restored.none { it.isCellularCapture })
    }

    @Test fun allHistoryIncludesSavedVpnAndCellularSessionsWithoutIncludingActiveSessionsOrTheirSegments() {
        val root = temporary.newFolder()
        val repository = CaptureArtifactRepository(root)
        repository.commit(CaptureArtifactManifest("vpn-saved", complete = true))
        repository.writeUnfinalized(CaptureArtifactManifest("vpn-active"))
        CellularArtifactOutput(repository, CellularProfile.Lte, false, 1000, 0).use { output ->
            output.subscribed(Capability(1, 1001, 0))
            output.append(1, byteArrayOf(1, 2))
            output.finish(CellularSessionResult(ProbeState.Stopped, null,
                CellularCounters(1, 0, 0, 0, 0, 0, 0, 1, 0), false), false)
        }
        val history = CaptureArtifactRepository(root).history()
        assertEquals(2, history.size)
        assertEquals(1, history.count { it.isCellularCapture })
        assertEquals(1, history.count { !it.isCellularCapture })
        assertEquals(1, repository.cellularHistory().size)
        assertTrue(history.none { it.localPath.contains("vpn-active") })
    }

    @Test fun cancelledRecordAndStatusReadsReleaseTheirLeasesAndLeaveTheArchiveReadable() {
        val repository = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
            override fun syncDirectory(directory: File) {}
        })
        val manifest = LteFullFixtures.manifest(LteFullFixtures.clock)
        repository.create(manifest).use { writer ->
            (1..60).forEach { writer.append(LteFullFixtures.record(it.toLong())) }
            writer.finish(LteFullFixtures.result(60, 60))
        }
        val id = manifest.captureId
        val converted = CellularLteConversion(repository).convert(id)
        var checks = 0
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
            repository.page(id, cancelled = { ++checks > 5 })
        }.reason)
        checks = 0
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
            repository.recordStatuses(id, setOf(1), cancelled = { ++checks > 5 })
        }.reason)
        assertEquals(converted, repository.read(id))
        assertEquals(50, repository.page(id).size)
        assertEquals(10, repository.page(id, afterId = 50).size)
        assertEquals(1, repository.recordStatuses(id, setOf(1)).size)
        repository.purge(id)
        assertFalse(repository.directory(id).exists())
    }
}
