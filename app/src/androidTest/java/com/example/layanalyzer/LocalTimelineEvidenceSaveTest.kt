package com.example.layanalyzer

import androidx.core.content.FileProvider
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.CaptureSessionCoordinator
import com.example.layanalyzer.data.LocalTimelineEvidence
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.data.TimelineWindow
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.zip.ZipFile
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

class LocalTimelineEvidenceSaveTest {
    @Test fun savesSelectedPhysicalFrameToLocalProviderAndRejectsStaleRevision() = runBlocking {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val target = instrumentation.targetContext
        val app = target.applicationContext as LayerAnalyzerApplication
        // Do not call NativeTestSupport: a pending restore belongs to the user.
        val state = withTimeout(30_000) { app.engineState.first { it != EngineState.Initializing } }
        assumeTrue("Leave session restore untouched", state !is EngineState.AwaitingSessionRestore && state != EngineState.RestoringSession)
        assertEquals(EngineState.Ready, state)
        assumeTrue("Requires an idle application repository", app.repository.currentFile() == null)

        val exports = Files.createDirectories(target.filesDir.resolve("exports").toPath()).toFile()
        withOwnedDirectory(target.cacheDir) { inputs -> withOwnedDirectory(exports) { outputs ->
            val bytes = instrumentation.context.assets.open("a.pcap").use { it.readBytes() }
            val sha256 = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
            val source = inputs.resolve("a.pcap").apply { writeBytes(bytes) }
            val repository = PacketRepository()
            try {
                val sessions = CaptureSessionCoordinator(repository)
                val file = repository.openFile(source.path).getOrThrow()
                sessions.registerOpenedSession(file).getOrThrow()
                val filter = "frame.number == 2 || frame.number == 4"
                assertTrue(sessions.applyUserFilter(filter).success)
                val evidence = LocalTimelineEvidence(repository, sessions)
                val snapshot = evidence.read(file)
                assertEquals(sha256, snapshot.state.fingerprint)
                // In fixture A the SIP 200 OK is physical frame 4, not its filtered row (2).
                val response = snapshot.timeline.events.single { it.id == "sip-frame-4" }
                val window = TimelineWindow(response.startTime, response.endTime)
                val selected = window.select(snapshot.timeline, file.frameCount, confirmedCommonClock = false)
                val destination = outputs.resolve("timeline.zip")
                val uri = FileProvider.getUriForFile(target, "${target.packageName}.fileprovider", destination)
                evidence.save(target.contentResolver, uri, snapshot, selected)
                assertArchive(destination, sha256, window)
                assertNotNull(repository.getPacketDetails(4L))
                assertTrue(evidence.current(snapshot))
                assertEquals(filter, repository.getAppliedDisplayFilter())
                assertEquals(listOf(2L, 4L), repository.getPacketSummaries(0, file.frameCount).map { it.frameNumber })

                // Return to the same filter and session: only the picker snapshot's revision is stale.
                assertTrue(sessions.applyUserFilter("frame.number == 4").success)
                assertTrue(sessions.applyUserFilter(filter).success)
                assertEquals(snapshot.state.token, sessions.state.value.token)
                assertTrue(sessions.state.value.filterRevision > snapshot.state.filterRevision)
                val sentinel = "must not be truncated".toByteArray()
                destination.writeBytes(sentinel)
                try {
                    evidence.save(target.contentResolver, uri, snapshot, selected)
                    fail("Stale timeline snapshot was saved")
                } catch (_: IllegalStateException) {
                    // This same writable URI would truncate on openOutputStream(uri, "wt").
                }
                assertArrayEquals(sentinel, destination.readBytes())
                assertEquals(filter, repository.getAppliedDisplayFilter())
                assertArrayEquals(bytes, source.readBytes())
            } finally {
                repository.closeFile()
            }
        } }
    }

    private fun assertArchive(file: File, sha256: String, window: TimelineWindow) = ZipFile(file).use { zip ->
        assertEquals(listOf("frames.json", "report.json", "report.md"), zip.entries().asSequence().map { it.name }.sorted().toList())
        fun text(name: String) = zip.getInputStream(zip.getEntry(name)).bufferedReader().use { it.readText() }
        val json = text("report.json")
        val markdown = text("report.md")
        val frames = text("frames.json")
        for (marker in listOf("example.invalid", "SIP/2.0", "m=audio", "192.0.2.")) {
            assertFalse("Fixture payload or address in export: $marker", listOf(json, markdown, frames).any { marker in it })
        }
        val report = JSONObject(json)
        assertEquals("MetadataOnly", report.getString("exportMode"))
        assertFalse(report.getBoolean("payloadIncluded"))
        assertEquals(sha256, report.getString("inputSha256"))
        assertEquals(window.start, report.getDouble("startTime"), 0.0)
        assertEquals(window.end, report.getDouble("endTime"), 0.0)
        val events = report.getJSONArray("events")
        val rows = (0 until events.length()).map { events.getJSONObject(it) }
        fun frameRefs(row: JSONObject) = row.getJSONArray("sourceFrames").let { refs -> (0 until refs.length()).map { refs.getLong(it) } }
        assertEquals(listOf(4L), frameRefs(rows.single { it.getString("id") == "sip-frame-4" }))
        assertEquals(setOf(4L), rows.flatMap(::frameRefs).toSet())
        val index = JSONArray(frames)
        assertEquals(1, index.length())
        assertEquals(4L, index.getJSONObject(0).getLong("frameNumber"))
    }

    private inline fun withOwnedDirectory(parent: File, block: (File) -> Unit) {
        val dir = Files.createTempDirectory(parent.toPath(), "timeline-save-").toFile()
        try { block(dir) } finally { check(dir.deleteRecursively()) }
    }
}
