package com.example.layanalyzer

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.core.content.FileProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewModelScope
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.CaptureFileAccess
import com.example.layanalyzer.data.CaptureSessionCoordinator
import com.example.layanalyzer.data.LocalTimelineEvidence
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.data.ScenarioTemplateStore
import com.example.layanalyzer.data.recipe.LocalRecipeComparison
import com.example.layanalyzer.data.recipe.RecipeReport
import com.example.layanalyzer.data.recipe.Side
import com.example.layanalyzer.model.FileSessionInfo
import com.example.layanalyzer.model.OfflineEvidenceFeatures
import com.example.layanalyzer.ui.components.EvidenceWorkspace
import com.example.layanalyzer.viewmodel.PacketListViewModel
import com.example.layanalyzer.viewmodel.RtpHeuristicPreferenceOps
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test

class OfflineEvidenceRollbackTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun entriesCanBeWithdrawnIndependentlyOfLegacyExport() {
        val features = mutableStateOf(OfflineEvidenceFeatures())
        val clicks = mutableListOf<String>()
        compose.setContent {
            EvidenceWorkspace(features.value, onShowRecipe = { clicks += "recipe" }, onShowTimeline = { clicks += "timeline" },
                workspace = null, frameCount = 5, onPacketClick = {}, onSaveWorkspaceNote = { _, _ -> },
                onRemoveEvidence = {}, exportEnabled = true, onExport = { clicks += "export" },
                onShowFramesOnly = {}, agentIsRunning = false, onAnalyzeWithEvidence = { _, _ -> })
        }
        fun click(id: Int) {
            val label = compose.activity.getString(id)
            compose.onNode(hasScrollToIndexAction()).performScrollToNode(hasText(label))
            compose.onNodeWithText(label).performClick()
        }
        fun absent(id: Int) = compose.onNodeWithText(compose.activity.getString(id)).assertDoesNotExist()
        click(R.string.recipe_title)
        click(R.string.timeline_title)
        compose.runOnIdle { features.value = OfflineEvidenceFeatures(recipe = false) }
        click(R.string.timeline_title)
        absent(R.string.recipe_title)
        compose.runOnIdle { features.value = OfflineEvidenceFeatures(timeline = false) }
        click(R.string.recipe_title)
        absent(R.string.timeline_title)
        compose.runOnIdle { features.value = OfflineEvidenceFeatures(false, false) }
        click(R.string.generate_diagnostic_report)
        absent(R.string.recipe_title)
        absent(R.string.timeline_title)
        assertEquals(listOf("recipe", "timeline", "timeline", "recipe", "export"), clicks)
    }

    @Test fun offlineEntryPreferencesSurviveViewModelReconstruction() = runBlocking {
        fun PacketListViewModel.assertEntries(recipe: Boolean, timeline: Boolean) =
            assertEquals(OfflineEvidenceFeatures(recipe, timeline), preferences.value.offlineFeatures)
        suspend fun PacketListViewModel.changeEntries(change: OfflineEvidenceFeatures.() -> OfflineEvidenceFeatures) {
            val expected = preferences.value.offlineFeatures.change()
            updatePreferences(preferences.value.copy(offlineFeatures = expected))
            withTimeout(10_000) { preferences.first { it.offlineFeatures == expected } }
        }

        withIsolatedListContext { context ->
            // Simulate pre-feature preferences, not a model already initialized with today's defaults.
            val legacy = context.getSharedPreferences(RtpHeuristicPreferenceOps.PREFERENCE_FILE, Context.MODE_PRIVATE)
            assertTrue(legacy.edit().putBoolean("colorRulesEnabled", false).commit())
            context.withFreshModel {
                assertFalse(preferences.value.colorRulesEnabled)
                assertEntries(recipe = true, timeline = true)
                changeEntries { copy(recipe = false) }
                assertEntries(recipe = false, timeline = true)
            }
            context.withFreshModel {
                assertEntries(recipe = false, timeline = true)
                changeEntries { copy(timeline = false) }
                assertEntries(recipe = false, timeline = false)
                changeEntries { copy(recipe = true) }
                assertEntries(recipe = true, timeline = false)
            }
            context.withFreshModel { assertEntries(recipe = true, timeline = false) }
        }
    }

    @Test fun realAndroidRecipeMatchesBothGoldensAndRestoresLegacyFilteredRead() = runBlocking {
        NativeTestSupport.awaitApplicationEngine()
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val assets = instrumentation.context.assets
        val dir = Files.createTempDirectory(instrumentation.targetContext.cacheDir.toPath(), "offline-recipe").toFile()
        // Never load or overwrite the installed app's A/B slots.
        val context = object : ContextWrapper(instrumentation.targetContext) {
            override fun getNoBackupFilesDir(): File = dir
        }
        val repository = PacketRepository()
        val sessions = CaptureSessionCoordinator(repository)
        val comparison = LocalRecipeComparison(context, repository, sessions, ScenarioTemplateStore(context).load())
        try {
            for ((side, role) in listOf(Side.A to "a", Side.B to "b")) {
                val file = File(dir, "$role.pcap")
                val bytes = assets.open(file.name).use { it.readBytes() }
                file.writeBytes(bytes)
                val info = repository.openFile(file.path).getOrThrow()
                sessions.registerOpenedSession(info).getOrThrow()
                assertTrue(sessions.applyUserFilter("frame.number == 4").success)
                val expected = assets.open("$role.report.json").bufferedReader().use { RecipeReport.fromJson(JSONObject(it.readText())) }
                assertEquals(expected, comparison.record(side, info))
                assertEquals(expected, comparison.load()[side])
                val timeline = LocalTimelineEvidence(repository, sessions)
                assertTrue(timeline.current(timeline.read(info)))
                assertEquals("frame.number == 4", repository.getAppliedDisplayFilter())
                assertEquals(listOf(4L), repository.getPacketSummaries(0, 5).map { it.frameNumber })
                assertNotNull(repository.getPacketDetails(4))
                assertArrayEquals(bytes, file.readBytes())
            }
        } finally {
            repository.closeFile()
            dir.deleteRecursively()
        }
    }
}

class OrdinaryCaptureUriImportTest {
    @Test fun opensPrivateCopyOfProviderPcap() = runBlocking {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val target = instrumentation.targetContext
        requireIdleApplicationEngine(target)

        val bytes = instrumentation.context.assets.open("a.pcap").use { it.readBytes() }
        assertEquals(986, bytes.size)
        val exports = Files.createDirectories(target.filesDir.resolve("exports").toPath())
        val sourceDir = Files.createTempDirectory(exports, "ordinary-import-").toFile()
        try {
            val source = sourceDir.resolve("a.pcap").apply { writeBytes(bytes) }
            val uri = FileProvider.getUriForFile(target, "${target.packageName}.fileprovider", source)
            withIsolatedListContext { context ->
                context.withFreshModel { packets ->
                    openCaptureUri(uri, fallbackName = "fallback.pcap")
                    val info = awaitImportedFixture()
                    assertEquals(source.name, info.displayName)
                    assertEquals(986L, info.sizeBytes)
                    assertEquals(5, info.frameCount)
                    assertEquals(info, packets.currentFile())
                    val adopted = File(info.localPath).canonicalFile
                    val captures = context.filesDir.resolve("captures").canonicalFile
                    assertEquals(captures, adopted.parentFile)
                    withContext(Dispatchers.IO) {
                        assertFalse(Files.isSameFile(source.toPath(), adopted.toPath()))
                        assertArrayEquals(bytes, adopted.readBytes())
                        assertEquals(listOf(1L, 2L, 3L, 4L, 5L), packets.getPacketSummaries(0, 5).map { it.frameNumber })
                        assertFalse(checkNotNull(captures.list()).any { it.endsWith(".partial") })
                    }
                }
            }
            assertArrayEquals(bytes, source.readBytes())
        } finally {
            check(sourceDir.deleteRecursively())
        }
    }
}

class LegacyFilteredCaptureExportTest {
    @Test fun exportsOnlySelectedFrameWithBothEvidenceEntriesDisabled() = runBlocking {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        requireIdleApplicationEngine(instrumentation.targetContext)
        val bytes = instrumentation.context.assets.open("a.pcap").use { it.readBytes() }
        withIsolatedListContext { context ->
            val input = context.cacheDir.resolve("a.pcap").apply { writeBytes(bytes) }
            val (export, frame4) = context.withFreshModel { packets ->
                openCaptureUri(Uri.fromFile(input))
                val info = awaitImportedFixture()
                val source = File(info.localPath).canonicalFile
                assertEquals(context.filesDir.resolve("captures").canonicalFile, source.parentFile)
                assertEquals(5, info.frameCount)
                val disabled = OfflineEvidenceFeatures(recipe = false, timeline = false)
                updatePreferences(preferences.value.copy(offlineFeatures = disabled))
                withTimeout(10_000) { preferences.first { it.offlineFeatures == disabled } }
                assertEquals(disabled, preferences.value.offlineFeatures)

                val filter = "frame.number == 4"
                applyDisplayFilter(filter)
                withTimeout(30_000) {
                    combine(filterResult, isFiltering, displayFilterUiState) { result, busy, ui ->
                        assertFalse("Filter failed: ${result?.error}", result?.success == false)
                        !busy && ui.appliedExpression == filter && ui.visibleCount == 1
                    }.first { it }
                }
                fun assertSourceView() {
                    assertEquals(info, currentFile.value)
                    assertEquals(info, packets.currentFile())
                    assertEquals(filter, packets.getAppliedDisplayFilter())
                    assertEquals(listOf(4L), packets.getPacketSummaries(0, 5).map { it.frameNumber })
                }
                assertSourceView()
                val selected = packets.getPacketBytes(4)
                assertTrue("Source frame 4 is empty", selected.isNotEmpty())

                exportFilteredCaptureForShare()
                val share = withTimeout(30_000) {
                    exportState.first {
                        assertNull("Filtered export failed: ${it.error}", it.error)
                        !it.isExporting && it.shareResult != null
                    }.shareResult!!
                }
                assertEquals("application/vnd.tcpdump.pcap", share.mimeType)
                val output = File(share.filePath).canonicalFile
                assertTrue(output.toPath().startsWith(context.filesDir.resolve("exports").canonicalFile.toPath()))
                assertTrue(output.isFile)
                assertFalse(Files.isSameFile(source.toPath(), output.toPath()))
                assertSourceView()
                assertArrayEquals(bytes, source.readBytes())
                assertArrayEquals(bytes, input.readBytes())
                closeFile()
                withTimeout(10_000) {
                    while (packets.currentSessionHandle() != 0L) delay(25)
                }
                assertEquals(0L, packets.currentSessionHandle())
                output to selected
            }

            // Source session and model readers are retired before opening another native file.
            withContext(Dispatchers.IO) {
                val reader = PacketRepository()
                try {
                    assertEquals(1, reader.openFile(export.path).getOrThrow().frameCount)
                    assertEquals(listOf(1L), reader.getPacketSummaries(0, 5).map { it.frameNumber })
                    assertArrayEquals(frame4, reader.getPacketBytes(1))
                } finally {
                    withContext(NonCancellable) { reader.closeFile() }
                }
            }
        }
    }
}

private suspend fun requireIdleApplicationEngine(target: Context) {
    val app = target.applicationContext as LayerAnalyzerApplication
    val state = withTimeout(30_000) { app.engineState.first { it != EngineState.Initializing } }
    assumeTrue("Leave session restore untouched", state !is EngineState.AwaitingSessionRestore && state != EngineState.RestoringSession)
    assertEquals(EngineState.Ready, state)
    assumeTrue("Requires an idle application repository", app.repository.currentFile() == null && app.repository.currentSessionHandle() == 0L)
}

private suspend fun PacketListViewModel.awaitImportedFixture(): FileSessionInfo {
    val info = withTimeout(30_000) {
        combine(currentFile, openError) { file, error ->
            assertNull("Import failed: $error", error)
            file
        }.first { it != null }!!
    }
    // Open publishes the file before fingerprinting and releasing the import writer.
    withTimeout(30_000) {
        val fingerprint = workspace.first { it != null }!!.fileFingerprint
        assertEquals("bba67519df71ced86d965f078a2d7378658685afa0bd0486da555580a57baa31", fingerprint)
        val adopted = File(info.localPath).canonicalFile
        CaptureFileAccess.writingPaths.first { adopted !in it }
    }
    return info
}

private suspend fun withIsolatedListContext(test: suspend (Context) -> Unit) {
    val base = InstrumentationRegistry.getInstrumentation().targetContext
    val root = Files.createTempDirectory(base.cacheDir.toPath(), "offline-list-").toFile()
    val preferenceNames = mutableSetOf<String>()
    val context = object : ContextWrapper(base) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = root.resolve("files")
        override fun getNoBackupFilesDir(): File = root.resolve("no_backup")
        override fun getCacheDir(): File = root.resolve("cache")
        @Synchronized override fun getSharedPreferences(name: String, mode: Int): SharedPreferences {
            val ownedName = "${root.name}_$name"
            preferenceNames.add(ownedName)
            return base.getSharedPreferences(ownedName, mode)
        }
    }
    try {
        listOf(context.filesDir, context.noBackupFilesDir, context.cacheDir).forEach { check(it.mkdir()) }
        test(context)
    } finally {
        try {
            for (name in preferenceNames) {
                // Wait for pending apply() writes before deleting this test's preference file.
                check(base.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit())
                check(base.deleteSharedPreferences(name))
            }
        } finally {
            check(root.deleteRecursively())
        }
    }
}

private suspend fun <T> Context.withFreshModel(test: suspend PacketListViewModel.(PacketRepository) -> T): T =
    withContext(Dispatchers.Main) {
        val store = ViewModelStore()
        val packets = PacketRepository()
        val model = PacketListViewModel(packets, CaptureSessionCoordinator(packets), this@withFreshModel)
        store.put("list", model)
        val scopeJob = model.viewModelScope.coroutineContext.job
        try {
            model.test(packets)
        } finally {
            withContext(NonCancellable) {
                store.clear()
                scopeJob.join() // Retire readers and any cancelled open before closing or deleting files.
                if (packets.currentSessionHandle() != 0L) packets.closeFile()
            }
        }
    }
