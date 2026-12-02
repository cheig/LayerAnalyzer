package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.*
import com.example.layanalyzer.model.*
import com.example.layanalyzer.ui.components.*
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.io.File
import java.io.FileInputStream
import java.nio.file.Files
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

class CellularStorageUiTest {
    // OEM firmware can refuse ActivityScenario launches from a background instrumentation process.
    @get:Rule(order = 0) val foreground = object : ExternalResource() {
        override fun before() {
            val runner = InstrumentationRegistry.getInstrumentation()
            runner.uiAutomation.executeShellCommand("am start -W -n ${runner.targetContext.packageName}/androidx.activity.ComponentActivity").use {
                val output = FileInputStream(it.fileDescriptor).bufferedReader().readText()
                check("Error:" !in output && "Exception" !in output) { output }
            }
        }
    }
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private fun label(id: Int, vararg args: Any) = compose.activity.getString(id, *args)
    private fun size(capture: RecentCapture) = label(R.string.cell_session_storage_size, capture.sizeBytes.formatStorageSize())
    private fun rawSize(capture: RecentCapture) = label(R.string.cell_raw_data_size, capture.cellularRaw!!.rawSizeBytes.formatStorageSize())
    private fun awaitText(text: String) = compose.waitUntil(10_000) {
        compose.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty()
    }
    private fun withRepository(block: (CellularRawRepository) -> Unit) {
        val temp = Files.createTempDirectory(compose.activity.cacheDir.toPath(), "storage-ui-").toFile()
        try { block(CellularRawRepository(temp, File(temp, "captures").apply { mkdir() })) }
        finally { temp.deleteRecursively() }
    }

    @Test fun sizeSortingAndBatchConfirmationFollowCacheAndConversionChanges() = withRepository { repository ->
        val first = CellularStorageFixtures.save(repository).captureId
        val second = CellularStorageFixtures.save(repository).captureId
        repository.rename(first, "合成会话：已转换")
        repository.rename(second, "合成会话：仅原始数据")
        CellularLteConversion(repository).convert(first)
        val initial = repository.historyEntry(first)!!
        val other = repository.historyEntry(second)!!
        compose.setContent { LayerAnalyzerTheme {
            val revision by CellularRawRepository.revision.collectAsState()
            val rows by produceState(listOf(initial, other), revision) {
                value = withContext(Dispatchers.IO) { repository.history() }
            }
            CaptureHistoryBrowser(rows, true, {}, {}, { error("Deletion must remain unconfirmed") }, {})
        } }
        compose.onNodeWithTag("history-sort").performClick()
        compose.onNodeWithText(label(R.string.capture_history_sort_size), substring = false).performClick()
        compose.onNodeWithText(size(initial), substring = true).assertIsDisplayed()
        compose.onAllNodesWithText(rawSize(initial)).onFirst().assertIsDisplayed()
        assertTrue(compose.onNodeWithText(initial.displayName).fetchSemanticsNode().boundsInRoot.top <
            compose.onNodeWithText(other.displayName).fetchSemanticsNode().boundsInRoot.top)
        CellularUiScreenshots.capture("f04-history-size-order")
        compose.onNodeWithTag("history-selection-mode").performClick()
        compose.onNodeWithTag("history-select-all").performClick()
        compose.onNodeWithTag("history-delete-selected").performClick()
        val before = label(R.string.capture_history_delete_confirmation, 2, (initial.sizeBytes + other.sizeBytes).formatStorageSize())
        compose.onNodeWithText(before).assertIsDisplayed()
        // Observe the cache while it exists. Reconversion now reclaims it (F07), so the final
        // size can legitimately equal the size before the cache was created.
        val cache = repository.readable(first)
        val cached = repository.historyEntry(first)!!
        assertEquals(initial.sizeBytes + cache.length(), cached.sizeBytes)
        val withCache = label(R.string.capture_history_delete_confirmation, 2, (cached.sizeBytes + other.sizeBytes).formatStorageSize())
        awaitText(withCache)
        compose.onNodeWithText(withCache).assertIsDisplayed()
        CellularLteConversion(repository).convert(first)
        val updated = repository.historyEntry(first)!!
        assertFalse(cache.exists())
        assertTrue(updated.sizeBytes < cached.sizeBytes)
        val after = label(R.string.capture_history_delete_confirmation, 2, (updated.sizeBytes + other.sizeBytes).formatStorageSize())
        awaitText(after)
        compose.onNodeWithText(after).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_session_size_explanation)).assertIsDisplayed()
        compose.onNodeWithTag("history-confirm-delete").assertIsDisplayed()
        CellularUiScreenshots.capture("f04-batch-size-confirmation")
        compose.onNodeWithText(label(R.string.cancel)).performClick()
        assertEquals(2, repository.history().size)
    }

    @Test fun emptySessionHasMetadataSizeInCellularHistory() = withRepository { repository ->
        val manifest = LteFullFixtures.manifest()
        repository.create(manifest).use { it.finish(LteFullFixtures.result(0, 0)) }
        repository.rename(manifest.captureId, "合成空会话：含元数据")
        val entry = repository.historyEntry(manifest.captureId)!!
        assertTrue(entry.sizeBytes > 0)
        compose.setContent { LayerAnalyzerTheme {
            Surface(Modifier.fillMaxSize()) { CellularCaptureHistory(listOf(entry), {}) }
        } }
        compose.onNodeWithText(size(entry)).assertIsDisplayed()
        compose.onNodeWithText(rawSize(entry)).assertIsDisplayed()
        CellularUiScreenshots.capture("f04-empty-session")
    }

    @Test fun homepageSingleConfirmationUsesTheSameSessionSize() = withRepository { repository ->
        val id = CellularStorageFixtures.save(repository).captureId
        CellularLteConversion(repository).convert(id)
        repository.rename(id, "合成会话：单条删除确认")
        val entry = repository.historyEntry(id)!!
        compose.setContent { LayerAnalyzerTheme {
            Surface(Modifier.fillMaxSize()) {
                CaptureHistorySection(listOf(entry), {}, { _, _ -> error("Unexpected rename") }, { error("Deletion must remain unconfirmed") })
            }
        } }
        compose.onNodeWithText(size(entry), substring = true).assertIsDisplayed()
        compose.onNodeWithContentDescription(label(R.string.more_file_actions)).performClick()
        compose.onNodeWithText(label(R.string.delete)).performClick()
        compose.onNode(hasText(size(entry)) and hasAnyAncestor(isDialog())).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_session_size_explanation)).assertIsDisplayed()
        CellularUiScreenshots.capture("f04-single-size-confirmation")
        compose.onNodeWithText(label(R.string.cancel)).performClick()
        assertEquals(entry, repository.historyEntry(id))
    }

    @Test fun existingLongArchiveShowsTheSameSizeInHistoryAndConfirmation() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("cellularStorageExisting") == "true")
        val repository = CellularRawRepository(InstrumentationRegistry.getInstrumentation().targetContext)
        val original = repository.history().maxBy { it.cellularRaw!!.recordCount }
        assertTrue(original.cellularRaw!!.recordCount >= 100_000)
        // Keep the user's title and timestamp out of screenshots; retain the actual storage metadata.
        val entry = original.copy(displayName = "已有长归档（只读大小核验）", openedAtMillis = 0)
        compose.setContent { LayerAnalyzerTheme {
            CaptureHistoryBrowser(listOf(entry), true, {}, {}, { error("Existing archives must not be deleted") }, {})
        } }
        compose.onNodeWithText(size(entry), substring = true).assertIsDisplayed()
        compose.onNodeWithText(rawSize(entry)).assertIsDisplayed()
        CellularUiScreenshots.capture("f04-existing-long-history")
        compose.onNodeWithTag("history-selection-mode").performClick()
        compose.onNodeWithTag("history-select-all").performClick()
        compose.onNodeWithTag("history-delete-selected").performClick()
        compose.onNodeWithText(label(R.string.capture_history_delete_confirmation, 1, entry.sizeBytes.formatStorageSize()))
            .assertIsDisplayed()
        compose.onNodeWithTag("history-confirm-delete").assertIsDisplayed()
        CellularUiScreenshots.capture("f04-existing-long-confirmation")
        compose.onNodeWithText(label(R.string.cancel)).performClick()
        assertEquals(original, repository.historyEntry(original.cellularRaw!!.captureId))
    }
}
