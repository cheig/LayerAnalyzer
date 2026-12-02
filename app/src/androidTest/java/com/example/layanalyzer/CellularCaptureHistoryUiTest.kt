package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.CellularLiveCapture
import com.example.layanalyzer.capture.cellular.CellularReadableFixtures
import com.example.layanalyzer.capture.cellular.LteFullFixtures
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.ui.components.CellularFullCaptureScreen
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class CellularCaptureHistoryUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun stoppedCaptureCanExportAndRenameWhileEarlierCaptureStaysViewable() {
        NativeTestSupport.awaitApplicationEngine()
        val repository = CellularRawRepository(context)
        val earlier = "cell-full-${UUID.randomUUID()}"
        val current = "cell-full-${UUID.randomUUID()}"
        val earlierName = "Earlier LTE capture"
        val currentName = "地铁信令测试"
        val samples = CellularReadableFixtures.samples
        fun label(res: Int, vararg args: Any) = context.getString(res, *args)
        fun await(text: String) = compose.waitUntil(10_000) {
            compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
        }
        try {
            CellularReadableFixtures.write(repository, earlier, listOf(CellularReadableFixtures.record(1, samples[0])))
            repository.rename(earlier, earlierName)
            CellularLiveCapture.start(context, current, LteFullFixtures.clock)
            compose.setContent { LayerAnalyzerTheme {
                val revision by CellularRawRepository.revision.collectAsState()
                val history by produceState<List<RecentCapture>>(emptyList(), revision) {
                    value = withContext(Dispatchers.IO) {
                        repository.history().filter { it.cellularRaw?.captureId in setOf(earlier, current) }
                    }
                }
                CellularFullCaptureScreen(vpnCapturing = false, recentFiles = history, onOpen = {}, onBack = {})
            } }
            val export = label(R.string.cell_full_export_short)
            compose.onNodeWithText(export).assertDoesNotExist()

            CellularReadableFixtures.write(repository, current, listOf(CellularReadableFixtures.record(1, samples[3])))
            CellularLiveCapture.finish()
            val defaultName = requireNotNull(repository.historyEntry(current)).displayName
            await(defaultName)
            compose.onNodeWithText(label(R.string.cell_history_raw_counts, 1L, 0)).assertIsDisplayed()
            compose.onNodeWithText(label(R.string.cell_history_not_converted)).assertIsDisplayed()
            compose.onNodeWithText(export).assertDoesNotExist()
            CellularUiScreenshots.capture("19-raw-before-conversion")
            // The production stop flow converts after archiving; the raw fixture does not.
            val converted = CellularLteConversion(repository).convert(current)
            assertEquals(1L, converted.conversion.frameCount)
            await(export)
            compose.onNodeWithText(defaultName).assertIsDisplayed()
            CellularUiScreenshots.capture("20-stopped-capture")
            compose.onNodeWithText(export).performClick()
            compose.onNodeWithText(label(R.string.cell_transfer_upper)).assertIsDisplayed()
            compose.onNodeWithText(label(R.string.cell_transfer_bundle)).assertDoesNotExist()
            CellularUiScreenshots.capture("21-pcap-export")
            compose.onNodeWithText(label(R.string.close)).performClick()

            compose.onNodeWithContentDescription(label(R.string.more_file_actions)).performClick()
            compose.onNodeWithText(label(R.string.cell_capture_rename)).performClick()
            compose.onNode(hasSetTextAction() and hasText(label(R.string.cell_capture_name))).performTextReplacement(currentName)
            compose.onNodeWithText(label(R.string.save)).performClick()
            compose.waitUntil(10_000) { compose.onAllNodes(isDialog()).fetchSemanticsNodes().isEmpty() }
            assertEquals(currentName, repository.historyEntry(current)?.displayName)
            compose.onNodeWithText(label(R.string.cell_capture_history_tab)).performClick()
            await(currentName)
            compose.onNodeWithText(currentName).assertIsDisplayed()
            CellularUiScreenshots.capture("22-renamed-history")
            compose.onNodeWithText(earlierName).performClick()
            val record = label(R.string.cell_raw_record, 1L, "0xB0C0", CellularReadableFixtures.record(1, samples[0]).callbackBytes.size)
            await(record)
            compose.onNodeWithText(record).assertExists()
            compose.onNodeWithText(record).performScrollTo().assertIsDisplayed()
            CellularUiScreenshots.capture("23-earlier-raw-capture")
            compose.onNodeWithText(label(R.string.close)).performClick()
            assertEquals(currentName, CellularRawRepository(context).historyEntry(current)?.displayName)
        } finally {
            CellularLiveCapture.reset()
            if (repository.directory(current).isDirectory) repository.purge(current)
            if (repository.directory(earlier).isDirectory) repository.purge(earlier)
        }
    }
}
