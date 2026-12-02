package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.example.layanalyzer.capture.cellular.FullCaptureProgress
import com.example.layanalyzer.data.cellularCaptureStartName
import com.example.layanalyzer.model.*
import com.example.layanalyzer.ui.components.*
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/** Synthetic UI metadata only; no existing archive is opened, mutated or deleted. */
class CaptureHistoryRowUiTest {
    @get:Rule(order = 0) val foreground: ExternalResource = CellularConfirmationForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private val started = 1_795_680_000_123L
    private fun label(id: Int, vararg args: Any) = compose.activity.getString(id, *args)
    private fun capture(name: String = "合成会话：地铁 LTE / NR", id: Int = 1) = RecentCapture(
        name, 12_345_678, "/synthetic/u03/$id/manifest.json", started + 86_400_000, 0,
        cellularRaw = CellularRawHistoryInfo("synthetic-$id", emptyList(), 42_423, false, false, true,
            emptyList(), "not_started", 0, started, true, 10_000_000))
    private fun row(entry: RecentCapture) = "capture-row:${entry.localPath}"
    private fun metadata(entry: RecentCapture) = compose.onNodeWithTag("capture-metadata:${entry.localPath}", useUnmergedTree = true)
    private fun metadataText(entry: RecentCapture): List<String> = compose.onAllNodes(
        SemanticsMatcher.keyIsDefined(SemanticsProperties.Text) and
            hasAnyAncestor(hasTestTag("capture-metadata:${entry.localPath}")), useUnmergedTree = true)
        .fetchSemanticsNodes().flatMap { it.config[SemanticsProperties.Text].map { text -> text.text } }

    @Test fun bothEntrancesShowIdenticalStatisticsAndWarningsAndKeepTheirOpenCallbacks() {
        val entry = capture()
        val browser = mutableStateOf(true)
        var openedPath: String? = null
        var openedId: String? = null
        compose.setContent { LayerAnalyzerTheme { Surface(Modifier.fillMaxSize()) {
            if (browser.value) CaptureHistoryBrowser(listOf(entry), true, {}, { openedPath = it.localPath },
                { error("Must not delete") }, {})
            else CellularCaptureHistory(listOf(entry), { openedId = it })
        } } }
        val expected = metadataText(entry)
        listOf(label(R.string.cell_history_raw_counts, 42_423L, 0),
            label(R.string.cell_history_interrupted), label(R.string.cell_history_raw_incomplete),
            label(R.string.cell_history_not_converted)).forEach { compose.onNodeWithText(it).assertIsDisplayed() }
        CellularUiScreenshots.capture("u03-all-history")
        compose.onNodeWithTag(row(entry)).performClick()
        compose.runOnIdle { assertEquals(entry.localPath, openedPath); browser.value = false }
        assertEquals(expected, metadataText(entry))
        CellularUiScreenshots.capture("u03-cellular-history")
        compose.onNodeWithTag(row(entry)).performClick()
        compose.runOnIdle { assertEquals(entry.cellularRaw!!.captureId, openedId) }
    }

    @Test fun selectionKeepsMetadataWidthAndSortKeepsTheSelectedIdentity() {
        val first = capture("A：很长的自定义采集名称，覆盖 LTE 和 NR 的地铁往返信令完整历史记录", 1)
        val second = capture("B：零记录", 2).let { it.copy(openedAtMillis = it.openedAtMillis - 1, cellularRaw = it.cellularRaw!!.copy(
            recordCount = 0, rawComplete = true, complete = true, interrupted = false)) }
        var opened = 0
        compose.setContent { LayerAnalyzerTheme {
            CaptureHistoryBrowser(listOf(first, second), true, {}, { opened++ }, { error("Must not delete") }, {})
        } }
        val before = metadata(first).fetchSemanticsNode().boundsInRoot
        compose.onNodeWithTag("history-selection-mode").performClick()
        val after = metadata(first).fetchSemanticsNode().boundsInRoot
        assertEquals(before.left, after.left, 1f)
        assertEquals(before.width, after.width, 1f)
        compose.onNodeWithTag("capture-select:${first.localPath}").performClick().assertIsOn()
        compose.onNodeWithText(label(R.string.cell_history_interrupted)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_not_converted)).assertIsDisplayed()
        CellularUiScreenshots.capture("u03-selection-long-name")
        compose.onNodeWithTag("history-sort").performClick()
        compose.onNodeWithText(label(R.string.capture_history_sort_name)).performClick()
        compose.onNodeWithTag("capture-select:${first.localPath}").assertIsOn()
        compose.onNodeWithTag("all-capture-list").performScrollToNode(hasTestTag(row(second)))
        compose.onNodeWithTag("capture-select:${second.localPath}").assertIsOff()
        compose.onNodeWithText(label(R.string.cell_history_no_input)).assertIsDisplayed()
        compose.onNodeWithTag(row(second)).performClick()
        compose.onNodeWithTag("capture-select:${second.localPath}").assertIsOn()
        compose.runOnIdle { assertEquals(0, opened) }
    }

    @Test fun defaultNameUsesCaptureTimeWithoutMillisecondsAndCustomNamesAreRetained() {
        val entry = capture(cellularCaptureStartName(started))
        val current = mutableStateOf(entry)
        compose.setContent { LayerAnalyzerTheme { Surface(Modifier.fillMaxSize()) {
            CellularCaptureHistory(listOf(current.value), {})
        } } }
        val time = java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", java.util.Locale.ROOT)
            .withZone(java.time.ZoneId.systemDefault()).format(java.time.Instant.ofEpochMilli(started))
        compose.onNodeWithText(time).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_started_at, time)).assertDoesNotExist()
        compose.runOnIdle { current.value = entry.copy(displayName = "自定义名称 12:34:56.789") }
        compose.onNodeWithText("自定义名称 12:34:56.789").assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_started_at, time)).assertIsDisplayed()
    }

    @Test fun zeroRecordsPartialDecodeAndUnknownIntegrityStayReadable() {
        val base = capture("合成空会话：含元数据")
        val entry = mutableStateOf(base.copy(cellularRaw = base.cellularRaw!!.copy(
            recordCount = 0, interrupted = false, complete = true, rawComplete = true, rawSizeBytes = 0)))
        compose.setContent { LayerAnalyzerTheme { Surface(Modifier.fillMaxSize()) {
            CellularCaptureHistory(listOf(entry.value), {})
        } } }
        compose.onNodeWithText(label(R.string.cell_history_raw_counts, 0L, 0)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_no_input)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_session_storage_size, base.sizeBytes.formatStorageSize())).assertIsDisplayed()
        CellularUiScreenshots.capture("u03-empty")
        compose.runOnIdle { entry.value = base.copy(frameCount = 123, cellularRaw = base.cellularRaw!!.copy(
            rawComplete = null, conversionState = "complete", undecodedRecords = 2)) }
        compose.onNodeWithText(label(R.string.cell_history_raw_unknown)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_partially_decoded, 2L)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_conversion_failed)).assertDoesNotExist()
        CellularUiScreenshots.capture("u03-partial")
    }

    @Test fun pcapAndLegacyCellularKeepCountsWorkspaceAndOpenEligibility() {
        val pcap = RecentCapture("ordinary.pcap", 1024, "/ordinary", started, 12, hasSavedWorkspace = true)
        val legacy = pcap.copy(displayName = "legacy-empty.pcap", localPath = "/legacy", frameCount = 0,
            cellular = CellularHistoryInfo(emptyMap(), emptyList(), false, true))
        var opened: String? = null
        compose.setContent { LayerAnalyzerTheme { Surface(Modifier.fillMaxSize()) {
            CaptureHistoryList(listOf(pcap, legacy), false, { opened = it.localPath }, {})
        } } }
        compose.onNodeWithText("12 ${label(R.string.frames_short)}").assertIsDisplayed()
        compose.onAllNodesWithText(label(R.string.workspace_saved)).assertCountEquals(2)
        compose.onNodeWithTag(row(pcap)).performClick()
        compose.runOnIdle { assertEquals(pcap.localPath, opened) }
        compose.onNodeWithTag(row(legacy)).assertIsNotEnabled()
        compose.onNodeWithText(label(R.string.cell_history_interrupted)).assertIsDisplayed()
    }

    @Test fun historyFooterExplicitlyStartsANewCapture() {
        var starts = 0
        compose.setContent { LayerAnalyzerTheme {
            CellularCaptureFooter(FullCaptureProgress(), true, { error("Must not stop") }, { starts++ }, historyTab = true)
        } }
        compose.onNodeWithText(label(R.string.start)).assertDoesNotExist()
        compose.onNodeWithText(label(R.string.cell_history_start_new)).assertIsDisplayed().performClick()
        compose.runOnIdle { assertEquals(1, starts) }
    }

    @Test fun cellularHistoryTabSelectsOnlyRawSessionsForBatchDeletion() {
        val first = capture(id = 1)
        val second = capture("另一份信令记录", 2)
        val pcap = RecentCapture("keep.pcap", 1024, "/keep.pcap", started)
        val rows = mutableStateOf(listOf(first, second, pcap))
        val requested = mutableListOf<RecentCapture>()
        compose.setContent { LayerAnalyzerTheme {
            CellularFullCaptureScreen(vpnCapturing = true, recentFiles = rows.value, onOpen = {}, onBack = {},
                availableIds = emptySet(), onDeleteHistory = { targets ->
                    requested += targets
                    val removed = targets.map { it.localPath }.toSet()
                    rows.value = rows.value.filterNot { it.localPath in removed }
                    CaptureHistoryDeleteResult(removed, emptyList())
                })
        } }
        compose.onNodeWithText(label(R.string.cell_capture_history_tab)).performClick()
        compose.onNodeWithTag("history-selection-mode").performClick()
        compose.onNodeWithTag("history-select-all").performClick().assertIsOn()
        compose.onNodeWithTag("history-delete-selected")
            .assertTextEquals(label(R.string.capture_history_delete_selected, 2)).performClick()
        compose.onNodeWithTag("history-confirm-delete").performClick()
        compose.runOnIdle {
            assertEquals(setOf(first, second), requested.toSet())
            assertEquals(listOf(pcap), rows.value)
        }
    }

    @Test fun actualHistoryTabLabelsNewCaptureAndRetainsSessionWarnings() {
        val entry = capture()
        compose.setContent { LayerAnalyzerTheme {
            CellularFullCaptureScreen(vpnCapturing = true, recentFiles = listOf(entry), onOpen = {}, onBack = {},
                availableIds = emptySet())
        } }
        compose.onNodeWithText(label(R.string.cell_capture_history_tab)).performClick()
        compose.onNodeWithText(label(R.string.cell_history_start_new)).assertIsDisplayed().assertIsNotEnabled()
        compose.onNodeWithText(label(R.string.cell_history_interrupted)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_not_converted)).assertIsDisplayed()
        CellularUiScreenshots.capture("u03-cellular-tab")
    }
}
