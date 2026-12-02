package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.example.layanalyzer.model.*
import com.example.layanalyzer.ui.components.CaptureHistoryBrowser
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import kotlinx.coroutines.CompletableDeferred
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class CaptureHistoryBatchUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private fun label(id: Int) = compose.activity.getString(id)
    private fun capture(n: Int, name: String = "trace-$n.pcap") =
        RecentCapture(name, n * 1024L, "/synthetic/$n", System.currentTimeMillis() - n * 1000L, n)

    private fun selectMode() = compose.onNodeWithTag("history-selection-mode").performClick()
    private fun search(text: String) {
        compose.onNodeWithTag("history-search").performTextReplacement(text)
        compose.onNodeWithTag("history-search").performImeAction()
    }
    private fun selectAll() = compose.onNodeWithTag("history-select-all").performClick()
    private fun deleteSelected() = compose.onNodeWithTag("history-delete-selected").performClick()
    private fun confirmDelete() = compose.onNodeWithTag("history-confirm-delete").performClick()

    @Test fun filteredSelectAllIncludesOffscreenRowsAndDeletionRequiresConfirmation() {
        val matches = (1..12).map { capture(it, "LTE-$it.pcap") }
        val other = capture(20, "VPN.pcap")
        val captures = mutableStateOf(matches + other)
        val requested = mutableListOf<RecentCapture>()
        compose.setContent { LayerAnalyzerTheme {
            CaptureHistoryBrowser(captures.value, false, {}, {}, { targets ->
                requested += targets
                val paths = targets.map { it.localPath }.toSet()
                captures.value = captures.value.filterNot { it.localPath in paths }
                CaptureHistoryDeleteResult(paths, emptyList())
            }, {})
        } }
        search("  lte  ")
        selectMode()
        selectAll()
        compose.onNodeWithText(compose.activity.getString(R.string.capture_history_delete_selected, 12)).assertIsDisplayed()
        selectAll()
        compose.onNodeWithTag("history-delete-selected").assertIsNotEnabled()
        compose.onNodeWithTag("capture-select:${matches.first().localPath}").performClick()
        compose.onNodeWithText(label(R.string.capture_history_invert)).performClick()
        compose.onNodeWithText(compose.activity.getString(R.string.capture_history_delete_selected, 11)).assertIsDisplayed()
        selectAll()
        compose.waitForIdle()
        CellularUiScreenshots.capture("40-history-filter-selected")
        deleteSelected()
        compose.onNodeWithText(label(R.string.cancel)).performClick()
        compose.runOnIdle { assertTrue(requested.isEmpty()) }
        deleteSelected()
        compose.onNodeWithTag("history-confirm-delete").assertIsDisplayed()
        compose.waitForIdle()
        CellularUiScreenshots.capture("41-history-batch-confirmation")
        confirmDelete()
        compose.runOnIdle {
            assertEquals(matches.map { it.localPath }.toSet(), requested.map { it.localPath }.toSet())
            assertEquals(listOf(other), captures.value)
        }
        compose.onNodeWithText(label(R.string.capture_history_no_matches)).assertIsDisplayed()
        search("")
        compose.onNodeWithText(other.displayName).assertIsDisplayed()
    }

    @Test fun changingSearchDateOrTabClearsSelectionAndCannotDeleteHiddenRows() {
        val pcap = capture(1)
        val raw = capture(2, "cellular session").copy(cellular = CellularHistoryInfo(emptyMap(), emptyList(), true, false))
        val cellular = mutableStateOf(false)
        var opened = false
        compose.setContent { LayerAnalyzerTheme {
            CaptureHistoryBrowser(if (cellular.value) listOf(raw) else listOf(pcap, capture(3).copy(openedAtMillis = 0)),
                cellular.value, { cellular.value = it }, { opened = true }, { error("Must not delete") }, {})
        } }
        selectMode()
        selectAll()
        search("missing")
        compose.onNodeWithTag("history-delete-selected").assertIsNotEnabled()
        compose.onNodeWithTag("history-select-all").assertIsNotEnabled()
        search("")
        selectAll()
        compose.onNodeWithTag("history-period").performClick()
        compose.onNodeWithText(label(R.string.capture_history_period_today)).performClick()
        compose.onNodeWithTag("history-delete-selected").assertIsNotEnabled()
        compose.onNodeWithText("trace-3.pcap").assertDoesNotExist()
        selectAll()
        compose.onNodeWithText(label(R.string.capture_history_cellular)).performClick()
        compose.onNodeWithTag("history-delete-selected").assertIsNotEnabled()
        compose.onNodeWithText(raw.displayName).performClick()
        compose.onNodeWithTag("capture-select:${raw.localPath}").assertIsOn()
        compose.runOnIdle { assertFalse(opened) }
    }

    @Test fun renameIsAvailableOnBothTabsAndKeepsTheSameRecordPath() {
        val pcap = capture(1)
        val raw = capture(2, "A cellular session").copy(cellularRaw = CellularRawHistoryInfo("raw", emptyList(),
            0, true, true, false, emptyList(), "not_started", 0, 0, true))
        val cellular = mutableStateOf(false)
        val captures = mutableStateOf(listOf(pcap, raw))
        val requests = mutableListOf<Pair<String, String>>()
        compose.setContent { LayerAnalyzerTheme {
            CaptureHistoryBrowser(captures.value.filter { it.isCellularCapture == cellular.value }, cellular.value,
                { cellular.value = it }, {}, { error("Must not delete") }, {}, onRename = { row, name ->
                    requests += row.localPath to name
                    captures.value = captures.value.map { if (it.localPath == row.localPath) it.copy(displayName = name) else it }
                })
        } }
        fun rename(row: RecentCapture, name: String) {
            compose.onNodeWithTag("capture-actions:${row.localPath}").performClick()
            compose.onNodeWithText(label(R.string.cell_capture_rename)).performClick()
            compose.onNodeWithTag("history-rename-name").performTextReplacement("   ")
            compose.onNodeWithText(label(R.string.save)).assertIsNotEnabled()
            compose.onNodeWithTag("history-rename-name").performTextReplacement("  $name  ")
            compose.onNodeWithText(label(R.string.save)).performClick()
            compose.onNodeWithText(name).assertIsDisplayed()
            compose.onNodeWithTag("capture-row:${row.localPath}").assertIsDisplayed()
        }
        rename(pcap, "Renamed PCAP")
        compose.onNodeWithText(label(R.string.capture_history_cellular)).performClick()
        rename(raw, "重命名后的信令")
        compose.runOnIdle { assertEquals(listOf(pcap.localPath to "Renamed PCAP", raw.localPath to "重命名后的信令"), requests) }
    }

    @Test fun sortingChangesVisibleOrderInBothDirectionsAndKeepsSelectedRecords() {
        val rows = listOf(capture(1, "Charlie"), capture(2, "Alpha"), capture(3, "Bravo"))
        compose.setContent { LayerAnalyzerTheme {
            CaptureHistoryBrowser(rows, false, {}, {}, { error("Must not delete") }, {})
        } }
        fun before(first: String, second: String) {
            val a = compose.onNodeWithText(first).fetchSemanticsNode().boundsInRoot.top
            val b = compose.onNodeWithText(second).fetchSemanticsNode().boundsInRoot.top
            assertTrue("$first must precede $second", a < b)
        }
        before("Charlie", "Alpha")
        selectMode()
        compose.onNodeWithTag("capture-select:${rows.first().localPath}").performClick()
        compose.onNodeWithTag("history-sort").performClick()
        compose.onNodeWithText(label(R.string.capture_history_sort_name)).performClick()
        before("Alpha", "Bravo")
        before("Bravo", "Charlie")
        compose.onNodeWithTag("capture-select:${rows.first().localPath}").assertIsOn()
        compose.onNodeWithTag("history-sort-direction").performClick()
        before("Charlie", "Bravo")
        compose.onNodeWithTag("history-sort").performClick()
        compose.onNodeWithText(label(R.string.capture_history_sort_size)).performClick()
        before("Bravo", "Alpha")
        before("Alpha", "Charlie")
        compose.onNodeWithTag("history-sort-direction").performClick()
        before("Charlie", "Alpha")
        compose.onNodeWithTag("history-sort").performClick()
        compose.onNodeWithText(label(R.string.capture_history_sort_time)).performClick()
        before("Charlie", "Alpha")
        compose.onNodeWithTag("history-sort-direction").performClick()
        before("Bravo", "Alpha")
        CellularUiScreenshots.capture("42-history-sorting")
    }

    @Test fun deletionShowsProgressBlocksDuplicateRequestsAndRetainsFailuresForRetry() {
        val gate = CompletableDeferred<Unit>()
        val rows = (1..3).map { capture(it) }
        val captures = mutableStateOf(rows)
        var calls = 0
        compose.setContent { LayerAnalyzerTheme {
            CaptureHistoryBrowser(captures.value, false, {}, {}, { targets ->
                calls++
                if (calls == 1) {
                    gate.await()
                    captures.value = listOf(rows.last())
                    CaptureHistoryDeleteResult(rows.take(2).map { it.localPath }.toSet(),
                        listOf(CaptureHistoryDeleteFailure(rows.last(), true)))
                } else {
                    assertEquals(listOf(rows.last()), targets)
                    captures.value = emptyList()
                    CaptureHistoryDeleteResult(targets.map { it.localPath }.toSet(), emptyList())
                }
            }, {})
        } }
        selectMode()
        selectAll()
        deleteSelected()
        confirmDelete()
        compose.onNodeWithTag("history-deleting").assertIsDisplayed()
        compose.onNodeWithTag("history-delete-selected").assertIsNotEnabled()
        compose.onNodeWithTag("history-selection-mode").assertIsNotEnabled()
        compose.onNodeWithTag("history-search").assertIsNotEnabled()
        CellularUiScreenshots.capture("43-history-deleting")
        compose.runOnIdle { gate.complete(Unit) }
        compose.onNodeWithText(label(R.string.capture_history_delete_result)).assertIsDisplayed()
        CellularUiScreenshots.capture("44-history-delete-partial-failure")
        compose.onNodeWithTag("history-delete-result-close").performClick()
        compose.onNodeWithTag("capture-select:${rows.last().localPath}").assertIsOn()
        deleteSelected()
        confirmDelete()
        compose.runOnIdle { assertEquals(2, calls); assertTrue(captures.value.isEmpty()) }
    }
}
