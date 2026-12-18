package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.example.layanalyzer.model.CellularHistoryInfo
import com.example.layanalyzer.model.CellularRawHistoryInfo
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.model.CaptureHistoryDeleteResult
import com.example.layanalyzer.ui.components.EmptyCaptureState
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class CaptureHistoryUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private fun label(id: Int) = compose.activity.getString(id)
    private fun pcap(n: Int) = RecentCapture("pcap-$n.pcap", 1024, "/synthetic/pcap-$n.pcap", 100_000L - n, 12)
    private fun cellular(n: Int) = RecentCapture("cellular-$n", 2048, "/synthetic/cellular-$n", 200_000L - n,
        cellularRaw = CellularRawHistoryInfo("cell-full-00000000-0000-0000-0000-%012d".format(n),
            List(100) { "subscription-$it" }, 60, true, true, false, emptyList(), "complete", 0, 200_000L - n, true))

    private fun show(captures: List<RecentCapture>, onOpen: (RecentCapture) -> Unit = {}, onDelete: (RecentCapture) -> Unit = {}) {
        compose.setContent { LayerAnalyzerTheme {
            Surface(Modifier.fillMaxSize()) {
                EmptyCaptureState(captures, {}, {}, {}, onOpen, onRenameRecent = { _, _ -> error("Unexpected rename") }, onDeleteCaptures = { targets ->
                    targets.forEach(onDelete)
                    CaptureHistoryDeleteResult(targets.map { it.localPath }.toSet(), emptyList())
                })
            }
        } }
    }

    @Test fun homepageSeparatesKindsLimitsEachToTenAndHidesSubscriptionDetails() {
        show((12 downTo 1).map(::pcap) + (12 downTo 1).map(::cellular))
        compose.onNodeWithText(label(R.string.cell_timeline_title)).assertDoesNotExist()
        compose.onNodeWithTag("recent-capture-list").performScrollToNode(hasText("pcap-1.pcap"))
        compose.onNodeWithText("pcap-1.pcap").assertIsDisplayed()
        compose.onNodeWithTag("recent-capture-list").performScrollToNode(hasText("pcap-10.pcap"))
        compose.onNodeWithText("pcap-11.pcap").assertDoesNotExist()
        compose.onNodeWithText("cellular-1").assertDoesNotExist()
        compose.onNode(hasText(label(R.string.capture_history_cellular)) and
            SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab)).performClick()
        compose.onNodeWithText("cellular-1").assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_raw_title)).assertDoesNotExist()
        compose.onNodeWithText("subscription-", substring = true).assertDoesNotExist()
        CellularUiScreenshots.capture("31-home-cellular-recent")
        compose.onNodeWithTag("recent-capture-list").performScrollToNode(hasText("cellular-10"))
        compose.onNodeWithText("cellular-11").assertDoesNotExist()
        compose.onNodeWithText(label(R.string.capture_history_view_all)).performClick()
        compose.onNodeWithTag("all-capture-list").performScrollToNode(hasText("cellular-12"))
        compose.onNodeWithText("cellular-12").assertIsDisplayed()
        CellularUiScreenshots.capture("32-all-cellular-history")
    }

    @Test fun homepageSelectAllIncludesOnlyTheTenShownInTheCurrentTab() {
        val shown = (1..10).map(::pcap)
        val hidden = listOf(pcap(11), pcap(12), cellular(1))
        val requested = mutableListOf<RecentCapture>()
        show(shown + hidden, onDelete = { requested += it })
        compose.onNodeWithTag("history-selection-mode").performClick()
        compose.onNodeWithTag("history-select-all").performClick().assertIsOn()
        compose.onNodeWithTag("history-delete-selected").assertTextEquals(
            compose.activity.getString(R.string.capture_history_delete_selected, shown.size))
        compose.onNodeWithTag("history-delete-selected").performClick()
        compose.runOnIdle { assertEquals(emptyList<RecentCapture>(), requested) }
        compose.onNodeWithTag("history-confirm-delete").performClick()
        compose.runOnIdle { assertEquals(shown, requested) }
    }

    @Test fun fullHistoryOpensOlderPcapAndLegacyCellularRecords() {
        var opened: RecentCapture? = null
        val legacy = RecentCapture("legacy-cellular.pcap", 512, "/synthetic/legacy-cellular.pcap", 0, 3,
            cellular = CellularHistoryInfo(emptyMap(), emptyList(), true, false))
        show((1..12).map(::pcap) + legacy, onOpen = { opened = it })
        compose.onNodeWithText(label(R.string.capture_history_view_all)).performClick()
        compose.onNodeWithTag("all-capture-list").performScrollToNode(hasText("pcap-12.pcap"))
        CellularUiScreenshots.capture("33-all-pcap-history")
        compose.onNodeWithText("pcap-12.pcap").performClick()
        compose.runOnIdle { assertEquals(pcap(12), opened) }
        compose.onNodeWithTag("all-capture-list").assertDoesNotExist()
        compose.onNode(hasText(label(R.string.capture_history_cellular)) and
            SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab)).performClick()
        compose.onNodeWithText("legacy-cellular.pcap").performClick()
        compose.runOnIdle { assertEquals(legacy, opened) }
    }

    @Test fun emptyHistoryEntryStaysAvailableAndDeletionRequiresConfirmation() {
        val captures = mutableStateOf(listOf(pcap(1)))
        compose.setContent { LayerAnalyzerTheme {
            Surface(Modifier.fillMaxSize()) {
                EmptyCaptureState(captures.value, {}, {}, {}, {}, onRenameRecent = { _, _ -> error("Unexpected rename") }, onDeleteCaptures = { targets ->
                    captures.value = emptyList()
                    CaptureHistoryDeleteResult(targets.map { it.localPath }.toSet(), emptyList())
                })
            }
        } }
        compose.onNodeWithContentDescription(label(R.string.more_file_actions)).performClick()
        compose.onNodeWithText(label(R.string.delete)).performClick()
        compose.onNodeWithText(label(R.string.cancel)).performClick()
        compose.onNodeWithText("pcap-1.pcap").assertIsDisplayed()
        compose.onNodeWithContentDescription(label(R.string.more_file_actions)).performClick()
        compose.onNodeWithText(label(R.string.delete)).performClick()
        compose.onNodeWithText(label(R.string.delete)).performClick()
        compose.onNodeWithText("pcap-1.pcap").assertDoesNotExist()
        compose.onNodeWithText(label(R.string.capture_history_view_all)).performClick()
        compose.onNode(hasText(label(R.string.capture_history_pcap_empty)) and hasAnyAncestor(isDialog())).assertIsDisplayed()
        compose.onNode(hasText(label(R.string.capture_history_cellular)) and hasAnyAncestor(isDialog())).performClick()
        compose.onNode(hasText(label(R.string.cell_capture_history_empty)) and hasAnyAncestor(isDialog())).assertIsDisplayed()
    }
}
