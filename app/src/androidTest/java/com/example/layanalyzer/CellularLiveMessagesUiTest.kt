package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.ui.components.CellularLiveMessagesPanel
import com.example.layanalyzer.ui.components.cellularLiveFamily
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test

/** Drives a complete mixed live display without starting the capture helper. */
class CellularLiveMessagesUiTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun liveArrivalFilteringProtocolTreeSipTextAndRawFallback() {
        NativeTestSupport.awaitApplicationEngine()
        val state = mutableStateOf(CellularLiveState(captureId = "synthetic-ui", accepting = true))
        compose.setContent { LayerAnalyzerTheme {
            Surface {
                CellularLiveMessagesPanel(state.value, Modifier.fillMaxSize().padding(16.dp).testTag("cell_live_panel"))
            }
        } }
        compose.onNodeWithText(context.getString(R.string.cell_live_waiting)).assertIsDisplayed()
        compose.onNodeWithText(context.getString(R.string.cell_live_search)).assertDoesNotExist()
        compose.onNodeWithTag("cell_live_search_toggle").performClick()
        compose.onNodeWithText(context.getString(R.string.cell_live_search)).assertIsDisplayed()
        compose.onNodeWithTag("cell_live_search_toggle").performClick()
        compose.onNodeWithTag("cell_live_stats").performClick()
        compose.onNodeWithText(context.getString(R.string.cell_live_stats)).assertIsDisplayed()
        CellularUiScreenshots.capture("00-preview-stats")
        compose.onNodeWithText(context.getString(R.string.close)).performClick()
        val records = CellularLiveFixtures.records() + CellularLiveFixtures.unknown(12) + CellularLiveFixtures.fragmented(13)
        val messages = records.map { record ->
            val prepared = prepareCellularLiveMessage(CellularLiveMessage(record,
                LteRrcRecord.timestampMicros(LteFullFixtures.clock, record.receivedBoottimeNanos))).first
            if (prepared.status == null) prepared.copy(state = CellularLiveDecodeState.Decoded,
                info = "Synthetic ${cellularLiveFamily(requireNotNull(prepared.item))} ${record.recordId}") else prepared
        }
        compose.runOnIdle { state.value = state.value.copy(totalRecords = records.size.toLong(), messages = messages) }
        compose.onNodeWithTag("cell_live_follow").performClick()
        compose.onNodeWithTag("cell_live_messages").performScrollToIndex(0)
        screenshot("01-live-list", "cell_live_panel")
        compose.onNodeWithTag("cell_live_type_filter").performClick()
        compose.onNodeWithText(context.getString(R.string.cell_live_filter_select_none)).performClick()
        compose.onNodeWithTag("cell_live_search_types").performTextInput("INVITE")
        compose.onNodeWithTag("cell_live_type_type/ims/sip/none/request/invite").performScrollTo().assertIsOff().performClick().assertIsOn()
        compose.onNodeWithTag("cell_live_type_type/ims").assert(
            SemanticsMatcher.expectValue(SemanticsProperties.ToggleableState, ToggleableState.Indeterminate))
        compose.onNodeWithText(context.getString(R.string.cell_live_filter_done)).performClick()
        compose.onNodeWithText(context.getString(R.string.cell_live_counts, records.size.toLong(), 1)).assertIsDisplayed()
        compose.onNodeWithTag("cell_live_record_6").performClick()
        compose.waitUntil(30_000) { compose.onAllNodesWithTag("cell_live_tree").fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("cell_live_tree").assertIsDisplayed()
        screenshot("02-signaling-fields", "cell_live_detail")
        compose.onNodeWithText(context.getString(R.string.cell_live_text)).performClick()
        compose.onNodeWithTag("cell_live_sip_text").assertTextContains("INVITE sip:test@example.invalid SIP/2.0", substring = true)
            .assertTextContains("Content-Length: 4", substring = true).assertTextContains("body", substring = true)
        screenshot("03-complete-sip", "cell_live_detail")
        compose.onNodeWithText(context.getString(R.string.cell_live_bytes)).performClick()
        compose.onNodeWithTag("cell_live_hex").assertTextContains("49 4E 56 49 54 45", substring = true)
        compose.onNodeWithText(context.getString(R.string.cell_live_raw)).performClick()
        compose.onNodeWithTag("cell_live_hex").assertTextContains("6E 15", substring = true)
        compose.onNodeWithText(context.getString(R.string.close)).performClick()

        compose.onNodeWithTag("cell_live_type_filter").performClick()
        compose.onNodeWithText(context.getString(R.string.cell_live_filter_select_all)).performClick()
        compose.onNodeWithText(context.getString(R.string.cell_live_filter_done)).performClick()
        compose.onNodeWithTag("cell_live_messages").performScrollToNode(hasTestTag("cell_live_record_13"))
        compose.onNodeWithTag("cell_live_record_13").performClick()
        compose.onNode(hasText(context.getString(R.string.cell_live_fragment)) and hasAnyAncestor(isDialog())).assertIsDisplayed()
        compose.onNodeWithText(context.getString(R.string.cell_live_bytes)).performClick()
        compose.onNodeWithTag("cell_live_hex").assertIsDisplayed()
        screenshot("04-undecoded-bytes", "cell_live_detail")
        compose.onNodeWithText(context.getString(R.string.close)).performClick()
        assertFalse(CellularFullCapture.progress.value.phase.active)
    }

    private fun screenshot(name: String, tag: String) {
        compose.onNodeWithTag(tag).assertIsDisplayed()
        compose.waitForIdle()
        CellularUiScreenshots.capture(name)
    }
}
