package com.example.layanalyzer

import android.os.Bundle
import android.os.Parcel
import androidx.activity.ComponentActivity
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.runtime.saveable.SaveableStateRegistry
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.ui.components.CaptureHistoryBrowser
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.time.ZonedDateTime
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class CaptureHistorySelectionStateUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun bulkSelectionDoesNotGrowSavedStateAndIsClearedOnRecreation() {
        val captures = syntheticHistory(16_000)
        lateinit var registry: SaveableStateRegistry
        val restoration = StateRestorationTester(compose)
        restoration.setContent {
            val currentRegistry = checkNotNull(LocalSaveableStateRegistry.current)
            SideEffect { registry = currentRegistry }
            LayerAnalyzerTheme {
                CaptureHistoryBrowser(captures, false, {}, {}, { error("Must not delete") }, {})
            }
        }

        val search = compose.onNodeWithTag("history-search")
        search.performTextReplacement("trace")
        search.performImeAction()
        val period = compose.onNodeWithTag("history-period")
        val month = compose.activity.getString(R.string.capture_history_period_month)
        period.performClick()
        compose.onNodeWithText(month).performClick()
        val sort = compose.onNodeWithTag("history-sort")
        val size = compose.activity.getString(R.string.capture_history_sort_size)
        sort.performClick()
        compose.onNodeWithText(size).performClick()
        val direction = compose.onNodeWithTag("history-sort-direction")
        direction.performClick()
        val mode = compose.onNodeWithTag("history-selection-mode")
        mode.performClick()
        val emptySize = compose.runOnIdle { registry.savedBundleSize() }

        compose.onNodeWithTag("history-select-all").performClick()
        val delete = compose.onNodeWithTag("history-delete-selected")
        delete.assertTextEquals(compose.activity.getString(R.string.capture_history_delete_selected, captures.size))
        assertEquals("Selected paths must add no bytes to the browser's saved state",
            emptySize, compose.runOnIdle { registry.savedBundleSize() })
        delete.performClick()
        val confirm = compose.onNodeWithTag("history-confirm-delete")
        confirm.assertIsDisplayed()

        restoration.emulateSavedInstanceStateRestore()
        confirm.assertDoesNotExist()
        delete.assertDoesNotExist()
        mode.assertTextEquals(compose.activity.getString(R.string.capture_history_select))
        search.assertTextContains("trace")
        period.assertTextEquals(month)
        sort.assertTextEquals(compose.activity.getString(R.string.capture_history_sort_by, size))
        direction.assertContentDescriptionEquals(compose.activity.getString(R.string.capture_history_ascending))
        mode.performClick()
        delete.assertIsNotEnabled()
        compose.onNodeWithTag("history-select-all").assertIsOff()
    }

    @Test fun ordinaryBackgroundAndResumeKeepSelectionInTheSameActivity() {
        val captures = syntheticHistory(3)
        compose.setContent {
            LayerAnalyzerTheme {
                CaptureHistoryBrowser(captures, false, {}, {}, { error("Must not delete") }, {})
            }
        }
        compose.onNodeWithTag("history-selection-mode").performClick()
        val selected = compose.onNodeWithTag("capture-select:${captures.first().localPath}")
        selected.performClick().assertIsOn()

        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)

        selected.assertIsOn()
        compose.onNodeWithTag("history-delete-selected").assertTextEquals(
            compose.activity.getString(R.string.capture_history_delete_selected, 1))
    }

    @Test fun resumingAfterMidnightDropsHiddenSelectionAndCancelsItsConfirmation() {
        var now = ZonedDateTime.parse("2026-11-25T23:59:59+08:00[Asia/Shanghai]")
        val capture = RecentCapture("before midnight.pcap", 24, "/synthetic/yesterday.pcap", now.toInstant().toEpochMilli())
        compose.setContent { LayerAnalyzerTheme {
            CaptureHistoryBrowser(listOf(capture), false, {}, {}, { error("Must not delete") }, {}, now = { now })
        } }
        val period = compose.onNodeWithTag("history-period")
        period.performClick()
        compose.onNodeWithText(compose.activity.getString(R.string.capture_history_period_today)).performClick()
        compose.onNodeWithTag("history-selection-mode").performClick()
        val selected = compose.onNodeWithTag("capture-select:${capture.localPath}")
        selected.performClick().assertIsOn()
        val delete = compose.onNodeWithTag("history-delete-selected")
        val confirm = compose.onNodeWithTag("history-confirm-delete")
        delete.performClick()
        confirm.assertIsDisplayed()

        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.onActivity { now = now.plusSeconds(1) }
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)

        confirm.assertDoesNotExist()
        selected.assertDoesNotExist()
        delete.assertIsNotEnabled()
        period.performClick()
        compose.onNodeWithText(compose.activity.getString(R.string.capture_history_period_all)).performClick()
        selected.assertIsOff()
    }

    private fun syntheticHistory(count: Int): List<RecentCapture> {
        val now = System.currentTimeMillis()
        return List(count) { index ->
            RecentCapture("trace-$index.pcap", 24, "/synthetic/e03/history/trace-$index.pcap", now - index)
        }
    }

    // Mirror Compose's Android registry encoding for the browser's state, not the whole Activity.
    private fun SaveableStateRegistry.savedBundleSize(): Int {
        val bundle = Bundle().apply {
            for ((key, values) in performSave()) putSerializable(key, ArrayList(values))
        }
        val parcel = Parcel.obtain()
        return try {
            parcel.writeBundle(bundle)
            parcel.dataSize()
        } finally {
            parcel.recycle()
        }
    }
}
