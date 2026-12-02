package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.ui.components.CaptureHistoryBrowser
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/** Run on the device in both locales, including a narrow, large-font configuration. */
class CaptureHistorySortControlsUiTest {
    @get:Rule(order = 0) val foreground: ExternalResource = CellularConfirmationForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun longestLabelsLeaveDirectionFullyVisibleAndTouchTogglesActualOrder() {
        val now = System.currentTimeMillis()
        val fewer = RecentCapture("Trace A", 4096L, "/synthetic/u05/a", now, 2)
        val more = RecentCapture("Trace B", 1024L, "/synthetic/u05/b", now - 1000, 20)
        val cellular = mutableStateOf(false)
        compose.setContent {
            LayerAnalyzerTheme {
                CaptureHistoryBrowser(listOf(fewer, more), cellular.value, { cellular.value = it }, {},
                    { error("Must not delete") }, {})
            }
        }
        choose("history-period", R.string.capture_history_period_month)
        choose("history-sort", R.string.capture_history_sort_records)

        val direction = compose.onNodeWithTag("history-sort-direction")
        compose.onNodeWithTag("history-sort").assert(hasText(compose.activity.getString(
            R.string.capture_history_sort_by, label(R.string.capture_history_sort_records))))
        assertBefore(more, fewer)
        compose.waitForIdle()
        CellularUiScreenshots.capture("u05-record-count-descending")
        val viewport = compose.onNodeWithTag("history-search").fetchSemanticsNode().boundsInRoot
        for (tag in listOf("history-period", "history-sort", "history-sort-direction")) {
            val node = compose.onNodeWithTag(tag).assertIsDisplayed().assertIsEnabled().fetchSemanticsNode()
            val visible = node.boundsInRoot
            assertEquals("$tag must not be clipped horizontally", node.size.width.toFloat(), visible.width, 1f)
            assertEquals("$tag must not be clipped vertically", node.size.height.toFloat(), visible.height, 1f)
            assertTrue("$tag must fit the content width", visible.left >= viewport.left - 1f && visible.right <= viewport.right + 1f)
        }
        val sort = compose.onNodeWithTag("history-sort").fetchSemanticsNode().boundsInRoot
        val arrow = direction.fetchSemanticsNode().boundsInRoot
        assertEquals("The arrow stays on the sort menu's row", sort.center.y, arrow.center.y, 1f)
        assertTrue("The sort menu must not overlap the arrow", sort.right <= arrow.left + 1f)
        with(compose.density) {
            val minPixels = 48.dp.roundToPx()
            assertTrue("Direction touch target is ${arrow.width} x ${arrow.height} px, expected at least $minPixels px",
                arrow.width >= minPixels - 1f && arrow.height >= minPixels - 1f)
        }

        direction.assertContentDescriptionEquals(label(R.string.capture_history_descending)).assertHasClickAction()
        compose.onNodeWithTag("history-selection-mode").performClick()
        val selected = compose.onNodeWithTag("capture-select:${more.localPath}")
        selected.performClick().assertIsOn()
        direction.performTouchInput { click() }
        direction.assertContentDescriptionEquals(label(R.string.capture_history_ascending))
        assertBefore(fewer, more)
        selected.assertIsOn()
        direction.performTouchInput { click() }
        direction.assertContentDescriptionEquals(label(R.string.capture_history_descending))
        assertBefore(more, fewer)
        selected.assertIsOn()

        choose("history-sort", R.string.capture_history_sort_size)
        assertBefore(fewer, more)
        selected.assertIsOn()

        // The selected record remains visible after each filter or tab change.
        choose("history-period", R.string.capture_history_period_all)
        selected.assertIsOff()
        selected.performClick()
        compose.onNodeWithTag("history-search").performTextReplacement(more.displayName)
        compose.onNodeWithTag("history-search").performImeAction()
        selected.assertIsOff().performClick()
        compose.onNodeWithText(label(R.string.capture_history_cellular)).performClick()
        selected.assertIsOff()
        compose.onNodeWithTag("history-delete-selected").assertIsNotEnabled()
    }

    private fun label(id: Int) = compose.activity.getString(id)

    private fun choose(tag: String, option: Int) {
        compose.onNodeWithTag(tag).performClick()
        compose.onNodeWithText(label(option)).performClick()
    }

    private fun assertBefore(first: RecentCapture, second: RecentCapture) {
        val firstTop = compose.onNodeWithText(first.displayName).fetchSemanticsNode().boundsInRoot.top
        val secondTop = compose.onNodeWithText(second.displayName).fetchSemanticsNode().boundsInRoot.top
        assertTrue("${first.displayName} must precede ${second.displayName}", firstTop < secondTop)
    }
}
