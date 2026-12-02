package com.example.layanalyzer

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.junit.Rule
import org.junit.Test

class CellularTimelineEntryUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<MainActivity>()

    @Test fun mergeOpensFromOfflineToolsAndCancelReturnsToPreferences() {
        NativeTestSupport.awaitApplicationEngine()
        fun label(id: Int) = compose.activity.getString(id)
        val preferences = label(R.string.preferences)
        compose.waitUntil(10_000) {
            compose.onAllNodesWithContentDescription(preferences).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithContentDescription(preferences).performClick()
        compose.onNodeWithText(label(R.string.preferences_advanced_offline_tools))
            .performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_timeline_title)).performScrollTo().performClick()
        compose.onNodeWithText(label(R.string.cell_timeline_scope)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_timeline_save)).assertIsNotEnabled()
        compose.onNodeWithText(label(R.string.cancel)).performClick()
        compose.onNodeWithText(label(R.string.cell_timeline_scope)).assertDoesNotExist()
        compose.onNodeWithText(label(R.string.preferences_title)).assertIsDisplayed()
    }
}
