package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.example.layanalyzer.capture.cellular.FullCapturePhase
import com.example.layanalyzer.capture.cellular.FullCaptureProgress
import com.example.layanalyzer.capture.cellular.LteFullFixtures
import com.example.layanalyzer.model.CellularRawHistoryInfo
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.ui.components.CellularFullCaptureScreen
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/** The real screen consumes synthetic progress and history; no service or permission dialog is started. */
class CellularStartRefusalUiTest {
    @get:Rule(order = 0) val foreground: ExternalResource = CellularConfirmationForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private fun label(id: Int, vararg args: Any) = compose.activity.getString(id, *args)

    @Test fun currentRefusalAppearsAbovePreviousResultWithoutReplacingItsActions() {
        val manifest = LteFullFixtures.manifest()
        val oldCapture = RecentCapture(
            displayName = "E04 synthetic saved capture", sizeBytes = 400, localPath = manifest.captureId,
            openedAtMillis = manifest.clock.wallStartMillis, frameCount = 3,
            cellularRaw = CellularRawHistoryInfo(manifest.captureId, listOf("lte"), 4, true, true,
                false, emptyList(), "complete", 0, manifest.clock.wallStartMillis, true)
        )
        val progress = MutableStateFlow(FullCaptureProgress(FullCapturePhase.Ready, received = 5, archived = 4, manifest = manifest))
        val vpnCapturing = mutableStateOf(false)
        compose.setContent { LayerAnalyzerTheme {
            CellularFullCaptureScreen(vpnCapturing.value, listOf(oldCapture), onOpen = {}, onBack = {},
                availableIds = emptySet(), captureProgress = progress)
        } }
        compose.onNodeWithText(label(R.string.cell_live_tab)).performClick()
        val oldName = compose.onNodeWithText(oldCapture.displayName).assertIsDisplayed()
        val oldCounts = compose.onNodeWithText(label(R.string.cell_history_raw_counts, 4L, 3)).assertIsDisplayed()
        val export = compose.onNodeWithText(label(R.string.cell_full_export_short)).assertHasClickAction()
        val notification = compose.onNodeWithText(label(R.string.cell_notify_blocked))
        val busy = compose.onNodeWithText(label(R.string.cell_busy))
        val retry = compose.onNodeWithText(label(R.string.cell_full_retry_busy))
        notification.assertDoesNotExist()
        busy.assertDoesNotExist()
        retry.assertDoesNotExist()

        compose.runOnIdle { vpnCapturing.value = true }
        busy.assertIsDisplayed()
        oldCounts.assertIsDisplayed()
        compose.runOnIdle {
            progress.value = progress.value.withStartRefusal(FullCapturePhase.Busy, captureDisabled = false)
            vpnCapturing.value = false
        }
        busy.assertDoesNotExist()
        retry.assertIsDisplayed()
        oldName.assertIsDisplayed()

        compose.runOnIdle {
            progress.value = progress.value.withStartRefusal(FullCapturePhase.NotificationBlocked, captureDisabled = false)
        }
        retry.assertDoesNotExist()
        notification.assertIsDisplayed()
        oldCounts.assertIsDisplayed()
        assertTrue(notification.fetchSemanticsNode().boundsInRoot.bottom <= oldName.fetchSemanticsNode().boundsInRoot.top)
        CellularUiScreenshots.capture("e04-refusal-with-saved-result")
        export.assertIsDisplayed().assertHasClickAction()
        compose.onNodeWithContentDescription(label(R.string.more_file_actions)).performClick()
        compose.onNodeWithText(label(R.string.cell_raw_title)).assertIsDisplayed().assertHasClickAction()
        compose.onNodeWithText(label(R.string.cell_capture_rename)).assertIsDisplayed().assertHasClickAction()

        androidx.test.espresso.Espresso.pressBack()
        compose.onNodeWithText(label(R.string.cell_capture_history_tab)).performClick()
        oldName.assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_live_tab)).performClick()
        notification.assertIsDisplayed()
        compose.runOnIdle { progress.value = FullCaptureProgress(FullCapturePhase.Authorizing) }
        notification.assertDoesNotExist()
        oldName.assertDoesNotExist()
        compose.onNodeWithText(label(R.string.cell_authorizing)).assertIsDisplayed()
    }
}
