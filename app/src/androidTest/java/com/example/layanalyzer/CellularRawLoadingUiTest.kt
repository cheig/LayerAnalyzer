package com.example.layanalyzer

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.LteFullFixtures
import com.example.layanalyzer.capture.cellular.RawSegment
import com.example.layanalyzer.ui.components.CellularRawPage
import com.example.layanalyzer.ui.components.CellularRawRecordsDialog
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.CompletableDeferred
import java.io.IOException
import org.junit.Rule
import org.junit.Test

class CellularRawLoadingUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private fun showSlowCapture() {
        val visible = mutableStateOf(true)
        compose.setContent { LayerAnalyzerTheme {
            if (visible.value) CellularRawRecordsDialog(
                captureId = "cell-full-00000000-0000-0000-0000-000000000001",
                loadPage = { _, _, _ -> awaitCancellation() },
                onDismiss = { visible.value = false }
            )
        } }
    }

    @Test fun slowLoadShowsVisibleProgressImmediately() {
        showSlowCapture()
        compose.onNodeWithText(compose.activity.getString(R.string.cell_raw_loading)).assertIsDisplayed()
        compose.onNode(hasProgressBarRangeInfo(ProgressBarRangeInfo.Indeterminate)).assertIsDisplayed()
        CellularUiScreenshots.capture("30-history-loading")
    }

    @Test fun slowInitialLoadCanBeDismissed() {
        showSlowCapture()
        compose.onNodeWithText(compose.activity.getString(R.string.cancel)).performClick()
        compose.onNode(isDialog()).assertDoesNotExist()
    }

    @Test fun pagingKeepsLoadingVisibleAndReadFailureCanBeRetried() {
        val first = CompletableDeferred<CellularRawPage>()
        val next = CompletableDeferred<CellularRawPage>()
        val retry = CompletableDeferred<CellularRawPage>()
        var nextRequests = 0
        val manifest = LteFullFixtures.manifest(LteFullFixtures.clock).copy(finalized = true,
            rawSegments = listOf(RawSegment("raw-0000.lacd", 0, 1, 51, 51, 0, 0, null, "closed")))
        val records = (1L..51L).map { LteFullFixtures.record(it) }
        val page = CellularRawPage(manifest, "Slow synthetic capture", records.take(50), emptyMap())
        fun label(id: Int) = compose.activity.getString(id)
        fun progress() = compose.onNode(hasProgressBarRangeInfo(ProgressBarRangeInfo.Indeterminate)).assertIsDisplayed()
        fun awaitText(text: String) {
            try {
                compose.waitUntil(5_000) {
                    compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
                }
            } catch (failure: ComposeTimeoutException) {
                CellularUiScreenshots.capture("34-timeout-retry")
                InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
                    putString("stream", "retryTimeout\n${compose.onRoot(useUnmergedTree = true).printToString()}\n")
                })
                throw failure
            }
        }
        compose.setContent { LayerAnalyzerTheme {
            CellularRawRecordsDialog(manifest.captureId, loadPage = { _, _, after ->
                if (after == 0L) first.await() else if (nextRequests++ == 0) next.await() else retry.await()
            }) {}
        } }
        progress()
        first.complete(page)
        awaitText(page.name)
        compose.onNodeWithText(label(R.string.cell_raw_next)).performClick()
        progress()
        compose.onNodeWithText(label(R.string.cell_raw_loading)).assertIsDisplayed()
        CellularUiScreenshots.capture("34-history-page-loading")
        next.completeExceptionally(IOException("Synthetic read failure"))
        awaitText(label(R.string.retry))
        compose.onNodeWithText(label(R.string.retry)).performClick()
        progress()
        retry.complete(page.copy(records = records.takeLast(1)))
        val lastRecord = compose.activity.getString(R.string.cell_raw_record, 51L, "0xB0C0", records.last().callbackBytes.size)
        // The fixed pager and the single list need no outer-scroll workaround.
        compose.waitUntil(5_000) {
            compose.onAllNodes(hasScrollToIndexAction()).fetchSemanticsNodes().size == 1
        }
        compose.onNodeWithTag("cell_session_records").performScrollToIndex(1)
        compose.onNodeWithText(lastRecord).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_raw_next)).assertIsNotEnabled()
    }
}
