package com.example.layanalyzer

import android.os.Bundle
import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.RAW_CAPTURE_ID
import com.example.layanalyzer.capture.cellular.RawSubscriptionSnapshot
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.ui.components.CellularRawRecordsDialog
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test

/** Opt-in read-only UI walk through an existing finalized v4 archive. */
class CellularArchiveDeviceUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun existingLongArchivePagesAndShowsSelectedLteNrSources() {
        val id = InstrumentationRegistry.getArguments().getString("CELLULAR_PAGING_CAPTURE_ID").orEmpty()
        assumeTrue("Supply a stopped v4 archive", id.isNotEmpty())
        assertTrue(RAW_CAPTURE_ID.matches(id))
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val repository = CellularRawRepository(context)
        val before = repository.read(id)
        assertTrue(before.finalized && before.schemaVersion == 4 && before.archived > 100)
        fun label(res: Int, vararg args: Any) = context.getString(res, *args)
        fun report(message: String) = InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("stream", "$message\n")
        })
        fun awaitPhase(phase: String, ready: () -> Boolean) {
            val started = SystemClock.elapsedRealtime()
            try {
                compose.waitUntil(120_000, ready)
            } catch (failure: ComposeTimeoutException) {
                CellularUiScreenshots.capture("43-timeout-$phase")
                // Existing archive semantics may contain sensitive capture details.
                report("timeoutPhase=$phase")
                throw failure
            }
            report("phase=$phase waitMs=${SystemClock.elapsedRealtime() - started}")
        }
        compose.setContent { LayerAnalyzerTheme { CellularRawRecordsDialog(id, onDismiss = {}) } }
        val next = compose.onNodeWithText(label(R.string.cell_raw_next))
        val firstButton = compose.onNodeWithText(label(R.string.cell_raw_first))
        fun awaitPage(phase: String, firstEnabled: Boolean) = awaitPhase(phase) {
            val state = if (firstEnabled) isEnabled() else isNotEnabled()
            compose.onAllNodes(hasText(label(R.string.cell_raw_first)) and state).fetchSemanticsNodes().size == 1 &&
                compose.onAllNodes(hasText(label(R.string.cell_raw_next)) and isEnabled()).fetchSemanticsNodes().size == 1
        }
        awaitPage("initial", false)
        val first = repository.page(id)
        val nextStarted = SystemClock.elapsedRealtime()
        next.assertIsDisplayed().performClick()
        awaitPage("next", true)
        val nextMs = SystemClock.elapsedRealtime() - nextStarted
        report("foregroundNextPageUiMs=$nextMs")
        assertTrue("Foreground next-page action should finish within five seconds", nextMs < 5_000)
        val record = repository.page(id, first.last().recordId).first()
        compose.onNodeWithTag("cell_session_records").performScrollToIndex(1) // Index 0 is the overview.
        compose.onNodeWithTag("cell_raw_record_${record.recordId}").assertIsDisplayed()
        firstButton.assertIsDisplayed().performClick()
        awaitPage("first", false)
        compose.onNodeWithText(label(R.string.cell_session_coverage)).assertIsDisplayed().performClick()
        val sources = before.subscriptionSnapshot.filter { it.numericSourceId in setOf(1, 7, 75) }
        assertEquals(3, sources.size)
        fun sourceLabel(source: RawSubscriptionSnapshot) =
            label(R.string.cell_coverage_source_identity, source.name, source.subscriptionId,
                "%04X".format(source.code), source.contentKinds.joinToString())
        awaitPhase("coverage") { compose.onAllNodesWithText(sourceLabel(sources.first())).fetchSemanticsNodes().size == 1 }
        compose.onAllNodesWithText(label(R.string.cell_coverage_not_selected)).assertCountEquals(0)
        for (source in sources) {
            compose.onNodeWithText(sourceLabel(source)).performScrollTo().assertIsDisplayed()
            CellularUiScreenshots.capture("43-existing-coverage-${source.numericSourceId}")
        }
        compose.onNodeWithContentDescription(label(R.string.cell_session_back)).performClick()
        awaitPage("back-to-records", false)
        assertEquals(before, repository.read(id))
    }
}
