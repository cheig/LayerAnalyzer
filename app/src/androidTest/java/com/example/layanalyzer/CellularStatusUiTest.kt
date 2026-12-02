package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.ui.components.CellularFullResultSummary
import com.example.layanalyzer.ui.components.CellularRawPage
import com.example.layanalyzer.ui.components.CellularRawRecordsDialog
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

class CellularStatusUiTest {
    @get:Rule(order = 0) val foreground: ExternalResource = CellularConfirmationForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private fun label(id: Int, vararg args: Any) = compose.activity.getString(id, *args)

    @Test fun summaryLocalizesNormalUnknownProcessingAndAbnormalWithoutLeakingRawValues() {
        val initial = LteFullFixtures.manifest().copy(rawComplete = true, stopReason = "user_stop", finalized = true,
            cleanup = RawCleanup(FullCleanup.Ok, FullCleanup.Ok, FullCleanup.Ok, true),
            rawSegments = listOf(RawSegment("raw-0000.lacd", 0, 1, 42_423, 42_423, 0, 0, null, "closed")),
            conversion = RawConversion("complete", inputRecordCount = 42_423, processedRecords = 42_423,
                convertedRecords = 42_423, frameCount = 1_234), undecodedRecords = 0)
        val manifest = mutableStateOf(initial)
        compose.setContent { LayerAnalyzerTheme {
            Surface(Modifier.fillMaxSize()) {
                Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    CellularFullResultSummary(manifest.value)
                }
            }
        } }
        val language = compose.activity.resources.configuration.locales[0].language
        InstrumentationRegistry.getArguments().getString("expectedLanguage")?.let { assertEquals(it, language) }
        if (language == "zh") assertEquals("用户停止", label(R.string.cell_status_stop_user))
        if (language == "en") assertEquals("Stopped by user", label(R.string.cell_status_stop_user))
        val summary = label(R.string.cell_history_raw_counts, 42_423L, 1_234L)
        if (language == "zh" || language == "en") assertTrue(summary.contains("42,423") && summary.contains("1,234"))
        compose.onNodeWithText(summary).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_converted)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_status_stop_user)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_status_exited)).assertIsDisplayed()
        compose.onAllNodesWithTag("cell_status_icon_Normal", useUnmergedTree = true).assertCountEquals(5)
        compose.onNodeWithTag("cell_diagnostics_values").assertDoesNotExist()
        compose.onNodeWithText(label(R.string.cell_diagnostics_show)).performScrollTo().performClick()
        compose.onNodeWithTag("cell_diagnostics_values").performScrollTo().assertIsDisplayed()
            .assertTextContains("conversion=complete", substring = true)
            .assertTextContains("stopReason=user_stop", substring = true)
            .assertTextContains("unsubscribe=Ok", substring = true)
            .assertTextContains("helperExited=true", substring = true)
        compose.onNodeWithText(label(R.string.cell_diagnostics_hide)).performScrollTo().performClick()
        compose.onNodeWithTag("cell_diagnostics_values").assertDoesNotExist()
        CellularUiScreenshots.capture("u06-normal-summary")

        compose.runOnIdle {
            manifest.value = initial.copy(rawComplete = null, stopReason = null, cleanup = RawCleanup(),
                conversion = RawConversion("running"))
        }
        compose.onNodeWithText(label(R.string.cell_history_raw_unknown)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_converting)).assertIsDisplayed()
        compose.onNodeWithTag("cell_status_icon_Processing", useUnmergedTree = true).assertIsDisplayed()
        compose.onAllNodesWithTag("cell_status_icon_Unknown", useUnmergedTree = true).assertCountEquals(4)
        compose.onAllNodesWithTag("cell_status_icon_Abnormal", useUnmergedTree = true).assertCountEquals(0)

        compose.runOnIdle {
            manifest.value = initial.copy(interrupted = true, rawComplete = false, stopReason = "storage_error",
                cleanup = RawCleanup(helperExited = false), conversion = RawConversion("failed"))
        }
        compose.onNodeWithText(label(R.string.cell_history_interrupted)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_raw_incomplete)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_history_conversion_failed)).assertIsDisplayed()
        compose.onAllNodesWithTag("cell_status_icon_Abnormal", useUnmergedTree = true).assertCountEquals(5)
        CellularUiScreenshots.capture("u06-interrupted-summary")

        for ((state, records, undecoded, status) in listOf(
            Case("not_started", 0, 0, R.string.cell_history_no_input),
            Case("not_started", 42_423, 0, R.string.cell_history_not_converted),
            Case("complete", 42_423, 1_234, R.string.cell_history_partially_decoded)
        )) {
            compose.runOnIdle {
                manifest.value = initial.copy(conversion = RawConversion(state, inputRecordCount = records.toLong(),
                    processedRecords = if (state == "complete") records.toLong() else 0),
                    rawSegments = initial.rawSegments.takeIf { records > 0 }.orEmpty(), undecodedRecords = undecoded)
            }
            compose.onNodeWithText(label(status, undecoded)).performScrollTo().assertIsDisplayed()
            compose.onAllNodesWithTag("cell_status_icon_Abnormal", useUnmergedTree = true).assertCountEquals(0)
        }
    }

    @Test fun sessionShowsPartialAndUnsupportedAsReadableStatesWithRawRecordDiagnostics() {
        val m = LteFullFixtures.manifest().copy(finalized = true, rawComplete = true, stopReason = "user_stop",
            cleanup = RawCleanup(FullCleanup.Ok, FullCleanup.Ok, FullCleanup.Ok, true),
            rawSegments = listOf(RawSegment("raw-0000.lacd", 0, 1, 2, 2, 0, 0, null, "closed")),
            conversion = RawConversion("complete", inputRecordCount = 2, processedRecords = 2), undecodedRecords = 2)
        val records = listOf(LteFullFixtures.record(1), LteFullFixtures.record(2, version = 255))
        val page = CellularRawPage(m, "U06 synthetic session", records,
            records.associate { it.recordId to (RawRecordStatus.UnsupportedVersion to emptyList<Long>()) }, setOf(1L))
        compose.setContent { LayerAnalyzerTheme { CellularRawRecordsDialog(m.captureId, loadPage = { _, _, _ -> page }) {} } }
        compose.waitUntil(10_000) { compose.onAllNodesWithTag("cell_session_records").fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText(label(R.string.cell_status_partial_parse)).assertIsDisplayed()
        compose.onNodeWithTag("cell_session_records").performScrollToNode(hasText(label(R.string.cell_status_unsupported_version)))
        compose.onNodeWithText(label(R.string.cell_status_unsupported_version)).assertIsDisplayed()
        compose.onAllNodesWithTag("cell_status_icon_Abnormal", useUnmergedTree = true).assertCountEquals(0)
        compose.onNodeWithText("unsupported_version", substring = true).assertDoesNotExist()
        compose.onNodeWithTag("cell_raw_record_2").performClick()
        compose.waitUntil(10_000) { compose.onAllNodesWithText(label(R.string.cell_status_unsupported_version)).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText(label(R.string.cell_status_unsupported_version)).assertIsDisplayed()
        compose.onNodeWithText("unsupported_version", substring = true).assertDoesNotExist()
        compose.onNodeWithText(label(R.string.cell_diagnostics_show)).performScrollTo().performClick()
        compose.onNodeWithTag("cell_diagnostics_values").performScrollTo().assertIsDisplayed()
            .assertTextContains("entryStatus=unsupported_version", substring = true)
            .assertTextContains("archiveStatus=unsupported_version", substring = true)
        CellularUiScreenshots.capture("u06-record-diagnostics")
    }

    private data class Case(val state: String, val records: Int, val undecoded: Long, val label: Int)
}
