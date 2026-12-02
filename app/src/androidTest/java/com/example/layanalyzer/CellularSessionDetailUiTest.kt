package com.example.layanalyzer

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.ui.components.CellularRawPage
import com.example.layanalyzer.ui.components.CellularRawRecordsDialog
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.io.FileInputStream
import java.io.IOException
import kotlinx.coroutines.awaitCancellation
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/** Synthetic UI coverage; the only existing-archive case is opt-in and read-only. */
class CellularSessionDetailUiTest {
    @get:Rule(order = 0) val foreground = object : ExternalResource() {
        override fun before() {
            if (InstrumentationRegistry.getArguments().getString("deviceUiForeground") != "true") return
            val runner = InstrumentationRegistry.getInstrumentation()
            runner.uiAutomation.executeShellCommand("am start -W -n ${runner.targetContext.packageName}/androidx.activity.ComponentActivity").use {
                val output = FileInputStream(it.fileDescriptor).bufferedReader().readText()
                check("Error:" !in output && "Exception" !in output) { output }
            }
        }
    }
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private fun label(res: Int, vararg args: Any) = context.getString(res, *args)
    private fun click(res: Int) = compose.onNodeWithText(label(res)).performClick()
    private fun awaitTag(tag: String, timeout: Long = 10_000) {
        compose.waitUntil(timeout) { compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty() }
    }
    private fun back() = compose.onNodeWithContentDescription(label(R.string.cell_session_back)).performClick()
    private fun oneScroll() = compose.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.VerticalScrollAxisRange)).assertCountEquals(1)
    private fun position(tag: String) = compose.onNodeWithTag(tag).fetchSemanticsNode().positionInRoot.y
    private fun scrollValue(tag: String) = compose.onNodeWithTag(tag).fetchSemanticsNode()
        .config[SemanticsProperties.VerticalScrollAxisRange].value()
    private val records = (1L..120).map { LteFullFixtures.record(it, pdu = ByteArray(600)) }
    private fun manifest() = LteFullFixtures.manifest().copy(finalized = true, interrupted = true, rawComplete = false,
        rawSegments = listOf(RawSegment("raw-0000.lacd", 0, 1, 120, 120, 0, 0, null, "closed")),
        conversion = RawConversion(state = "complete", frameCount = 120))
    private fun coverage() = CellularArchiveCoverage(2,
        cellularCoverageRows(CellularFullItem.entries, CellularCoverageCatalog.rows.map { FullSubscription(it.code, 1, 0) }),
        "complete", "synthetic", 252)
    private fun page(m: CellularRawManifest, after: Long) = CellularRawPage(m,
        "U01 合成会话 · 很长的名称用于检查窄屏标题和菜单可见性",
        records.filter { it.recordId > after }.take(50), records.associate { it.recordId to (RawRecordStatus.Converted to listOf(it.recordId)) })

    @Test fun secondPagePositionSurvivesFieldsBytesCoverageReadableAndStateRestore() {
        val m = manifest()
        val loads = mutableListOf<Long>()
        val restore = StateRestorationTester(compose)
        restore.setContent { LayerAnalyzerTheme {
            CellularRawRecordsDialog(m.captureId, loadPage = { _, _, after -> loads += after; page(m, after) },
                loadCoverage = { _, _ -> coverage() }) {}
        } }
        awaitTag("cell_session_records")
        oneScroll()
        compose.onNodeWithTag("cell_session_warnings").assertIsDisplayed()
        CellularUiScreenshots.capture("u01-records")
        click(R.string.cell_raw_next)
        awaitTag("cell_raw_record_51")
        compose.onNodeWithTag("cell_session_records").performScrollToIndex(16)
        val record = "cell_raw_record_66"
        compose.onNodeWithTag(record).assertIsDisplayed()
        val y = position(record)
        compose.onNodeWithTag(record).performClick()
        awaitTag("cell_session_fields")
        compose.waitUntil { compose.onAllNodesWithText("received_boottime", substring = true).fetchSemanticsNodes().isNotEmpty() }
        oneScroll()
        CellularUiScreenshots.capture("u01-fields")
        click(R.string.cell_live_bytes)
        oneScroll()
        click(R.string.cell_raw_more_bytes)
        compose.onNodeWithText(label(R.string.cell_raw_hex, 256, 511, 636)).assertIsDisplayed()
        CellularUiScreenshots.capture("u01-bytes")
        back()
        compose.onNodeWithTag(record).assertIsDisplayed()
        assertEquals(y, position(record), 1f)
        click(R.string.cell_session_coverage)
        awaitTag("cell_session_coverage")
        compose.onNodeWithText(label(R.string.cell_coverage_family, label(R.string.cell_full_item_fivegs), CellularFullItem.FiveGs.id))
            .performScrollTo().assertIsDisplayed()
        oneScroll()
        val coveragePosition = scrollValue("cell_session_coverage")
        CellularUiScreenshots.capture("u01-coverage")
        back()
        assertEquals(y, position(record), 1f)
        click(R.string.cell_session_coverage)
        assertEquals(coveragePosition, scrollValue("cell_session_coverage"), 1f)
        click(R.string.cell_session_readable)
        compose.onNodeWithText(label(R.string.cell_full_open)).assertIsDisplayed()
        oneScroll()
        CellularUiScreenshots.capture("u01-readable")
        back()
        assertEquals(y, position(record), 1f)
        assertEquals(listOf(0L, 50L), loads)
        restore.emulateSavedInstanceStateRestore()
        awaitTag(record)
        assertEquals(y, position(record), 1f)
        assertEquals(listOf(0L, 50L, 50L), loads)
        compose.onNodeWithText(label(R.string.cell_raw_first)).assertIsEnabled().assertIsDisplayed()
    }

    @Test fun titleActionsAndExpandedIntegrityKeepListPosition() {
        val m = manifest()
        compose.setContent { LayerAnalyzerTheme {
            CellularRawRecordsDialog(m.captureId, loadPage = { _, _, after -> page(m, after) }) {}
        } }
        awaitTag("cell_session_records")
        click(R.string.cell_session_expand)
        compose.onNodeWithText(label(R.string.cell_history_converted)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_status_stop_unknown)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("cell_session_warnings").assertIsDisplayed()
        oneScroll()
        CellularUiScreenshots.capture("u01-summary")
        compose.onNodeWithTag("cell_session_records").performScrollToIndex(20)
        val record = "cell_raw_record_20"
        val y = position(record)
        compose.onNodeWithContentDescription(label(R.string.cell_session_actions)).performClick()
        compose.onNodeWithText(label(R.string.cell_capture_rename)).assertIsDisplayed().performClick()
        click(R.string.cancel)
        assertEquals(y, position(record), 1f)
        compose.onNodeWithContentDescription(label(R.string.cell_session_actions)).performClick()
        compose.onNodeWithText(label(R.string.cell_transfer_export)).assertIsDisplayed().performClick()
        // Dismiss only: no system picker and no archive leaves the app.
        androidx.test.espresso.Espresso.pressBack()
        compose.waitForIdle()
        compose.onNodeWithTag(record).assertIsDisplayed()
        assertEquals(y, position(record), 1f)
    }

    @Test fun conversionCanCancelFailRetryAndRefreshCoverage() {
        val m = manifest()
        var conversions = 0
        var loads = 0
        var coverageLoads = 0
        var cancelled = false
        compose.setContent { LayerAnalyzerTheme {
            CellularRawRecordsDialog(m.captureId, loadPage = { _, _, after -> loads++; page(m, after) },
                loadCoverage = { _, _ -> coverageLoads++; coverage() }, reconvert = { _, _, progress ->
                    when (conversions++) {
                        0 -> try { progress(12); awaitCancellation() } finally { cancelled = true }
                        1 -> throw IOException("Synthetic conversion failure")
                        else -> progress(null)
                    }
                }) {}
        } }
        awaitTag("cell_session_records")
        click(R.string.cell_session_coverage)
        compose.waitUntil { coverageLoads == 1 }
        click(R.string.cell_session_readable)
        click(R.string.cell_full_reconvert)
        compose.onNodeWithText(label(R.string.cell_full_processing_count, 12L, 120L)).assertIsDisplayed()
        CellularUiScreenshots.capture("u01-converting")
        click(R.string.cancel)
        awaitTag("cell_session_readable")
        assertTrue(cancelled)
        compose.onNodeWithText(label(R.string.cell_session_conversion_cancelled)).assertIsDisplayed()
        click(R.string.cell_session_coverage)
        compose.waitUntil { coverageLoads == 2 }
        click(R.string.cell_session_readable)
        click(R.string.cell_full_reconvert)
        awaitTag("cell_session_readable")
        compose.onNodeWithText(label(R.string.cell_session_conversion_failed)).assertIsDisplayed()
        click(R.string.cell_full_reconvert)
        awaitTag("cell_session_readable")
        assertEquals(4, loads)
        compose.onNodeWithText(label(R.string.cell_session_conversion_failed)).assertDoesNotExist()
        compose.onNodeWithText(label(R.string.cell_full_open)).assertIsDisplayed()
    }

    @Test fun coverageFailureRetriesAndCancelsWhenReturningToRecords() {
        val m = manifest()
        var attempts = 0
        var cancelled = false
        compose.setContent { LayerAnalyzerTheme {
            CellularRawRecordsDialog(m.captureId, loadPage = { _, _, after -> page(m, after) },
                loadCoverage = { _, _ ->
                    if (attempts++ == 0) throw IOException("Synthetic coverage read failure")
                    try { awaitCancellation() } finally { cancelled = true }
                }) {}
        } }
        awaitTag("cell_session_records")
        click(R.string.cell_session_coverage)
        compose.onNodeWithText(label(R.string.cell_raw_failed)).assertIsDisplayed()
        click(R.string.retry)
        compose.onNodeWithText(label(R.string.cell_raw_loading)).assertIsDisplayed()
        back()
        compose.waitUntil { cancelled }
        compose.onNodeWithTag("cell_session_records").assertIsDisplayed()
    }

    @Test fun syntheticArchiveReconversionOpensReadableAndPreservesRawBytes() {
        val repo = CellularRawRepository(context)
        val m = LteFullFixtures.manifest()
        var opened = false
        val visible = mutableStateOf(true)
        try {
            repo.create(m).use { writer -> writer.append(LteFullFixtures.record()); writer.finish(LteFullFixtures.result(1)) }
            val raw = repo.page(m.captureId).single().callbackBytes.copyOf()
            compose.setContent { LayerAnalyzerTheme {
                if (visible.value) CellularRawRecordsDialog(m.captureId, onOpen = { recent ->
                    assertTrue(recent.frameCount > 0); opened = true
                }) { visible.value = false }
            } }
            awaitTag("cell_session_records")
            click(R.string.cell_session_readable)
            compose.onNodeWithText(label(R.string.cell_session_readable_empty)).assertIsDisplayed()
            click(R.string.cell_full_reconvert)
            compose.waitUntil(30_000) { compose.onAllNodesWithText(label(R.string.cell_full_open)).fetchSemanticsNodes().isNotEmpty() }
            click(R.string.cell_full_open)
            compose.waitUntil { opened }
            compose.onNodeWithTag("cell_session_detail").assertDoesNotExist()
            assertArrayEquals(raw, repo.page(m.captureId).single().callbackBytes)
        } finally { repo.purge(m.captureId) }
    }

    @Test fun damagedArchiveShowsReadErrorAndRetryRevalidatesRepairedBytes() {
        val repo = CellularRawRepository(context)
        val m = LteFullFixtures.manifest()
        try {
            repo.create(m).use { writer -> writer.append(LteFullFixtures.record()); writer.finish(LteFullFixtures.result(1)) }
            val stored = repo.read(m.captureId)
            val rawFile = java.io.File(repo.directory(m.captureId), stored.rawSegments.single().file)
            val original = rawFile.readBytes()
            rawFile.appendBytes(byteArrayOf(1))
            compose.setContent { LayerAnalyzerTheme { CellularRawRecordsDialog(m.captureId) {} } }
            compose.waitUntil { compose.onAllNodesWithText(label(R.string.retry)).fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithText(label(R.string.cell_raw_failed)).assertIsDisplayed()
            compose.onNodeWithText(label(R.string.cell_raw_next)).assertIsNotEnabled()
            CellularUiScreenshots.capture("u01-corrupt")
            rawFile.writeBytes(original)
            click(R.string.retry)
            awaitTag("cell_raw_record_1")
            compose.onNodeWithTag("cell_raw_record_1").assertIsDisplayed()
        } finally { repo.purge(m.captureId) }
    }

    @Test fun existingLongArchiveKeepsPageAndPositionAfterCoverageAndDetails() {
        val id = InstrumentationRegistry.getArguments().getString("U01_CAPTURE_ID").orEmpty()
        assumeTrue("Supply a finalized existing archive", id.isNotEmpty())
        val repo = CellularRawRepository(context)
        val before = repo.read(id)
        assertTrue(before.finalized && before.archived > 100)
        compose.setContent { LayerAnalyzerTheme { CellularRawRecordsDialog(id) {} } }
        awaitTag("cell_session_records", 120_000)
        click(R.string.cell_raw_next)
        awaitTag("cell_session_records", 120_000)
        val second = repo.page(id, repo.page(id).last().recordId)
        compose.onNodeWithTag("cell_session_records").performScrollToIndex(16)
        val record = "cell_raw_record_${second[15].recordId}"
        val y = position(record)
        compose.onNodeWithTag(record).performClick()
        awaitTag("cell_session_fields")
        click(R.string.cell_live_bytes)
        back()
        assertEquals(y, position(record), 1f)
        click(R.string.cell_session_coverage)
        compose.waitUntil(120_000) { compose.onAllNodesWithText(label(R.string.cell_raw_loading)).fetchSemanticsNodes().isEmpty() }
        oneScroll()
        back()
        compose.onNodeWithTag(record).assertIsDisplayed()
        assertEquals(y, position(record), 1f)
        assertEquals(before, repo.read(id))
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("stream", "U01 existing archive: ${before.archived} records; second-page position retained\n")
        })
    }
}
