package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.ui.components.CellularFullCaptureScreen
import com.example.layanalyzer.ui.components.CellularRawRecordsDialog
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/** Exercises both entry points without starting a capture or reading device archives. */
class CellularCoverageUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun label(res: Int, vararg args: Any) = context.getString(res, *args)

    private fun await(text: String, substring: Boolean = false) {
        compose.waitUntil(5_000) { compose.onAllNodesWithText(text, substring = substring).fetchSemanticsNodes().isNotEmpty() }
    }

    @Test fun catalogShowsAllCodesAndLabelsReferenceEvidenceAsSynthetic() {
        compose.setContent { LayerAnalyzerTheme {
            CellularFullCaptureScreen(vpnCapturing = false, onOpen = { error("Must not open a capture") }, onBack = {})
        } }
        val action = label(R.string.cell_coverage_catalog_action)
        await(action)
        compose.onNodeWithText(action).performScrollTo().performClick()
        await(label(R.string.cell_coverage_title, CellularCoverageCatalog.VERSION))
        for (definition in CellularCoverageCatalog.rows) {
            compose.onNodeWithText("0x%04X".format(definition.code), substring = true).performScrollTo().assertIsDisplayed()
        }
        val synthetic = label(R.string.cell_coverage_synthetic_pass)
        compose.onAllNodesWithText(label(R.string.cell_coverage_verification, synthetic, synthetic)).assertCountEquals(5)
        CellularUiScreenshots.capture("40-coverage-catalog")
        compose.onNodeWithText(label(R.string.close)).performClick()
        await(action)
    }

    @Test fun v4DialogUsesArchivedSourceSnapshotAndUnknownHelperCount() {
        val repo = CellularRawRepository(context)
        val id = "cell-full-${UUID.randomUUID()}"
        try {
            val catalog = CellularSubscriptionCatalog.bundled
            val selected = catalog.sources.first { it.numericSourceId == 101 }
            val request = CellularSubscriptionSelection.fromIds(listOf(selected.subscriptionId), catalog)!!
                .resolveRequest()!!
            val manifest = cellularRawManifestForV5(id, 2, request,
                RawClock(System.currentTimeMillis(), 1_000_000)).let { original ->
                original.copy(subscriptionSnapshot = original.subscriptionSnapshot.map { source ->
                    source.copy(name = "Archived NR extended fixture", rat = "nr", layer = "rrc")
                })
            }
            repo.create(manifest).use { writer ->
                val source = manifest.subscriptionSnapshot.single()
                writer.capability(CellularV5Capability(listOf(CellularV5Subscription(source.numericSourceId,
                    source.code, 1, 1001))))
                writer.finishV5(0, 0, null, null, false, false)
            }
            repo.recover(id)
            CellularLteConversion(repo).convert(id)
            assertEquals(0L, repo.coverage(id).sources.single().frameCount)
            compose.setContent { LayerAnalyzerTheme {
                CellularRawRecordsDialog(id, onDismiss = {})
            } }
            val action = label(R.string.cell_session_coverage)
            await(action)
            compose.waitUntil(5_000) { compose.onAllNodes(hasText(action) and isEnabled()).fetchSemanticsNodes().size == 1 }
            compose.onNodeWithText(action).performClick()
            val archivedName = "Archived NR extended fixture"
            await(archivedName, substring = true)
            compose.onNodeWithText(archivedName, substring = true).performScrollTo().assertIsDisplayed()
            val unknown = label(R.string.cell_history_unknown)
            val counts = label(R.string.cell_coverage_source_counts, unknown, "0", "0", "0")
            compose.onNodeWithText(counts).performScrollTo().assertIsDisplayed()
            compose.onAllNodesWithText(label(R.string.cell_coverage_not_selected)).assertCountEquals(0)
            CellularUiScreenshots.capture("41-coverage-v4-unknown")
            compose.onNodeWithText(label(R.string.close)).performClick()
        } finally { repo.purge(id) }
    }

    @Test fun archiveSeparatesSilentSubscriptionFromConversionAndValidation() {
        val repo = CellularRawRepository(context)
        val id = "cell-full-${UUID.randomUUID()}"
        try {
            CellularReadableFixtures.write(repo, id, listOf(CellularReadableFixtures.record(1, CellularReadableFixtures.samples[3])))
            CellularLteConversion(repo).convert(id)
            compose.setContent { LayerAnalyzerTheme { CellularRawRecordsDialog(id, onDismiss = {}) } }
            val action = label(R.string.cell_session_coverage)
            await(action)
            compose.waitUntil(5_000) { compose.onAllNodes(hasText(action) and isEnabled()).fetchSemanticsNodes().size == 1 }
            compose.onNodeWithText(action).performClick()
            val converted = label(R.string.cell_coverage_conversion,
                label(R.string.cell_status_count, label(R.string.cell_status_decoded), "1"))
            await(converted)
            compose.onNodeWithText(converted).performScrollTo().assertIsDisplayed()
            compose.onAllNodesWithText(label(R.string.cell_coverage_silent)).assertCountEquals(10)
            val unknown = label(R.string.cell_history_unknown)
            compose.onNodeWithText(label(R.string.cell_coverage_verification, unknown, unknown)).performScrollTo().assertIsDisplayed()
            compose.onAllNodesWithText(label(R.string.cell_coverage_synthetic_pass), substring = true).assertCountEquals(0)
            CellularUiScreenshots.capture("42-coverage-v3")
            compose.onNodeWithContentDescription(label(R.string.cell_session_back)).performClick()
            await(action)
        } finally { repo.purge(id) }
    }
}
