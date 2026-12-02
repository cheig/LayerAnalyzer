package com.example.layanalyzer

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.runtime.*
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.ui.components.CellularFullCaptureScreen
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/** UI-only: confirmation is always cancelled; no helper, root request or private capture is opened. */
class CellularFullSelectionUiTest {
    @get:Rule(order = 0) val foreground: org.junit.rules.ExternalResource = CellularConfirmationForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val preferences get() = context.getSharedPreferences("cellular_full_selection", Context.MODE_PRIVATE)
    private var original: Set<String>? = null
    private var originalSources: Set<String>? = null
    private var originalSourceVersion: Int? = null
    private var initialized = false
    // Inject availability for UI-only device tests without claiming modem/helper support.
    private val availableIds = CellularSubscriptionCatalog.bundled.requestableSources
        .filter { it.backend == "vendor_dci_log" && (it.rat != "ims" || BuildConfig.CELLULAR_IMS_ENABLED) }
        .mapTo(linkedSetOf()) { it.numericSourceId }

    @Before fun prepare() {
        assertFalse(CellularFullCapture.progress.value.phase.active)
        original = preferences.getStringSet("selected_ids", null)?.toSet()
        originalSources = preferences.getStringSet(CellularSubscriptionPreferenceKeys.IDS, null)?.toSet()
        originalSourceVersion = if (preferences.contains(CellularSubscriptionPreferenceKeys.VERSION))
            preferences.getInt(CellularSubscriptionPreferenceKeys.VERSION, 0) else null
        initialized = true
        check(preferences.edit().putStringSet("selected_ids", setOf(CellularFullItem.Lte.id))
            .remove(CellularSubscriptionPreferenceKeys.IDS).remove(CellularSubscriptionPreferenceKeys.VERSION).commit())
    }

    @After fun restore() {
        CellularFullCapture.consent.cancel()
        if (initialized) {
            val edit = preferences.edit()
            if (original == null) edit.remove("selected_ids") else edit.putStringSet("selected_ids", original)
            if (originalSources == null) edit.remove(CellularSubscriptionPreferenceKeys.IDS)
            else edit.putStringSet(CellularSubscriptionPreferenceKeys.IDS, originalSources)
            if (originalSourceVersion == null) edit.remove(CellularSubscriptionPreferenceKeys.VERSION)
            else edit.putInt(CellularSubscriptionPreferenceKeys.VERSION, originalSourceVersion!!)
            check(edit.commit())
        }
    }

    @Test fun searchableSourceChoicesPersistIndependentlyAndConfirmationUsesExactLeaves() {
        var visible by mutableStateOf(true)
        compose.setContent { LayerAnalyzerTheme {
            if (visible) CellularFullCaptureScreen(vpnCapturing = false,
                onOpen = { error("Must not open captures") }, onBack = { visible = false }, availableIds = availableIds)
        } }
        fun label(id: Int) = context.getString(id)
        fun search(value: String) {
            compose.onNodeWithText(label(R.string.cell_subscription_search)).performTextInput(value)
            androidx.test.espresso.Espresso.closeSoftKeyboard()
        }
        fun clearSearch() {
            compose.onNodeWithText(label(R.string.cell_subscription_search)).performTextClearance()
        }
        fun saved() = CellularSubscriptionSelectionStore(SharedPreferencesCellularSelection(context)).load()
        fun reopen() {
            compose.runOnIdle { visible = false }
            compose.waitForIdle()
            compose.runOnIdle { visible = true }
            compose.waitForIdle()
        }
        fun shot(name: String) {
            compose.waitForIdle()
            CellularUiScreenshots.capture(name)
        }
        // Large fonts may place the field below the initial viewport; verify it is reachable.
        compose.onNodeWithText(label(R.string.cell_subscription_search)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_full_select_none)).performScrollTo().performClick()
        compose.onNodeWithText(label(R.string.start)).assertIsNotEnabled()
        compose.onNodeWithTag("cell_confirm_content").assertDoesNotExist()
        shot("u02-empty-selection")
        assertTrue(saved().subscriptionIds.isEmpty())
        reopen()
        assertTrue(saved().subscriptionIds.isEmpty())
        search("lte.rrc.ota")
        val rat = compose.onNodeWithTag("cell_subscription_rat_LTE", useUnmergedTree = true)
        val layer = compose.onNodeWithTag("cell_subscription_layer_LTE:rrc", useUnmergedTree = true)
        val source = compose.onNodeWithTag("cell_subscription_name_lte.rrc.ota", useUnmergedTree = true)
        source.performScrollTo()
        assertTrue(rat.fetchSemanticsNode().boundsInRoot.left < layer.fetchSemanticsNode().boundsInRoot.left)
        assertTrue(layer.fetchSemanticsNode().boundsInRoot.left < source.fetchSemanticsNode().boundsInRoot.left)
        compose.onNodeWithTag("cell_subscription_lte.rrc.ota").performScrollTo().performClick()
        assertEquals(setOf("lte.rrc.ota"), saved().subscriptionIds)
        shot("10-lte-hierarchy")
        clearSearch()
        search("nr.rrc.ota")
        compose.onNodeWithTag("cell_subscription_nr.rrc.ota").performScrollTo().performClick()
        assertEquals(setOf("lte.rrc.ota", "nr.rrc.ota"), saved().subscriptionIds)
        reopen()
        search("nr.rrc.ota")
        compose.onNodeWithTag("cell_subscription_nr.rrc.ota").performScrollTo().assertIsOn()
        shot("11-independent-sources")
        compose.onNodeWithText(label(R.string.start)).assertIsEnabled().performClick()
        compose.onNodeWithText(label(R.string.cell_full_confirm_title)).assertIsDisplayed()
        compose.onNodeWithText(context.getString(R.string.cell_confirm_source_count, 2)).assertIsDisplayed()
        compose.onNodeWithTag("cell_confirm_expand").assertIsDisplayed().performClick()
        listOf("lte.rrc.ota", "nr.rrc.ota").forEach { id ->
            compose.onNodeWithTag("cell_confirm_content").performScrollToNode(hasTestTag("cell_confirm_source_$id"))
            compose.onNodeWithTag("cell_confirm_source_$id").assertIsDisplayed()
        }
        shot("12-selected-scope")
        compose.onNodeWithTag("cell_confirm_cancel").performClick()
        compose.onNodeWithTag("cell_confirm_content").assertDoesNotExist()
        assertFalse(CellularFullCapture.progress.value.phase.active)
        clearSearch()
        compose.onNodeWithText(label(R.string.cell_full_select_all)).performScrollTo().performClick()
        assertEquals(availableIds,
            saved().subscriptionIds.map { CellularSubscriptionCatalog.bundled.byId.getValue(it).numericSourceId }.toSet())
        reopen()
        compose.onNodeWithText(label(R.string.cell_full_select_none)).performScrollTo().performClick()
        assertTrue(saved().subscriptionIds.isEmpty())
        compose.onNodeWithContentDescription(label(R.string.back)).performClick()
        compose.onNodeWithText(label(R.string.cell_full_title)).assertDoesNotExist()
        assertFalse(CellularFullCapture.progress.value.phase.active)
    }

    @Test fun helpIsSeparateFromThePageAndDoesNotStartCapture() {
        compose.setContent { LayerAnalyzerTheme {
            CellularFullCaptureScreen(vpnCapturing = false,
                onOpen = { error("Must not open captures") }, onBack = {})
        } }
        fun label(id: Int) = context.getString(id)
        compose.onNode(hasText(label(R.string.cell_full_title)) and !hasAnyAncestor(isDialog())).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_full_scope)).assertDoesNotExist()
        compose.onNodeWithText(label(R.string.cell_full_lte_decode)).assertDoesNotExist()
        compose.onNodeWithText(label(R.string.cell_full_help)).performClick()
        compose.waitUntil(5_000) {
            compose.onAllNodesWithText(label(R.string.cell_full_help_title)).fetchSemanticsNodes().size == 1
        }
        compose.onNodeWithText(label(R.string.cell_full_scope)).performScrollTo().assertIsDisplayed()
        CellularUiScreenshots.capture("13-help")
        compose.onNodeWithText(label(R.string.close)).performClick()
        compose.waitUntil(5_000) {
            compose.onAllNodesWithText(label(R.string.cell_full_scope)).fetchSemanticsNodes().isEmpty()
        }
        compose.onNodeWithText(label(R.string.cell_full_title)).assertIsDisplayed()
        assertFalse(CellularFullCapture.progress.value.phase.active)
    }

    @Test fun runningVpnBlocksNewCellularCaptureButNotHelp() {
        var vpnCapturing by mutableStateOf(true)
        compose.setContent { LayerAnalyzerTheme {
            CellularFullCaptureScreen(vpnCapturing = vpnCapturing,
                onOpen = { error("Must not open captures") }, onBack = {}, availableIds = availableIds)
        } }
        compose.onNodeWithText(context.getString(R.string.start)).assertIsNotEnabled()
        compose.onNodeWithText(context.getString(R.string.cell_full_help)).assertIsEnabled()
        compose.runOnIdle { vpnCapturing = false }
        compose.onNodeWithText(context.getString(R.string.start)).assertIsEnabled()
        assertFalse(CellularFullCapture.progress.value.phase.active)
    }

    @Test fun availabilityChangesDoNotSilentlyReplaceTheDisplayedRequest() {
        var available by mutableStateOf<Set<Int>>(availableIds)
        compose.setContent { LayerAnalyzerTheme {
            CellularFullCaptureScreen(vpnCapturing = false,
                onOpen = { error("Must not open captures") }, onBack = {}, availableIds = available)
        } }
        compose.onNodeWithText(context.getString(R.string.start)).performClick()
        val count = compose.onNodeWithTag("cell_confirm_count").fetchSemanticsNode()
            .config[androidx.compose.ui.semantics.SemanticsProperties.Text].single().text
        compose.runOnIdle { available = emptySet() }
        compose.onNodeWithTag("cell_confirm_count").assertTextEquals(count)
        compose.onNodeWithTag("cell_confirm_start").assertIsNotEnabled()
        compose.onNodeWithTag("cell_confirm_content").performScrollToNode(
            hasText(context.getString(R.string.cell_confirm_sources_changed)))
        compose.onNodeWithText(context.getString(R.string.cell_confirm_sources_changed)).assertIsDisplayed()
        CellularUiScreenshots.capture("u02-availability-changed")
        compose.onNodeWithTag("cell_confirm_cancel").performClick()
        compose.onNodeWithText(context.getString(R.string.start)).assertIsNotEnabled()
        assertFalse(CellularFullCapture.progress.value.phase.active)
    }
}
