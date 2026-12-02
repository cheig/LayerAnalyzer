package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.ui.components.CellularSubscriptionTree
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/** Production tree with local selection state only; no preferences, helper or capture service. */
class CellularSubscriptionTreeUiTest {
    @get:Rule(order = 0) val foreground: ExternalResource = CellularConfirmationForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private val catalog = CellularSubscriptionCatalog.bundled
    private val selected = mutableStateOf(emptySet<String>())
    private val available = mutableStateOf(catalog.requestableNumericSourceIds)
    private val search = mutableStateOf("")
    private val selectedOnly = mutableStateOf(false)
    private val editable = mutableStateOf(true)
    private var changes = 0
    private fun label(id: Int, vararg args: Any) =
        InstrumentationRegistry.getInstrumentation().targetContext.getString(id, *args)
    private fun node(tag: String) = compose.onNodeWithTag("cell_subscription_$tag", useUnmergedTree = tag.startsWith("summary_"))
    private fun touch(tag: String) = node(tag).performScrollTo().assertIsDisplayed().performTouchInput { click() }
    private fun leaf(id: String) = node(id).performScrollTo()

    @Composable private fun Content() {
        LayerAnalyzerTheme {
            Surface {
                Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(16.dp)) {
                    Text(stringResource(R.string.cell_full_protocols), style = MaterialTheme.typography.titleLarge)
                    CellularSubscriptionTree(selected.value, available.value, search.value, selectedOnly.value,
                        editable.value, onSelection = { changes++; selected.value = it.subscriptionIds })
                }
            }
        }
    }

    @Test fun compactLeavesExposeExactDetailsWithoutChangingSelection() {
        val source = catalog.byId.getValue("lte.mac.dl_transport_block")
        search.value = "lte.mac"
        selected.value = setOf(source.subscriptionId)
        compose.setContent { Content() }
        node("details_${source.subscriptionId}").assertDoesNotExist()
        node("summary_${source.subscriptionId}").assert(hasAnyDescendant(hasText(label(R.string.cell_tree_high_volume))))
        compose.onNodeWithText(label(R.string.cell_tree_source_id, source.subscriptionId)).assertDoesNotExist()
        leaf(source.subscriptionId).assertIsOn()
        CellularUiScreenshots.capture("u04-compact")
        val before = selected.value
        touch("expand_${source.subscriptionId}")
        node("expand_${source.subscriptionId}").assertContentDescriptionEquals(label(R.string.cell_tree_collapse, source.name))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, label(R.string.cell_confirm_expanded)))
        compose.onNodeWithText(label(R.string.cell_tree_source_id, source.subscriptionId)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_tree_content_kinds, source.contentKinds.joinToString())).assertExists()
        node("details_${source.subscriptionId}").performScrollTo()
        CellularUiScreenshots.capture("u04-details")
        touch("expand_${source.subscriptionId}")
        node("details_${source.subscriptionId}").assertDoesNotExist()
        node("expand_${source.subscriptionId}").assertContentDescriptionEquals(label(R.string.cell_tree_expand, source.name))
        compose.runOnIdle { assertEquals(before, selected.value); assertEquals(0, changes) }
        touch(source.subscriptionId)
        leaf(source.subscriptionId).assertIsOff()
    }

    @Test fun groupCountsAndCheckboxesUseVisibleAvailableSources() {
        val mac = catalog.sources.filter { it.rat == "lte" && it.layer == "mac" }
        val disabled = mac.first()
        available.value = available.value - disabled.numericSourceId
        val enabled = mac.filter { it.requestable && it.numericSourceId in available.value }
        selected.value = setOf(enabled.first().subscriptionId, disabled.subscriptionId, "nr.rrc.ota")
        search.value = "lte.mac"
        compose.setContent { Content() }
        listOf("rat_LTE", "layer_LTE:mac").forEach { tag ->
            node("counts_$tag").assertTextEquals(label(R.string.cell_tree_group_counts, 1, enabled.size))
            node("unavailable_$tag").assertTextEquals(label(R.string.cell_tree_unavailable_selected, mac.size - enabled.size, 1))
            node("select_$tag").assert(SemanticsMatcher.expectValue(SemanticsProperties.ToggleableState, ToggleableState.Indeterminate))
        }
        leaf(disabled.subscriptionId).assertIsNotEnabled().assertIsOn()
        val before = selected.value
        touch("expand_rat_LTE")
        node("layer_LTE:mac").assertDoesNotExist()
        touch("expand_rat_LTE")
        touch("expand_layer_LTE:mac")
        node(enabled.first().subscriptionId).assertDoesNotExist()
        touch("expand_layer_LTE:mac")
        compose.runOnIdle { assertEquals(before, selected.value); assertEquals(0, changes) }
        node("rat_LTE").performScrollTo()
        CellularUiScreenshots.capture("u04-counts")
        touch("select_layer_LTE:mac")
        compose.runOnIdle { assertEquals(before + enabled.map { it.subscriptionId }, selected.value) }
        node("counts_rat_LTE").assertTextEquals(label(R.string.cell_tree_group_counts, enabled.size, enabled.size))
        touch("select_rat_LTE")
        compose.runOnIdle { assertEquals(setOf(disabled.subscriptionId, "nr.rrc.ota"), selected.value) }
    }

    @Test fun searchByNameIdAndCodeAndSelectedOnlyPreserveIdentity() {
        val source = catalog.byId.getValue("lte.mac.dl_transport_block")
        selected.value = setOf(source.subscriptionId, "nr.rrc.ota")
        search.value = source.name
        compose.setContent { Content() }
        leaf(source.subscriptionId).assertIsOn()
        touch("expand_${source.subscriptionId}")
        listOf(source.subscriptionId, "0x%04X".format(source.code)).forEach { query ->
            compose.runOnIdle { search.value = query }
            leaf(source.subscriptionId).assertIsOn()
            node("details_${source.subscriptionId}").assertExists()
            node("nr.rrc.ota").assertDoesNotExist()
        }
        compose.runOnIdle { search.value = "lte.mac"; selectedOnly.value = true }
        touch("expand_rat_LTE") // Search results can be explicitly collapsed.
        node(source.subscriptionId).assertDoesNotExist()
        touch("expand_rat_LTE")
        node("counts_layer_LTE:mac").assertTextEquals(label(R.string.cell_tree_group_counts, 1, 1))
        catalog.sources.filter { it.rat == "lte" && it.layer == "mac" && it != source }.forEach {
            node(it.subscriptionId).assertDoesNotExist()
        }
        touch("select_layer_LTE:mac")
        node("rat_LTE").assertDoesNotExist()
        compose.runOnIdle { assertEquals(setOf("nr.rrc.ota"), selected.value); selectedOnly.value = false }
        leaf(source.subscriptionId).assertIsOff()
    }

    @Test fun unavailableSourcesRemainInspectableAndReadOnlyModeOnlyBlocksSelection() {
        val raw = catalog.sources.first { it.requestable && it.parserState != "implemented" }
        search.value = raw.subscriptionId
        compose.setContent { Content() }
        node("summary_${raw.subscriptionId}").assert(hasAnyDescendant(hasText(label(R.string.cell_tree_raw_only))))
        compose.runOnIdle { available.value = emptySet() }
        leaf(raw.subscriptionId).assertIsNotEnabled()
        node("select_rat_${raw.rat.uppercase()}").assertIsNotEnabled()
        node("summary_${raw.subscriptionId}").assert(hasAnyDescendant(hasText(label(R.string.cell_tree_unavailable))))
        touch("expand_${raw.subscriptionId}")
        compose.onNodeWithText(label(R.string.cell_full_item_unavailable)).performScrollTo().assertIsDisplayed()
        CellularUiScreenshots.capture("u04-unavailable")
        compose.runOnIdle { available.value = catalog.requestableNumericSourceIds; editable.value = false }
        leaf(raw.subscriptionId).assertIsNotEnabled()
        touch("expand_${raw.subscriptionId}")
        node("details_${raw.subscriptionId}").assertDoesNotExist()
        compose.runOnIdle { assertTrue(selected.value.isEmpty()); assertEquals(0, changes) }
    }

    @Test fun selectingDependentSourcePreservesExplicitChoiceAndResolvedDependencies() {
        val source = catalog.requestableSources.first { it.dependencies.isNotEmpty() }
        search.value = source.subscriptionId
        compose.setContent { Content() }
        touch(source.subscriptionId)
        compose.runOnIdle {
            assertEquals(setOf(source.subscriptionId), selected.value)
            val request = requireNotNull(CellularSubscriptionSelection.fromIds(selected.value)!!.resolveRequest(available.value))
            assertEquals(listOf(source), request.selectedSubscriptions)
            assertTrue(request.dependencySubscriptions.map { it.subscriptionId }.containsAll(source.dependencies))
            assertEquals(request.numericSourceIds.size, request.numericSourceIds.distinct().size)
        }
        touch("expand_${source.subscriptionId}")
        compose.runOnIdle { assertEquals(setOf(source.subscriptionId), selected.value); assertEquals(1, changes) }
    }

    @Test fun hierarchyAndTouchTargetsRemainDistinctWithLongNames() {
        search.value = "lte.mac"
        compose.setContent { Content() }
        val source = catalog.byId.getValue("lte.mac.dl_transport_block")
        leaf(source.subscriptionId)
        val rat = node("rat_LTE").fetchSemanticsNode().boundsInRoot
        val layer = node("layer_LTE:mac").fetchSemanticsNode().boundsInRoot
        val name = compose.onNodeWithTag("cell_subscription_name_${source.subscriptionId}", useUnmergedTree = true)
            .fetchSemanticsNode().boundsInRoot
        assertTrue(rat.left < layer.left && layer.left < name.left)
        val selection = node(source.subscriptionId).fetchSemanticsNode().boundsInRoot
        val expand = node("expand_${source.subscriptionId}").fetchSemanticsNode().boundsInRoot
        assertTrue(selection.right <= expand.left)
        node("expand_${source.subscriptionId}").assertWidthIsAtLeast(48.dp).assertHeightIsAtLeast(48.dp)
        compose.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.VerticalScrollAxisRange)).assertCountEquals(1)
        CellularUiScreenshots.capture("u04-hierarchy")
    }

    @Test fun expandedBranchesAndDetailsSurviveStateRestoration() {
        val restoration = StateRestorationTester(compose)
        restoration.setContent { Content() }
        touch("expand_rat_LTE")
        touch("expand_layer_LTE:mac")
        touch("expand_lte.mac.dl_transport_block")
        node("details_lte.mac.dl_transport_block").performScrollTo()
        val y = node("details_lte.mac.dl_transport_block").fetchSemanticsNode().positionInRoot.y
        restoration.emulateSavedInstanceStateRestore()
        node("details_lte.mac.dl_transport_block").assertIsDisplayed()
        assertEquals(y, node("details_lte.mac.dl_transport_block").fetchSemanticsNode().positionInRoot.y, 1f)
        compose.runOnIdle { assertTrue(selected.value.isEmpty()); assertEquals(0, changes) }
    }
}
