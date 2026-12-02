package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.espresso.Espresso
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.ui.components.CellularCaptureConfirmationDialog
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.io.FileInputStream
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/** Synthetic requests only. Confirmation consumes a local token; never starts the capture service. */
class CellularCaptureConfirmationUiTest {
    @get:Rule(order = 0) val foreground: ExternalResource = CellularConfirmationForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val catalog = CellularSubscriptionCatalog.bundled
    private val available = catalog.requestableSources
        .filter { it.backend == "vendor_dci_log" && (it.rat != "ims" || BuildConfig.CELLULAR_IMS_ENABLED) }
        .mapTo(linkedSetOf()) { it.numericSourceId }
    private fun label(id: Int, vararg args: Any) = context.getString(id, *args)
    private fun request(ids: Collection<String>) = requireNotNull(
        requireNotNull(CellularSubscriptionSelection.fromIds(ids)).resolveRequest(available))
    private fun scrollTo(tag: String) = compose.onNodeWithTag("cell_confirm_content").performScrollToNode(hasTestTag(tag))
    private fun expand() {
        compose.onNodeWithTag("cell_confirm_expand").assertIsDisplayed().performClick()
    }
    private fun oneScroll() = compose.onAllNodes(
        SemanticsMatcher.keyIsDefined(SemanticsProperties.VerticalScrollAxisRange)).assertCountEquals(1)
    private fun actionsStayBelowTheScrollArea() {
        val contentBottom = compose.onNodeWithTag("cell_confirm_content").fetchSemanticsNode().boundsInRoot.bottom
        listOf("cell_confirm_expand", "cell_confirm_start", "cell_confirm_cancel").forEach { tag ->
            val action = compose.onNodeWithTag(tag).assertIsDisplayed()
            assertTrue("$tag must remain outside the clipped scroll area",
                action.fetchSemanticsNode().boundsInRoot.top >= contentBottom - 1f)
        }
    }

    @Test fun smallScopeShowsNoticeBeforeNamesAndConfirmsTheExactSnapshot() {
        val request = request(listOf("lte.rrc.ota", "nr.rrc.ota"))
        val consent = CellularFullConsent { 0L }
        var confirmed: CellularSubscriptionRequest? = null
        compose.setContent { LayerAnalyzerTheme {
            CellularCaptureConfirmationDialog(request, canConfirm = true, onDismiss = { error("Unexpected dismissal") }) {
                confirmed = consent.consumeSubscriptions(consent.confirmSubscriptions(it))
            }
        } }
        compose.onNodeWithText(label(R.string.cell_confirm_source_count, 2)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_confirm_selection_counts, 2, 0)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_confirm_rat_count, "LTE", 1)).assertIsDisplayed()
        compose.onNodeWithText(label(R.string.cell_confirm_rat_count, "NR", 1)).assertIsDisplayed()
        request.subscriptions.forEach { compose.onNodeWithText(it.name).assertDoesNotExist() }
        scrollTo("cell_confirm_notice")
        compose.onNodeWithText(label(R.string.cell_full_consent)).assertIsDisplayed()
        oneScroll()
        CellularUiScreenshots.capture("u02-small")
        expand()
        request.subscriptions.forEach {
            scrollTo("cell_confirm_source_${it.subscriptionId}")
            compose.onNodeWithText(it.name).assertIsDisplayed()
        }
        compose.onNodeWithTag("cell_confirm_start").assertIsDisplayed().performClick()
        compose.runOnIdle { assertSame(request, confirmed) }
    }

    @Test fun sixtySixSourcesRemainIndividuallyReadable() {
        val request = request(catalog.sources.filter { it.numericSourceId in available }.take(66).map { it.subscriptionId })
        assertEquals(66, request.subscriptions.size)
        verifyLargeScope(request, "66")
    }

    @Test fun allAvailableSourcesRemainIndividuallyReadable() {
        val request = requireNotNull(CellularSubscriptionSelection.selectAll(availableNumericSourceIds = available)!!.resolveRequest(available))
        assertEquals(available, request.numericSourceIds.toSet())
        assertTrue(request.subscriptions.size > 66)
        verifyLargeScope(request, "all")
    }

    private fun verifyLargeScope(request: CellularSubscriptionRequest, name: String) {
        var confirmations = 0
        var dismissals = 0
        compose.setContent { LayerAnalyzerTheme {
            CellularCaptureConfirmationDialog(request, canConfirm = true,
                onDismiss = { dismissals++ }, onConfirm = { confirmations++ })
        } }
        compose.onNodeWithTag("cell_confirm_count").assertTextEquals(label(R.string.cell_confirm_source_count, request.subscriptions.size))
        compose.onNodeWithTag("cell_confirm_count").assertIsDisplayed()
        actionsStayBelowTheScrollArea()
        oneScroll()
        CellularUiScreenshots.capture("u02-$name-collapsed")
        scrollTo("cell_confirm_notice")
        compose.onNodeWithText(label(R.string.cell_full_consent)).assertIsDisplayed()
        expand()
        // Every source, including the last one, must be reachable with its complete name.
        request.subscriptions.sortedBy { it.rat }.forEach { source ->
            val tag = "cell_confirm_source_${source.subscriptionId}"
            scrollTo(tag)
            compose.onNodeWithTag(tag).assertIsDisplayed()
            compose.onNodeWithText(source.name).assertIsDisplayed()
        }
        oneScroll()
        actionsStayBelowTheScrollArea()
        CellularUiScreenshots.capture("u02-$name-expanded")
        compose.onNodeWithTag("cell_confirm_expand").assertIsDisplayed().performClick()
        request.subscriptions.forEach { compose.onNodeWithTag("cell_confirm_source_${it.subscriptionId}").assertDoesNotExist() }
        compose.onNodeWithTag("cell_confirm_cancel").performClick()
        compose.runOnIdle { assertEquals(0, confirmations); assertEquals(1, dismissals) }
    }

    @Test fun dependencyAndHighVolumeMarkersBelongToTheExactSources() {
        val selected = catalog.requestableSources.first {
            it.rateClass == CellularSubscriptionRateClass.HighVolume && it.dependencies.isNotEmpty() && it.numericSourceId in available
        }
        val request = request(listOf(selected.subscriptionId))
        assertTrue(request.dependencySubscriptions.isNotEmpty())
        val highVolumeCount = request.subscriptions.count { it.rateClass == CellularSubscriptionRateClass.HighVolume }
        compose.setContent { LayerAnalyzerTheme {
            CellularCaptureConfirmationDialog(request, canConfirm = true, onDismiss = {}, onConfirm = { error("Must not start") })
        } }
        compose.onNodeWithText(label(R.string.cell_confirm_selection_counts, 1, request.dependencySubscriptions.size)).assertIsDisplayed()
        scrollTo("cell_confirm_high_volume")
        compose.onNodeWithText(label(R.string.cell_confirm_high_volume_count, highVolumeCount)).assertIsDisplayed()
        expand()
        request.subscriptions.forEach { source ->
            val tag = "cell_confirm_source_${source.subscriptionId}"
            scrollTo(tag)
            val dependency = hasText(label(R.string.cell_confirm_auto_dependency)) and hasAnyAncestor(hasTestTag(tag))
            val highVolume = hasText(label(R.string.cell_subscription_high_volume)) and hasAnyAncestor(hasTestTag(tag))
            if (source in request.dependencySubscriptions) compose.onNode(dependency).assertExists()
            else compose.onNode(dependency).assertDoesNotExist()
            if (source.rateClass == CellularSubscriptionRateClass.HighVolume) compose.onNode(highVolume).assertExists()
            else compose.onNode(highVolume).assertDoesNotExist()
        }
        CellularUiScreenshots.capture("u02-dependencies")
    }

    @Test fun cancelAndBackOnlyDismissAndBusyStateBlocksConfirmation() {
        val request = request(listOf("lte.rrc.ota"))
        val visible = mutableStateOf(true)
        var confirmations = 0
        var dismissals = 0
        compose.setContent { LayerAnalyzerTheme {
            if (visible.value) CellularCaptureConfirmationDialog(request, canConfirm = false,
                onDismiss = { dismissals++; visible.value = false }, onConfirm = { confirmations++ })
        } }
        compose.onNodeWithTag("cell_confirm_start").assertIsNotEnabled().performClick()
        compose.onNodeWithTag("cell_confirm_cancel").performClick()
        compose.onNodeWithTag("cell_confirm_content").assertDoesNotExist()
        compose.runOnIdle { visible.value = true }
        Espresso.pressBack()
        compose.onNodeWithTag("cell_confirm_content").assertDoesNotExist()
        compose.runOnIdle { assertEquals(0, confirmations); assertEquals(2, dismissals) }
    }

    @Test fun expandedListPositionSurvivesSavedStateRestoration() {
        val request = request(catalog.sources.filter { it.numericSourceId in available }.take(66).map { it.subscriptionId })
        val restoration = StateRestorationTester(compose)
        restoration.setContent { LayerAnalyzerTheme {
            CellularCaptureConfirmationDialog(request, canConfirm = true, onDismiss = {}, onConfirm = { error("Must not start") })
        } }
        expand()
        val tag = "cell_confirm_source_${request.subscriptions.last().subscriptionId}"
        scrollTo(tag)
        val y = compose.onNodeWithTag(tag).fetchSemanticsNode().positionInRoot.y
        restoration.emulateSavedInstanceStateRestore()
        compose.onNodeWithTag(tag).assertIsDisplayed()
        assertEquals(y, compose.onNodeWithTag(tag).fetchSemanticsNode().positionInRoot.y, 1f)
        oneScroll()
    }
}

/** Optional foreground launch for physical devices that block background ActivityScenario starts. */
internal class CellularConfirmationForegroundRule : ExternalResource() {
    override fun before() {
        if (InstrumentationRegistry.getArguments().getString("deviceUiForeground") != "true") return
        val runner = InstrumentationRegistry.getInstrumentation()
        runner.uiAutomation.executeShellCommand("am start -W -n ${runner.targetContext.packageName}/androidx.activity.ComponentActivity").use {
            val output = FileInputStream(it.fileDescriptor).bufferedReader().readText()
            check("Error:" !in output && "Exception" !in output) { output }
        }
    }
}
