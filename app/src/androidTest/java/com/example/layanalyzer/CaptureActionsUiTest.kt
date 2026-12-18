// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.example.layanalyzer.data.TlsCaptureExportKind
import com.example.layanalyzer.ui.components.CaptureActionPanel
import com.example.layanalyzer.ui.components.CaptureActionsMenu
import com.example.layanalyzer.ui.components.CaptureActionsSheet
import com.example.layanalyzer.ui.components.CapturePanelAction
import com.example.layanalyzer.ui.components.TlsCaptureExportDialog
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test

class CaptureActionsUiTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    private fun label(id: Int) = compose.activity.getString(id)
    private fun item(id: Int) = compose.onNodeWithText(label(id))
    private fun openMenu() = compose.onNodeWithContentDescription(label(R.string.more_file_actions)).performClick()

    @Test fun currentCaptureMenuHasOnlyFiveActionsAndOpensFilesDirectly() {
        var opens = 0
        var closes = 0
        var panel: CaptureActionPanel? = null
        var exporting by mutableStateOf(false)
        compose.setContent { LayerAnalyzerTheme {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopEnd) {
                CaptureActionsMenu(true, false, exporting, { opens++ }, { panel = it }, onCloseCapture = { closes++ })
            }
        } }
        openMenu()
        compose.onAllNodes(hasAnyAncestor(isPopup()) and hasClickAction()).assertCountEquals(5)
        item(R.string.open_capture).performClick()
        compose.runOnIdle { assertEquals(1, opens); assertNull(panel) }
        openMenu()
        item(R.string.capture_actions_export).performClick()
        compose.runOnIdle { assertEquals(CaptureActionPanel.Export, panel); exporting = true }
        openMenu()
        item(R.string.capture_actions_export).assertIsNotEnabled()
        item(R.string.cancel).assertDoesNotExist()
        item(R.string.capture_actions_close).performClick()
        compose.runOnIdle { assertEquals(1, closes) }
    }

    @Test fun emptyMenuStillOffersBothImportsWithoutCellularCaptureHardware() {
        var panel by mutableStateOf<CaptureActionPanel?>(null)
        var action: CapturePanelAction? = null
        compose.setContent { LayerAnalyzerTheme {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopEnd) {
                CaptureActionsMenu(false, false, false, {}, { panel = it }, onCloseCapture = {})
            }
            panel?.let {
                CaptureActionsSheet(it, false, false, false, false,
                    onAction = { action = it; panel = null }, onDismiss = { panel = null })
            }
        } }
        openMenu()
        item(R.string.capture_actions_close).assertDoesNotExist()
        item(R.string.capture_actions_export).assertDoesNotExist()
        item(R.string.capture_actions_sources).performClick()
        item(R.string.cell_full_title).assertDoesNotExist()
        item(R.string.vpn_snapshot_title).performClick()
        compose.runOnIdle { assertEquals(CapturePanelAction.VpnCapture, action) }
        openMenu()
        item(R.string.capture_actions_import).performClick()
        item(R.string.tls_capture_import_title).assertIsDisplayed()
        item(R.string.cell_transfer_import).performClick()
        compose.runOnIdle { assertEquals(CapturePanelAction.ImportCellular, action) }
        item(R.string.tls_capture_import_title).assertDoesNotExist()
    }

    @Test fun completeSessionExportStillRequiresConsentAndAnUnfilteredCapture() {
        var exportSheet by mutableStateOf(true)
        var filtered by mutableStateOf(true)
        var selected: Pair<TlsCaptureExportKind, Boolean>? = null
        compose.setContent { LayerAnalyzerTheme {
            if (exportSheet) {
                CaptureActionsSheet(CaptureActionPanel.Export, false, false, false, false,
                    onAction = { check(it == CapturePanelAction.ExportSession); exportSheet = false },
                    onDismiss = {})
            } else {
                TlsCaptureExportDialog(filtered, { kind, confirmed -> selected = kind to confirmed }, {},
                    selectedKind = TlsCaptureExportKind.CompleteDecryptableSession)
            }
        } }
        item(R.string.tls_capture_export_original).performScrollTo().assertIsDisplayed()
        item(R.string.export_filtered_capture).performScrollTo().assertIsDisplayed()
        item(R.string.share_filtered_capture).performScrollTo().assertIsDisplayed()
        item(R.string.tls_capture_export_complete).performScrollTo().performClick()
        item(R.string.tls_capture_export_warning).performScrollTo().assertIsDisplayed()
        item(R.string.tls_capture_export_filtered_warning).performScrollTo().assertIsDisplayed()
        item(R.string.tls_capture_export_save).assertIsNotEnabled()
        compose.runOnIdle { filtered = false }
        item(R.string.tls_capture_export_save).assertIsNotEnabled()
        compose.onNode(isToggleable()).performScrollTo().performClick()
        item(R.string.tls_capture_export_save).assertIsEnabled().performClick()
        compose.runOnIdle { assertEquals(TlsCaptureExportKind.CompleteDecryptableSession to true, selected) }
    }
}
