// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.ui.components

import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Stream
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R

internal enum class CaptureActionPanel(@StringRes val title: Int, val icon: ImageVector) {
    Import(R.string.capture_actions_import, Icons.Default.FolderOpen),
    Capture(R.string.capture_actions_sources, Icons.Default.PlayArrow),
    Export(R.string.capture_actions_export, Icons.Default.Download)
}

internal enum class CapturePanelAction(@StringRes val label: Int) {
    ImportBundle(R.string.tls_capture_import_title),
    ImportCellular(R.string.cell_transfer_import),
    MergeCaptures(R.string.capture_actions_merge_captures),
    VpnCapture(R.string.vpn_snapshot_title),
    CellularCapture(R.string.cell_full_title),
    SaveOriginal(R.string.tls_capture_export_original),
    SaveFiltered(R.string.export_filtered_capture),
    ShareFiltered(R.string.share_filtered_capture),
    ExportPcapng(R.string.dsb_export),
    ExportSession(R.string.tls_capture_export_complete),
    ExportPlaintext(R.string.tls_capture_export_plaintext)
}

@Composable
internal fun CaptureActionsMenu(
    hasCapture: Boolean,
    isOpening: Boolean,
    isExporting: Boolean,
    onOpenCapture: () -> Unit,
    onOpenPanel: (CaptureActionPanel) -> Unit,
    onShowCellularRrc: (() -> Unit)? = null,
    onCloseCapture: () -> Unit
) {
    var expanded by remember(hasCapture) { mutableStateOf(false) }
    Box {
        IconButton(onClick = { expanded = true }) {
            Icon(Icons.Default.MoreVert, stringResource(R.string.more_file_actions))
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            CaptureMenuItem(R.string.open_capture, Icons.Default.FolderOpen, enabled = !isOpening) {
                expanded = false
                onOpenCapture()
            }
            CaptureActionPanel.entries.forEach { panel ->
                if (panel != CaptureActionPanel.Export || hasCapture) {
                    val enabled = when (panel) {
                        CaptureActionPanel.Import -> !isOpening
                        CaptureActionPanel.Capture -> true
                        CaptureActionPanel.Export -> !isOpening && !isExporting
                    }
                    CaptureMenuItem(panel.title, panel.icon, enabled) {
                        expanded = false
                        onOpenPanel(panel)
                    }
                }
            }
            if (hasCapture && onShowCellularRrc != null) {
                CaptureMenuItem(R.string.rrc_radio_title, Icons.Default.Stream, enabled = !isOpening) {
                    expanded = false
                    onShowCellularRrc()
                }
            }
            if (hasCapture) {
                HorizontalDivider()
                CaptureMenuItem(R.string.capture_actions_close, Icons.Default.Close) {
                    expanded = false
                    onCloseCapture()
                }
            }
        }
    }
}

@Composable
private fun CaptureMenuItem(
    @StringRes title: Int,
    icon: ImageVector,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    DropdownMenuItem(
        text = { Text(stringResource(title)) },
        leadingIcon = { Icon(icon, contentDescription = null) },
        enabled = enabled,
        onClick = onClick
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun CaptureActionsSheet(
    panel: CaptureActionPanel,
    isOpening: Boolean,
    isExporting: Boolean,
    cellularCaptureAvailable: Boolean,
    vpnCapturing: Boolean,
    onAction: (CapturePanelAction) -> Unit,
    onDismiss: () -> Unit
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 16.dp)) {
            Text(
                stringResource(panel.title),
                Modifier.padding(start = 20.dp, end = 20.dp, bottom = 8.dp).semantics { heading() },
                style = MaterialTheme.typography.titleLarge
            )
            when (panel) {
                CaptureActionPanel.Import -> {
                    CaptureSheetItem(CapturePanelAction.ImportBundle, onAction, enabled = !isOpening)
                    CaptureSheetItem(CapturePanelAction.ImportCellular, onAction, enabled = !isOpening && !isExporting)
                    CaptureSheetItem(CapturePanelAction.MergeCaptures, onAction, enabled = !isOpening && !isExporting)
                }
                CaptureActionPanel.Capture -> {
                    CaptureSheetItem(
                        CapturePanelAction.VpnCapture, onAction,
                        icon = if (vpnCapturing) Icons.Default.Stop else Icons.Default.PlayArrow
                    )
                    if (cellularCaptureAvailable) CaptureSheetItem(CapturePanelAction.CellularCapture, onAction)
                }
                CaptureActionPanel.Export -> {
                    val enabled = !isOpening && !isExporting
                    CaptureSheetItem(CapturePanelAction.SaveOriginal, onAction, enabled,
                        detail = R.string.tls_capture_export_original_hint)
                    CaptureSheetItem(CapturePanelAction.SaveFiltered, onAction, enabled)
                    CaptureSheetItem(CapturePanelAction.ShareFiltered, onAction, enabled)
                    HorizontalDivider(Modifier.padding(horizontal = 20.dp, vertical = 8.dp))
                    Text(
                        stringResource(R.string.capture_actions_advanced_export),
                        Modifier.padding(horizontal = 20.dp).semantics { heading() },
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    CaptureSheetItem(CapturePanelAction.ExportPcapng, onAction, enabled)
                    CaptureSheetItem(CapturePanelAction.ExportSession, onAction, enabled)
                    CaptureSheetItem(CapturePanelAction.ExportPlaintext, onAction, enabled)
                }
            }
        }
    }
}

@Composable
private fun CaptureSheetItem(
    action: CapturePanelAction,
    onAction: (CapturePanelAction) -> Unit,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    @StringRes detail: Int? = null
) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp)
            .clickable(enabled = enabled, role = Role.Button) { onAction(action) }
            .padding(horizontal = 20.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (icon != null) Icon(icon, contentDescription = null)
        Column(Modifier.weight(1f)) {
            Text(
                stringResource(action.label),
                style = MaterialTheme.typography.bodyLarge,
                color = if (enabled) MaterialTheme.colorScheme.onSurface
                else MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f)
            )
            if (detail != null) Text(
                stringResource(detail),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
internal fun CaptureExportProgress(onCancel: () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.job_exporting_capture), Modifier.weight(1f), style = MaterialTheme.typography.labelMedium)
            TextButton(onClick = onCancel) { Text(stringResource(R.string.cancel)) }
        }
        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
    }
}
