package com.example.layanalyzer.ui.components

import android.text.format.DateUtils
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.data.cellularCaptureStartName
import com.example.layanalyzer.model.*

/** Shared by the home preview, full history browser and cellular history tab. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun CaptureHistoryRow(
    capture: RecentCapture,
    onClick: () -> Unit,
    onDelete: (() -> Unit)? = null,
    selected: Boolean? = null,
    onToggle: () -> Unit = {},
    enabled: Boolean = true,
    onRename: (() -> Unit)? = null
) {
    var menuExpanded by remember(capture.localPath) { mutableStateOf(false) }
    val raw = capture.cellularRaw
    val title = capture.displayName
    val captureTime = raw?.let { cellularCaptureStartName(it.startedAtMillis) }
    val selectionLabel = stringResource(R.string.capture_history_select_record, title)
    Surface(color = MaterialTheme.colorScheme.surface) {
        Column(Modifier.fillMaxWidth().testTag("capture-row:${capture.localPath}")
            .clickable(enabled = enabled && (selected != null || raw != null || capture.cellular == null || capture.frameCount > 0),
                onClick = if (selected != null) onToggle else onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                if (selected != null) {
                    Checkbox(checked = selected, onCheckedChange = { onToggle() }, enabled = enabled,
                        modifier = Modifier.size(48.dp).semantics { contentDescription = selectionLabel }
                            .testTag("capture-select:${capture.localPath}"))
                } else if (!capture.isCellularCapture) {
                    Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                        Icon(Icons.Default.FolderOpen, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(24.dp))
                    }
                }
                Text(title, Modifier.weight(1f).testTag("capture-name:${capture.localPath}"),
                    style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                if (selected == null && (onRename != null || onDelete != null)) Box {
                    IconButton(onClick = { menuExpanded = true }, enabled = enabled,
                        modifier = Modifier.testTag("capture-actions:${capture.localPath}")) {
                        Icon(Icons.Default.MoreVert, stringResource(R.string.more_file_actions))
                    }
                    DropdownMenu(menuExpanded, { menuExpanded = false }) {
                        if (onRename != null) DropdownMenuItem(text = { Text(stringResource(R.string.cell_capture_rename)) },
                            onClick = { menuExpanded = false; onRename() },
                            leadingIcon = { Icon(Icons.Default.Edit, null) })
                        if (onDelete != null) DropdownMenuItem(text = { Text(stringResource(R.string.delete)) },
                            onClick = { menuExpanded = false; onDelete() },
                            leadingIcon = { Icon(Icons.Default.Delete, null) })
                    }
                }
            }
            Column(Modifier.fillMaxWidth().testTag("capture-metadata:${capture.localPath}"),
                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (raw != null) {
                    if (title != captureTime) HistorySupportingText(stringResource(R.string.cell_history_started_at, captureTime.orEmpty()))
                    HistorySupportingText(stringResource(R.string.cell_history_raw_counts, raw.recordCount, capture.frameCount))
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    HistorySupportingText(captureStorageLabel(capture))
                    if (raw != null) HistorySupportingText(stringResource(R.string.cell_raw_data_size, raw.rawSizeBytes.formatStorageSize()))
                    else if (capture.frameCount > 0) HistorySupportingText("${cellularCount(capture.frameCount.toLong())} ${stringResource(R.string.frames_short)}")
                }
                if (raw == null) HistorySupportingText(DateUtils.getRelativeTimeSpanString(capture.openedAtMillis).toString())
                if (capture.hasSavedWorkspace) HistorySupportingText(stringResource(R.string.workspace_saved))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    capture.historyStatuses().forEach { status -> CellularHistoryStatusLine(status, raw?.undecodedRecords ?: 0) }
                }
            }
        }
    }
}

@Composable
private fun HistorySupportingText(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}
