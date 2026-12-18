package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.model.CaptureHistoryDeleteResult
import com.example.layanalyzer.model.isCellularCapture
import com.example.layanalyzer.model.formatStorageSize

private const val HOME_HISTORY_LIMIT = 10

@Composable
internal fun CaptureHistorySection(
    captures: List<RecentCapture>,
    onOpen: (RecentCapture) -> Unit,
    onRename: suspend (RecentCapture, String) -> Unit,
    onDeleteCaptures: suspend (List<RecentCapture>) -> CaptureHistoryDeleteResult,
    modifier: Modifier = Modifier,
    onOpenRrcRadio: ((RecentCapture) -> Unit)? = null,
    onMergeCaptures: ((List<RecentCapture>) -> Unit)? = null
) {
    var cellular by rememberSaveable { mutableStateOf(captures.firstOrNull()?.isCellularCapture == true) }
    var showAll by rememberSaveable { mutableStateOf(false) }
    var rawCaptureId by rememberSaveable { mutableStateOf<String?>(null) }
    val actions = remember(cellular) { CaptureHistoryActions() }
    val history = remember(captures, cellular) {
        captures.filter { it.isCellularCapture == cellular }.sortedByDescending { it.openedAtMillis }
    }
    val preview = remember(history) { history.take(HOME_HISTORY_LIMIT) }
    val open: (RecentCapture) -> Unit = { capture ->
        val raw = capture.cellularRaw
        if (raw != null) rawCaptureId = raw.captureId
        else { showAll = false; onOpen(capture) }
    }
    Column(modifier) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.continue_analysis), style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.weight(1f))
            if (!showAll) CaptureHistorySelectionButton(actions, preview.isNotEmpty())
            TextButton(onClick = {
                if (actions.selecting) actions.toggleSelectionMode()
                showAll = true
            }, enabled = !actions.deleting) { Text(stringResource(R.string.capture_history_view_all)) }
        }
        CaptureHistoryTabs(cellular, onSelect = { cellular = it }, enabled = !actions.deleting)
        if (actions.selecting) {
            val selectedMergeable = preview.filter {
                it.localPath in actions.selectedPaths && it.cellularRaw == null
            }
            CaptureHistoryBatchBar(
                actions = actions,
                visiblePaths = preview.map { it.localPath }.toSet(),
                mergeEligibleCount = selectedMergeable.size,
                onMergeSelected = onMergeCaptures?.let { onMerge ->
                    {
                        actions.toggleSelectionMode()
                        onMerge(selectedMergeable)
                    }
                }
            )
        } else Text(stringResource(R.string.capture_history_recent_limit, HOME_HISTORY_LIMIT),
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(vertical = 8.dp))
        CaptureHistoryProgress(actions)
        ManagedCaptureHistoryList(preview, cellular, open, actions, onDeleteCaptures, onRename,
            Modifier.weight(1f).testTag("recent-capture-list"), listKey = cellular)
    }
    if (showAll) CaptureHistoryBrowser(
        captures = history,
        cellular = cellular,
        onSelectTab = { cellular = it },
        onOpen = open,
        onDelete = onDeleteCaptures,
        onDismiss = { showAll = false },
        onRename = onRename,
        onMergeCaptures = onMergeCaptures?.let { onMerge ->
            { selected ->
                showAll = false
                onMerge(selected)
            }
        }
    )
    rawCaptureId?.let { id ->
        CellularRawRecordsDialog(
            captureId = id,
            onOpen = { capture ->
                rawCaptureId = null; showAll = false; onOpen(capture)
            },
            onOpenRrcRadio = onOpenRrcRadio?.let { handler ->
                { capture -> rawCaptureId = null; showAll = false; handler(capture) }
            }
        ) { rawCaptureId = null }
    }
}

@Composable
internal fun CaptureHistoryTabs(cellular: Boolean, onSelect: (Boolean) -> Unit, enabled: Boolean = true) {
    TabRow(selectedTabIndex = if (cellular) 1 else 0) {
        Tab(selected = !cellular, enabled = enabled, onClick = { onSelect(false) }, text = { Text(stringResource(R.string.capture_history_pcap)) })
        Tab(selected = cellular, enabled = enabled, onClick = { onSelect(true) }, text = { Text(stringResource(R.string.capture_history_cellular)) })
    }
}

@Composable
internal fun CaptureHistoryList(
    captures: List<RecentCapture>,
    cellular: Boolean,
    onOpen: (RecentCapture) -> Unit,
    onDelete: ((RecentCapture) -> Unit)?,
    modifier: Modifier = Modifier,
    selectedPaths: Set<String>? = null,
    onToggle: (RecentCapture) -> Unit = {},
    enabled: Boolean = true,
    emptyMessage: String? = null,
    onRename: ((RecentCapture) -> Unit)? = null
) {
    LazyColumn(modifier.fillMaxWidth()) {
        if (captures.isEmpty()) item {
            Text(emptyMessage ?: stringResource(if (cellular) R.string.cell_capture_history_empty else R.string.capture_history_pcap_empty),
                modifier = Modifier.padding(vertical = 16.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        items(captures, key = { it.localPath }) { capture ->
            CaptureHistoryRow(capture, onClick = { onOpen(capture) }, onDelete = onDelete?.let { { it(capture) } },
                selected = selectedPaths?.contains(capture.localPath), onToggle = { onToggle(capture) }, enabled = enabled,
                onRename = onRename?.let { { it(capture) } })
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, thickness = 0.5.dp)
        }
    }
}

@Composable
internal fun captureStorageLabel(capture: RecentCapture): String = if (capture.cellularRaw != null)
    stringResource(R.string.cell_session_storage_size, capture.sizeBytes.formatStorageSize())
else capture.sizeBytes.formatStorageSize()
