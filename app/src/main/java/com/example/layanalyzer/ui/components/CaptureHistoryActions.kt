package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.triStateToggleable
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.model.CaptureHistoryDeleteResult
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.model.formatStorageSize
import kotlinx.coroutines.launch

/** Selections and pending destructive actions are never restored across activity recreation. */
internal class CaptureHistoryActions {
    var selecting by mutableStateOf(false)
        private set
    var selectedPaths by mutableStateOf(emptySet<String>())
    var pendingDelete by mutableStateOf(emptySet<String>())
    var pendingRename by mutableStateOf<String?>(null)
    var deletingCount by mutableIntStateOf(0)
    var lastResult by mutableStateOf<CaptureHistoryDeleteResult?>(null)
    var showFailures by mutableStateOf(false)
    val deleting: Boolean get() = deletingCount > 0

    fun toggleSelectionMode() {
        if (deleting) return
        selecting = !selecting
        selectedPaths = emptySet()
    }

    fun clearSelection() {
        selectedPaths = emptySet()
        pendingDelete = emptySet()
        pendingRename = null
        lastResult = null
        showFailures = false
    }
}

@Composable
internal fun CaptureHistorySelectionButton(actions: CaptureHistoryActions, canSelect: Boolean, beforeToggle: () -> Unit = {}) {
    TextButton(onClick = { beforeToggle(); actions.toggleSelectionMode() },
        enabled = !actions.deleting && (canSelect || actions.selecting),
        modifier = Modifier.testTag("history-selection-mode")) {
        Text(stringResource(if (actions.selecting) R.string.capture_history_selection_done else R.string.capture_history_select))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun CaptureHistoryBatchBar(
    actions: CaptureHistoryActions,
    visiblePaths: Set<String>,
    mergeEligibleCount: Int = 0,
    onMergeSelected: (() -> Unit)? = null
) {
    val selected = actions.selectedPaths.intersect(visiblePaths)
    val all = visiblePaths.isNotEmpty() && selected == visiblePaths
    val enabled = !actions.deleting && visiblePaths.isNotEmpty()
    val label = stringResource(R.string.capture_history_select_all)
    Surface(tonalElevation = 3.dp) {
        FlowRow(Modifier.fillMaxWidth().padding(horizontal = 4.dp), horizontalArrangement = Arrangement.SpaceBetween) {
            val state = when {
                all -> ToggleableState.On
                selected.isNotEmpty() -> ToggleableState.Indeterminate
                else -> ToggleableState.Off
            }
            Row(Modifier.heightIn(min = 48.dp).triStateToggleable(state, enabled = enabled, role = Role.Checkbox) {
                actions.selectedPaths = if (all) emptySet() else visiblePaths
            }.testTag("history-select-all"), verticalAlignment = Alignment.CenterVertically) {
                TriStateCheckbox(state, onClick = null, enabled = enabled, modifier = Modifier.padding(horizontal = 8.dp))
                Text(label, style = MaterialTheme.typography.labelLarge)
            }
            TextButton(onClick = { actions.selectedPaths = visiblePaths - selected }, enabled = enabled) {
                Text(stringResource(R.string.capture_history_invert))
            }
            if (onMergeSelected != null) {
                TextButton(
                    onClick = onMergeSelected,
                    enabled = !actions.deleting && mergeEligibleCount >= 2,
                    modifier = Modifier.testTag("history-merge-selected")
                ) {
                    Text(stringResource(R.string.capture_history_merge_selected, mergeEligibleCount))
                }
            }
            TextButton(onClick = { actions.pendingDelete = selected }, enabled = !actions.deleting && selected.isNotEmpty(),
                modifier = Modifier.testTag("history-delete-selected")) {
                Text(stringResource(R.string.capture_history_delete_selected, selected.size),
                    color = if (selected.isNotEmpty()) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
internal fun CaptureHistoryProgress(actions: CaptureHistoryActions) {
    if (actions.deleting) {
        LinearProgressIndicator(Modifier.fillMaxWidth().testTag("history-deleting"))
        Text(stringResource(R.string.capture_history_deleting, actions.deletingCount),
            style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 8.dp))
    } else actions.lastResult?.let { result ->
        Text(stringResource(R.string.capture_history_deleted, result.deletedPaths.size, result.failures.size),
            style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 8.dp))
    }
}

@Composable
internal fun ManagedCaptureHistoryList(
    captures: List<RecentCapture>,
    cellular: Boolean,
    onOpen: (RecentCapture) -> Unit,
    actions: CaptureHistoryActions,
    onDelete: (suspend (List<RecentCapture>) -> CaptureHistoryDeleteResult)?,
    onRename: (suspend (RecentCapture, String) -> Unit)?,
    modifier: Modifier = Modifier,
    emptyMessage: String? = null,
    listKey: Any? = null
) {
    val scope = rememberCoroutineScope()
    val visiblePaths = remember(captures) { captures.map { it.localPath }.toSet() }
    val selected = actions.selectedPaths.intersect(visiblePaths)
    LaunchedEffect(visiblePaths) {
        actions.selectedPaths = actions.selectedPaths.intersect(visiblePaths)
        if (!visiblePaths.containsAll(actions.pendingDelete)) actions.pendingDelete = emptySet()
        if (actions.pendingRename !in visiblePaths) actions.pendingRename = null
    }
    key(listKey) {
        CaptureHistoryList(captures, cellular, onOpen,
            onDelete = onDelete?.let { { capture -> actions.pendingDelete = setOf(capture.localPath) } },
            modifier = modifier, selectedPaths = if (actions.selecting) selected else null,
            onToggle = { capture ->
                val path = capture.localPath
                val current = actions.selectedPaths.intersect(visiblePaths)
                actions.selectedPaths = if (path in current) current - path else current + path
            }, enabled = !actions.deleting, emptyMessage = emptyMessage,
            onRename = onRename?.let { { capture -> actions.pendingRename = capture.localPath } })
    }

    if (onRename != null) captures.firstOrNull { it.localPath == actions.pendingRename }?.let { capture ->
        CaptureRenameDialog(capture.localPath, capture.displayName, onRename = { onRename(capture, it) },
            onSaved = { actions.pendingRename = null }, onDismiss = { actions.pendingRename = null })
    }

    val pending = actions.pendingDelete
    val targets = if (pending.isNotEmpty() && visiblePaths.containsAll(pending)) {
        captures.filter { it.localPath in pending }
    } else emptyList()
    if (onDelete != null && targets.isNotEmpty()) {
        AlertDialog(onDismissRequest = { actions.pendingDelete = emptySet() },
            title = { Text(stringResource(R.string.delete_capture_title)) },
            text = { Column {
                if (!actions.selecting && targets.size == 1) {
                    Text(stringResource(R.string.delete_capture_message, targets.single().displayName))
                    Text(captureStorageLabel(targets.single()))
                } else Text(stringResource(R.string.capture_history_delete_confirmation, targets.size,
                    targets.sumOf { it.sizeBytes }.formatStorageSize()))
                if (targets.any { it.cellularRaw != null }) Text(stringResource(R.string.cell_session_size_explanation))
                Text(stringResource(R.string.cell_external_copies))
            } },
            confirmButton = { TextButton(onClick = {
                if (actions.deleting || actions.pendingDelete != pending) return@TextButton
                actions.pendingDelete = emptySet()
                actions.deletingCount = targets.size
                actions.lastResult = null
                scope.launch {
                    try {
                        val result = onDelete(targets)
                        actions.lastResult = result
                        actions.selectedPaths = result.failures.map { it.capture.localPath }.toSet()
                        actions.showFailures = result.failures.isNotEmpty()
                    } finally { actions.deletingCount = 0 }
                }
            }, modifier = Modifier.testTag("history-confirm-delete")) {
                Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error)
            } },
            dismissButton = { TextButton(onClick = { actions.pendingDelete = emptySet() }) { Text(stringResource(R.string.cancel)) } })
    }
    if (actions.showFailures) actions.lastResult?.let { result ->
        AlertDialog(onDismissRequest = { actions.showFailures = false },
            title = { Text(stringResource(R.string.capture_history_delete_result)) },
            text = { Column {
                Text(stringResource(R.string.capture_history_deleted, result.deletedPaths.size, result.failures.size))
                result.failures.take(5).forEach { failure ->
                    Text(stringResource(if (failure.inUse) R.string.capture_history_delete_in_use else R.string.capture_history_delete_failed,
                        failure.capture.displayName))
                }
                Text(stringResource(R.string.capture_history_delete_retry))
            } },
            confirmButton = { TextButton(onClick = { actions.showFailures = false }, modifier = Modifier.testTag("history-delete-result-close")) {
                Text(stringResource(R.string.capture_history_selection_done))
            } })
    }
}
