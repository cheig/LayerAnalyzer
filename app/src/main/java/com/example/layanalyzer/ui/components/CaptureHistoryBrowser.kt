package com.example.layanalyzer.ui.components

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.layanalyzer.R
import com.example.layanalyzer.model.*
import java.time.ZonedDateTime

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
internal fun CaptureHistoryBrowser(
    captures: List<RecentCapture>,
    cellular: Boolean,
    onSelectTab: (Boolean) -> Unit,
    onOpen: (RecentCapture) -> Unit,
    onDelete: suspend (List<RecentCapture>) -> CaptureHistoryDeleteResult,
    onDismiss: () -> Unit,
    now: () -> ZonedDateTime = ZonedDateTime::now,
    onRename: (suspend (RecentCapture, String) -> Unit)? = null,
    onMergeCaptures: ((List<RecentCapture>) -> Unit)? = null
) {
    var query by rememberSaveable { mutableStateOf("") }
    var period by rememberSaveable { mutableStateOf(CaptureHistoryPeriod.All) }
    var sort by rememberSaveable { mutableStateOf(CaptureHistorySort.Time) }
    var ascending by rememberSaveable { mutableStateOf(false) }
    val actions = remember { CaptureHistoryActions() }
    val deleting = actions.deleting
    val since = rememberCaptureHistorySince(period, now)
    val visible = remember(captures, query, since, sort, ascending) {
        filterCaptureHistory(captures, query, sort, ascending, since)
    }
    val visiblePaths = remember(visible) { visible.map { it.localPath }.toSet() }
    val dismiss = {
        if (!deleting) {
            if (actions.selecting) actions.toggleSelectionMode() else onDismiss()
        }
    }

    Dialog(onDismissRequest = dismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        val focusManager = LocalFocusManager.current
        Surface(Modifier.fillMaxSize()) {
            Scaffold(
                topBar = {
                    TopAppBar(title = { Text(stringResource(R.string.capture_history_title)) },
                        navigationIcon = {
                            IconButton(onClick = dismiss, enabled = !deleting) {
                                Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back))
                            }
                        }, actions = {
                            CaptureHistorySelectionButton(actions, visible.isNotEmpty()) { focusManager.clearFocus() }
                        })
                },
                bottomBar = {
                    if (actions.selecting) Box(Modifier.navigationBarsPadding()) {
                        val selectedMergeable = visible.filter {
                            it.localPath in actions.selectedPaths && it.cellularRaw == null
                        }
                        CaptureHistoryBatchBar(
                            actions = actions,
                            visiblePaths = visiblePaths,
                            mergeEligibleCount = selectedMergeable.size,
                            onMergeSelected = onMergeCaptures?.let { onMerge ->
                                {
                                    actions.toggleSelectionMode()
                                    onMerge(selectedMergeable)
                                }
                            }
                        )
                    }
                }
            ) { padding ->
                Column(Modifier.fillMaxSize().padding(padding).padding(horizontal = 16.dp)) {
                    CaptureHistoryTabs(cellular, onSelect = {
                        if (it != cellular) { actions.clearSelection(); onSelectTab(it) }
                    }, enabled = !deleting)
                    OutlinedTextField(query, onValueChange = { query = it; actions.clearSelection() },
                        label = { Text(stringResource(R.string.capture_history_search)) }, singleLine = true, enabled = !deleting,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                        keyboardActions = KeyboardActions(onSearch = { focusManager.clearFocus() }),
                        leadingIcon = { Icon(Icons.Default.Search, null) }, trailingIcon = {
                            if (query.isNotEmpty()) IconButton(onClick = { query = ""; actions.clearSelection() }, enabled = !deleting) {
                                Icon(Icons.Default.Close, stringResource(R.string.capture_history_clear_search))
                            }
                        }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp).testTag("history-search"))
                    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        HistoryOptionMenu(stringResource(period.label()), "history-period", !deleting,
                            CaptureHistoryPeriod.entries, { stringResource(it.label()) }) {
                            period = it; actions.clearSelection()
                        }
                        // Wrap as a group, giving the label only the width left after the direction button.
                        Row(Modifier.width(IntrinsicSize.Max), verticalAlignment = Alignment.CenterVertically) {
                            HistoryOptionMenu(stringResource(R.string.capture_history_sort_by, stringResource(sort.label())), "history-sort", !deleting,
                                CaptureHistorySort.entries, { stringResource(it.label()) }, modifier = Modifier.weight(1f)) {
                                sort = it; ascending = it == CaptureHistorySort.Name
                            }
                            IconButton(onClick = { ascending = !ascending }, enabled = !deleting,
                                modifier = Modifier.size(48.dp).testTag("history-sort-direction")) {
                                Icon(if (ascending) Icons.Default.ArrowUpward else Icons.Default.ArrowDownward,
                                    stringResource(if (ascending) R.string.capture_history_ascending else R.string.capture_history_descending))
                            }
                        }
                    }
                    Text(if (actions.selecting) stringResource(R.string.capture_history_selection_count, visible.size, captures.size,
                        actions.selectedPaths.intersect(visiblePaths).size)
                        else stringResource(R.string.capture_history_filtered_count, visible.size, captures.size),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(bottom = 8.dp))
                    CaptureHistoryProgress(actions)
                    ManagedCaptureHistoryList(visible, cellular, onOpen, actions, onDelete, onRename,
                        modifier = Modifier.weight(1f).testTag("all-capture-list"),
                        emptyMessage = if (query.isNotBlank() || period != CaptureHistoryPeriod.All)
                            stringResource(R.string.capture_history_no_matches) else null,
                        listKey = listOf(cellular, query, period, sort, ascending))
                }
            }
        }
    }
}

@Composable
private fun rememberCaptureHistorySince(period: CaptureHistoryPeriod, now: () -> ZonedDateTime): Long {
    if (period == CaptureHistoryPeriod.All) return Long.MIN_VALUE
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val currentTime by rememberUpdatedState(now)
    var since by remember(period) { mutableLongStateOf(captureHistorySince(period, now())) }
    DisposableEffect(context, lifecycle, period) {
        fun refresh() { since = captureHistorySince(period, currentTime()) }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) = refresh()
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_TIME_TICK)
            addAction(Intent.ACTION_TIME_CHANGED)
            addAction(Intent.ACTION_DATE_CHANGED)
            addAction(Intent.ACTION_TIMEZONE_CHANGED)
        }
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) refresh()
        }
        ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            context.unregisterReceiver(receiver)
        }
    }
    return since
}

@Composable
private fun <T> HistoryOptionMenu(
    title: String,
    tag: String,
    enabled: Boolean,
    options: List<T>,
    label: @Composable (T) -> String,
    modifier: Modifier = Modifier,
    onSelect: (T) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    Box(modifier) {
        TextButton(onClick = { expanded = true }, enabled = enabled, modifier = Modifier.testTag(tag)) {
            Text(title)
            Icon(Icons.Default.ArrowDropDown, null)
        }
        DropdownMenu(expanded, { expanded = false }) {
            options.forEach { option ->
                DropdownMenuItem(text = { Text(label(option)) }, onClick = { expanded = false; onSelect(option) })
            }
        }
    }
}

private fun CaptureHistorySort.label() = when (this) {
    CaptureHistorySort.Time -> R.string.capture_history_sort_time
    CaptureHistorySort.Name -> R.string.capture_history_sort_name
    CaptureHistorySort.Size -> R.string.capture_history_sort_size
    CaptureHistorySort.RecordCount -> R.string.capture_history_sort_records
}

private fun CaptureHistoryPeriod.label() = when (this) {
    CaptureHistoryPeriod.All -> R.string.capture_history_period_all
    CaptureHistoryPeriod.Today -> R.string.capture_history_period_today
    CaptureHistoryPeriod.Week -> R.string.capture_history_period_week
    CaptureHistoryPeriod.Month -> R.string.capture_history_period_month
}
