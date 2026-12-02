package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.cellular.CellularSubscriptionRateClass
import com.example.layanalyzer.capture.cellular.CellularSubscriptionRequest

/** Display and confirm the same immutable request, including automatically added dependencies. */
@Composable
@OptIn(ExperimentalLayoutApi::class)
internal fun CellularCaptureConfirmationDialog(
    request: CellularSubscriptionRequest,
    canConfirm: Boolean,
    sourcesAvailable: Boolean = true,
    onDismiss: () -> Unit,
    onConfirm: (CellularSubscriptionRequest) -> Unit
) {
    var expanded by rememberSaveable(request.subscriptionIds) { mutableStateOf(false) }
    // Keep saved scroll state in the caller's registry, outside the Dialog's composition.
    val listState = rememberLazyListState()
    val groups = remember(request) {
        request.subscriptions.groupBy { source ->
            when (source.rat) {
                "gsm", "gprs" -> "GSM/GPRS"
                "cdma", "evdo" -> "CDMA/EV-DO"
                else -> source.rat.uppercase(java.util.Locale.ROOT)
            }
        }.toSortedMap()
    }
    val dependencies = remember(request) { request.dependencySubscriptions.mapTo(hashSetOf()) { it.subscriptionId } }
    val highVolume = remember(request) { request.subscriptions.count { it.rateClass == CellularSubscriptionRateClass.HighVolume } }
    val expansionState = stringResource(if (expanded) R.string.cell_confirm_expanded else R.string.cell_confirm_collapsed)

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.cell_full_confirm_title)) },
        text = {
            Column {
                LazyColumn(Modifier.fillMaxWidth().weight(1f, fill = false).testTag("cell_confirm_content"),
                    state = listState,
                    verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    item(key = "scope") {
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(stringResource(R.string.cell_confirm_source_count, request.subscriptions.size),
                                Modifier.testTag("cell_confirm_count"), style = MaterialTheme.typography.titleMedium)
                            Text(stringResource(R.string.cell_confirm_selection_counts,
                                request.selectedSubscriptions.size, dependencies.size), style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    item(key = "rats") {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(stringResource(R.string.cell_confirm_rat_scope), style = MaterialTheme.typography.labelLarge)
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                groups.forEach { (rat, sources) ->
                                    Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.small) {
                                        Text(stringResource(R.string.cell_confirm_rat_count, rat, sources.size),
                                            Modifier.padding(horizontal = 8.dp, vertical = 4.dp), style = MaterialTheme.typography.labelMedium)
                                    }
                                }
                            }
                        }
                    }
                    item(key = "notice") {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(stringResource(R.string.cell_confirm_notice), style = MaterialTheme.typography.titleSmall)
                            Text(stringResource(R.string.cell_full_consent), Modifier.testTag("cell_confirm_notice"),
                                style = MaterialTheme.typography.bodySmall)
                            if (highVolume > 0) Text(stringResource(R.string.cell_confirm_high_volume_count, highVolume),
                                Modifier.testTag("cell_confirm_high_volume"), style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    if (!sourcesAvailable) item(key = "unavailable") {
                        Text(stringResource(R.string.cell_confirm_sources_changed), color = MaterialTheme.colorScheme.error)
                    }
                    if (expanded) groups.forEach { (rat, sources) ->
                        item(key = "rat:$rat") {
                            Text(stringResource(R.string.cell_confirm_rat_count, rat, sources.size),
                                Modifier.semantics { heading() }, style = MaterialTheme.typography.titleSmall)
                        }
                        items(sources, key = { "source:${it.subscriptionId}" }) { source ->
                            Column(Modifier.fillMaxWidth().testTag("cell_confirm_source_${source.subscriptionId}"),
                                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(source.name, style = MaterialTheme.typography.bodyMedium)
                                if (source.subscriptionId in dependencies) {
                                    Text(stringResource(R.string.cell_confirm_auto_dependency),
                                        style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                                }
                                if (source.rateClass == CellularSubscriptionRateClass.HighVolume) {
                                    Text(stringResource(R.string.cell_subscription_high_volume), style = MaterialTheme.typography.labelMedium)
                                }
                                HorizontalDivider(Modifier.padding(top = 4.dp))
                            }
                        }
                    }
                }
                TextButton(onClick = { expanded = !expanded },
                    modifier = Modifier.fillMaxWidth().testTag("cell_confirm_expand")
                        .semantics { stateDescription = expansionState }) {
                    Text(stringResource(if (expanded) R.string.cell_confirm_hide_sources else R.string.cell_confirm_show_sources,
                        request.subscriptions.size), Modifier.weight(1f))
                    Icon(if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, contentDescription = null)
                }
            }
        },
        confirmButton = {
            TextButton(enabled = canConfirm && sourcesAvailable && request.subscriptions.isNotEmpty(),
                modifier = Modifier.testTag("cell_confirm_start"), onClick = { onConfirm(request) }) {
                Text(stringResource(R.string.cell_full_agree))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.testTag("cell_confirm_cancel")) {
                Text(stringResource(R.string.cancel))
            }
        }
    )
}
