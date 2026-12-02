package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.cellular.*
import java.util.Locale

@Composable
internal fun CellularSubscriptionTree(
    selectedIds: Set<String>,
    availableIds: Set<Int>,
    search: String,
    selectedOnly: Boolean,
    editable: Boolean,
    onSelection: (CellularSubscriptionSelection) -> Unit
) {
    val catalog = CellularSubscriptionCatalog.bundled
    val query = search.trim().lowercase(Locale.ROOT)
    val groups = remember(catalog) {
        catalog.sources.groupBy { source ->
            when (source.rat) {
                "gsm", "gprs" -> "GSM/GPRS"
                "cdma", "evdo" -> "CDMA/EV-DO"
                else -> source.rat.uppercase(Locale.ROOT)
            }
        }.toSortedMap()
    }
    // Search initially opens matching branches; explicit collapse still works while searching.
    var expandedRats by rememberSaveable(query, selectedOnly) {
        mutableStateOf(if (query.isNotEmpty()) groups.keys.toList() else emptyList())
    }
    var expandedLayers by rememberSaveable(query, selectedOnly) {
        mutableStateOf(if (query.isNotEmpty()) groups.flatMap { (rat, sources) ->
            sources.map { "$rat:${it.layer}" }.distinct()
        } else emptyList())
    }
    // Keep detail expansion tied to source identity across filtering and parent collapse.
    var expandedSources by rememberSaveable { mutableStateOf(emptyList<String>()) }
    if (query.isNotEmpty() || selectedOnly) {
        Text(stringResource(R.string.cell_tree_filtered_scope), style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    groups.forEach { (rat, ratSources) ->
        val visible = ratSources.filter { source ->
            (!selectedOnly || source.subscriptionId in selectedIds) && (query.isEmpty() ||
                source.name.contains(query, ignoreCase = true) || source.subscriptionId.contains(query) ||
                source.code.toString(16).padStart(4, '0').contains(query.removePrefix("0x")))
        }
        if (visible.isEmpty()) return@forEach
        key(rat) {
            val ratExpanded = rat in expandedRats
            CellularSourceGroup(rat, "rat_$rat", visible, selectedIds, availableIds, editable, ratExpanded,
                onExpand = { expandedRats = expandedRats.toggled(rat) }, onSelection = onSelection)
            if (ratExpanded) visible.groupBy { it.layer }.toSortedMap().forEach { (layer, sources) ->
                val layerKey = "$rat:$layer"
                key(layerKey) {
                    val layerExpanded = layerKey in expandedLayers
                    CellularSourceGroup(layer.uppercase(Locale.ROOT), "layer_$layerKey", sources,
                        selectedIds, availableIds, editable, layerExpanded,
                        onExpand = { expandedLayers = expandedLayers.toggled(layerKey) }, onSelection = onSelection,
                        modifier = Modifier.padding(start = 12.dp))
                    if (layerExpanded) sources.forEach { source ->
                        key(source.subscriptionId) {
                            CellularSourceLeaf(source, source.subscriptionId in selectedIds,
                                source.requestable && source.numericSourceId in availableIds, editable,
                                expanded = source.subscriptionId in expandedSources,
                                onExpand = { expandedSources = expandedSources.toggled(source.subscriptionId) },
                                onChecked = { checked ->
                                    val next = selectedIds.toMutableSet().apply {
                                        if (checked) add(source.subscriptionId) else remove(source.subscriptionId)
                                    }
                                    CellularSubscriptionSelection.fromIds(next)?.let(onSelection)
                                })
                        }
                    }
                }
            }
        }
    }
}

private fun List<String>.toggled(value: String) = if (value in this) this - value else this + value

@Composable
private fun CellularSourceGroup(
    name: String,
    tag: String,
    sources: List<CellularSubscriptionDefinition>,
    selectedIds: Set<String>,
    availableIds: Set<Int>,
    editable: Boolean,
    expanded: Boolean,
    onExpand: () -> Unit,
    onSelection: (CellularSubscriptionSelection) -> Unit,
    modifier: Modifier = Modifier
) {
    val available = sources.filter { it.requestable && it.numericSourceId in availableIds }
    val selectedCount = available.count { it.subscriptionId in selectedIds }
    val unavailableCount = sources.size - available.size
    val unavailableSelected = sources.count { it.subscriptionId in selectedIds } - selectedCount
    val state = when {
        selectedCount == 0 -> ToggleableState.Off
        selectedCount == available.size -> ToggleableState.On
        else -> ToggleableState.Indeterminate
    }
    val selectionLabel = stringResource(R.string.cell_tree_select_group, name)
    Row(modifier.fillMaxWidth().heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
        TriStateCheckbox(state, enabled = editable && available.isNotEmpty(),
            modifier = Modifier.testTag("cell_subscription_select_$tag").semantics { contentDescription = selectionLabel },
            onClick = {
                val next = selectedIds.toMutableSet()
                val ids = available.map { it.subscriptionId }.toSet()
                if (state == ToggleableState.On) next.removeAll(ids) else next.addAll(ids)
                CellularSubscriptionSelection.fromIds(next)?.let(onSelection)
            })
        Column(Modifier.weight(1f).padding(vertical = 6.dp)) {
            Text(name, Modifier.testTag("cell_subscription_$tag").semantics { heading() },
                style = if (tag.startsWith("rat_")) MaterialTheme.typography.titleSmall else MaterialTheme.typography.labelLarge)
            Text(stringResource(R.string.cell_tree_group_counts, selectedCount, available.size),
                Modifier.testTag("cell_subscription_counts_$tag"), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (unavailableCount > 0) Text(
                if (unavailableSelected > 0) stringResource(R.string.cell_tree_unavailable_selected, unavailableCount, unavailableSelected)
                else stringResource(R.string.cell_tree_unavailable_count, unavailableCount),
                Modifier.testTag("cell_subscription_unavailable_$tag"), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        CellularTreeExpandButton(name, expanded, onExpand, "cell_subscription_expand_$tag")
    }
}

@Composable
@OptIn(ExperimentalLayoutApi::class)
private fun CellularSourceLeaf(
    source: CellularSubscriptionDefinition,
    selected: Boolean,
    available: Boolean,
    editable: Boolean,
    expanded: Boolean,
    onExpand: () -> Unit,
    onChecked: (Boolean) -> Unit
) {
    Column(Modifier.fillMaxWidth().padding(start = 24.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            // The expansion button is a sibling of the selection target, never inside it.
            Row(Modifier.weight(1f).heightIn(min = 56.dp).testTag("cell_subscription_${source.subscriptionId}")
                .toggleable(selected, enabled = editable && available, role = Role.Checkbox, onValueChange = onChecked),
                verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                    Checkbox(selected, onCheckedChange = null, enabled = editable && available)
                }
                Column(Modifier.weight(1f).padding(vertical = 6.dp)) {
                    Text(source.name, Modifier.testTag("cell_subscription_name_${source.subscriptionId}"),
                        style = MaterialTheme.typography.bodyMedium)
                    val capability = stringResource(if (source.parserState == "implemented")
                        R.string.cell_tree_decodable else R.string.cell_tree_raw_only)
                    val highVolume = stringResource(R.string.cell_tree_high_volume)
                    val unavailable = stringResource(R.string.cell_tree_unavailable)
                    val summary = buildList {
                        add("0x%04X".format(Locale.ROOT, source.code))
                        add(if (available) capability else unavailable)
                        if (source.rateClass == CellularSubscriptionRateClass.HighVolume) add(highVolume)
                    }
                    FlowRow(Modifier.testTag("cell_subscription_summary_${source.subscriptionId}"),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        summary.forEach { hint ->
                            Text(hint, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
            CellularTreeExpandButton(source.name, expanded, onExpand, "cell_subscription_expand_${source.subscriptionId}")
        }
        if (expanded) Surface(Modifier.fillMaxWidth().padding(start = 48.dp, bottom = 8.dp)
            .testTag("cell_subscription_details_${source.subscriptionId}"),
            color = MaterialTheme.colorScheme.surfaceContainer, shape = MaterialTheme.shapes.small) {
            Column(Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(R.string.cell_tree_source_id, source.subscriptionId), style = MaterialTheme.typography.bodySmall)
                Text(stringResource(R.string.cell_tree_content_kinds, source.contentKinds.joinToString()),
                    style = MaterialTheme.typography.bodySmall)
                if (source.parserState != "implemented" && source.requestable) {
                    Text(stringResource(R.string.cell_subscription_raw_only), style = MaterialTheme.typography.bodySmall)
                }
                if (source.rateClass == CellularSubscriptionRateClass.HighVolume) {
                    Text(stringResource(R.string.cell_subscription_high_volume), style = MaterialTheme.typography.bodySmall)
                }
                if (!available) Text(stringResource(R.string.cell_full_item_unavailable), style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun CellularTreeExpandButton(name: String, expanded: Boolean, onClick: () -> Unit, tag: String) {
    val description = stringResource(if (expanded) R.string.cell_tree_collapse else R.string.cell_tree_expand, name)
    val state = stringResource(if (expanded) R.string.cell_confirm_expanded else R.string.cell_confirm_collapsed)
    IconButton(onClick = onClick, modifier = Modifier.size(48.dp).testTag(tag).semantics { stateDescription = state }) {
        Icon(if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, contentDescription = description)
    }
}
