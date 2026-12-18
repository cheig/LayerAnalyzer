// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ui.components

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.data.CaptureMergeInspection
import com.example.layanalyzer.data.CaptureMergeResult
import com.example.layanalyzer.data.MergeOrderMode
import com.example.layanalyzer.data.MergeOutputFormat
import com.example.layanalyzer.data.MergeSourceItem
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.model.formatStorageSize

internal data class CaptureMergeUiState(
    val isOpen: Boolean = false,
    val sources: List<MergeSourceItem> = emptyList(),
    val inspecting: Boolean = false,
    val inspection: CaptureMergeInspection? = null,
    val orderMode: MergeOrderMode = MergeOrderMode.Chronological,
    val requestedFormat: MergeOutputFormat? = null,
    val includeTlsSecrets: Boolean = false,
    val outputName: String = "merged-capture",
    val merging: Boolean = false,
    val packetsMerged: Int = 0,
    val totalFiles: Int = 0,
    val result: CaptureMergeResult? = null,
    val error: String? = null
)

@Composable
internal fun CaptureMergeDialog(
    state: CaptureMergeUiState,
    onAddUris: (List<Uri>) -> Unit,
    onMoveUp: (Int) -> Unit,
    onMoveDown: (Int) -> Unit,
    onRemoveSource: (Int) -> Unit,
    onOrderModeChange: (MergeOrderMode) -> Unit,
    onFormatChange: (MergeOutputFormat) -> Unit,
    onIncludeSecretsChange: (Boolean) -> Unit,
    onOutputNameChange: (String) -> Unit,
    onStartMerge: () -> Unit,
    onCancelMerge: () -> Unit,
    onOpenMerged: (RecentCapture) -> Unit,
    onDismiss: () -> Unit
) {
    var showSecretConfirmation by remember { mutableStateOf(false) }
    val multiFilePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNotEmpty()) onAddUris(uris)
    }

    val mixedEncaps = state.inspection?.mixedEncapsulations == true
    val effectiveFormat = if (mixedEncaps) {
        MergeOutputFormat.PcapNg
    } else {
        state.requestedFormat ?: if (state.inspection?.recommendedExtension == "pcap") {
            MergeOutputFormat.Pcap
        } else {
            MergeOutputFormat.PcapNg
        }
    }
    val canStart = !state.merging &&
        !state.inspecting &&
        state.sources.size >= 2 &&
        state.inspection?.valid == true

    AlertDialog(
        onDismissRequest = { if (!state.merging) onDismiss() },
        title = { Text(stringResource(R.string.capture_merge_title)) },
        confirmButton = {
            val doneResult = state.result
            if (doneResult?.success == true && doneResult.recentCapture != null) {
                Button(onClick = { onOpenMerged(doneResult.recentCapture) }) {
                    Text(stringResource(R.string.capture_merge_open_result))
                }
            } else {
                Button(
                    onClick = onStartMerge,
                    enabled = canStart
                ) {
                    Text(stringResource(R.string.capture_merge_start))
                }
            }
        },
        dismissButton = {
            if (state.merging) {
                TextButton(onClick = onCancelMerge) {
                    Text(stringResource(R.string.cancel))
                }
            } else {
                TextButton(onClick = onDismiss) {
                    Text(stringResource(if (state.result?.success == true) R.string.close else R.string.cancel))
                }
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = stringResource(R.string.capture_merge_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = stringResource(R.string.capture_merge_sources_count, state.sources.size),
                        style = MaterialTheme.typography.labelLarge
                    )
                    OutlinedButton(
                        onClick = { multiFilePicker.launch(arrayOf("*/*")) },
                        enabled = !state.merging
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null)
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.capture_merge_add_files))
                    }
                }

                if (state.sources.isEmpty()) {
                    Text(
                        text = stringResource(R.string.capture_merge_empty_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        state.sources.forEachIndexed { index, item ->
                            Surface(
                                tonalElevation = 1.dp,
                                shape = MaterialTheme.shapes.small
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 8.dp, vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            text = "${index + 1}. ${item.displayName}",
                                            style = MaterialTheme.typography.bodyMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        if (item.sizeBytes > 0) {
                                            Text(
                                                text = item.sizeBytes.formatStorageSize(),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                    IconButton(
                                        onClick = { onMoveUp(index) },
                                        enabled = !state.merging && index > 0
                                    ) {
                                        Icon(
                                            Icons.Default.ArrowUpward,
                                            contentDescription = stringResource(R.string.capture_merge_move_up)
                                        )
                                    }
                                    IconButton(
                                        onClick = { onMoveDown(index) },
                                        enabled = !state.merging && index < state.sources.lastIndex
                                    ) {
                                        Icon(
                                            Icons.Default.ArrowDownward,
                                            contentDescription = stringResource(R.string.capture_merge_move_down)
                                        )
                                    }
                                    IconButton(
                                        onClick = { onRemoveSource(index) },
                                        enabled = !state.merging
                                    ) {
                                        Icon(
                                            Icons.Default.Close,
                                            contentDescription = stringResource(R.string.capture_merge_remove)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                if (state.inspecting) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    Text(
                        text = stringResource(R.string.capture_merge_inspecting),
                        style = MaterialTheme.typography.bodySmall
                    )
                }

                state.inspection?.let { insp ->
                    if (!insp.valid) {
                        Text(
                            text = insp.error.ifBlank { stringResource(R.string.capture_merge_invalid_inputs) },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    } else {
                        if (insp.mixedEncapsulations) {
                            Surface(
                                color = MaterialTheme.colorScheme.secondaryContainer,
                                shape = MaterialTheme.shapes.small
                            ) {
                                Text(
                                    text = stringResource(R.string.capture_merge_mixed_encap_notice),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                                    modifier = Modifier.padding(8.dp)
                                )
                            }
                        }
                        if (insp.encapsulations.isNotEmpty()) {
                            Text(
                                text = stringResource(
                                    R.string.capture_merge_encapsulations,
                                    insp.encapsulations.joinToString(", ")
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (insp.hasSecrets) {
                            Text(
                                text = stringResource(R.string.capture_merge_secrets_detected),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                }

                OutlinedTextField(
                    value = state.outputName,
                    onValueChange = onOutputNameChange,
                    label = { Text(stringResource(R.string.capture_merge_output_name)) },
                    singleLine = true,
                    enabled = !state.merging,
                    modifier = Modifier.fillMaxWidth()
                )

                Text(
                    text = stringResource(R.string.capture_merge_mode_label),
                    style = MaterialTheme.typography.labelLarge
                )
                MergeRadioRow(
                    selected = state.orderMode == MergeOrderMode.Chronological,
                    enabled = !state.merging,
                    label = stringResource(R.string.capture_merge_mode_chronological),
                    onClick = { onOrderModeChange(MergeOrderMode.Chronological) }
                )
                MergeRadioRow(
                    selected = state.orderMode == MergeOrderMode.Append,
                    enabled = !state.merging,
                    label = stringResource(R.string.capture_merge_mode_append),
                    onClick = { onOrderModeChange(MergeOrderMode.Append) }
                )

                Text(
                    text = stringResource(R.string.capture_merge_format_label),
                    style = MaterialTheme.typography.labelLarge
                )
                MergeRadioRow(
                    selected = effectiveFormat == MergeOutputFormat.PcapNg,
                    enabled = !state.merging,
                    label = stringResource(R.string.capture_merge_format_pcapng),
                    onClick = { onFormatChange(MergeOutputFormat.PcapNg) }
                )
                MergeRadioRow(
                    selected = effectiveFormat == MergeOutputFormat.Pcap,
                    enabled = !state.merging && !mixedEncaps,
                    label = stringResource(R.string.capture_merge_format_pcap),
                    onClick = { onFormatChange(MergeOutputFormat.Pcap) }
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = stringResource(R.string.capture_merge_include_secrets),
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Text(
                            text = stringResource(R.string.capture_merge_include_secrets_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = state.includeTlsSecrets,
                        enabled = !state.merging,
                        onCheckedChange = { checked ->
                            if (checked) {
                                showSecretConfirmation = true
                            } else {
                                onIncludeSecretsChange(false)
                            }
                        }
                    )
                }

                if (state.merging) {
                    Spacer(Modifier.height(4.dp))
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    Text(
                        text = stringResource(
                            R.string.capture_merge_progress,
                            state.packetsMerged,
                            state.sources.size
                        ),
                        style = MaterialTheme.typography.bodySmall
                    )
                }

                state.error?.takeIf { it.isNotBlank() }?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }

                state.result?.takeIf { it.success }?.let { res ->
                    Surface(
                        color = MaterialTheme.colorScheme.primaryContainer,
                        shape = MaterialTheme.shapes.small
                    ) {
                        Column(Modifier.fillMaxWidth().padding(8.dp)) {
                            Text(
                                text = stringResource(
                                    R.string.capture_merge_done,
                                    res.displayName,
                                    res.packetCount,
                                    res.format.uppercase()
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer
                            )
                            Text(
                                text = stringResource(
                                    if (res.strippedSecrets) {
                                        R.string.capture_merge_secrets_stripped
                                    } else if (state.includeTlsSecrets) {
                                        R.string.capture_merge_secrets_retained
                                    } else {
                                        R.string.capture_merge_secrets_none
                                    }
                                ),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer
                            )
                        }
                    }
                }
            }
        }
    )

    if (showSecretConfirmation) {
        SensitivePlaintextExportDialog(
            scope = stringResource(R.string.capture_merge_secrets_scope),
            onConfirm = {
                showSecretConfirmation = false
                onIncludeSecretsChange(true)
            },
            onDismiss = { showSecretConfirmation = false }
        )
    }
}

@Composable
private fun MergeRadioRow(
    selected: Boolean,
    enabled: Boolean,
    label: String,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .selectable(
                selected = selected,
                enabled = enabled,
                role = Role.RadioButton,
                onClick = onClick
            )
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(
            selected = selected,
            onClick = null,
            enabled = enabled
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = if (enabled) {
                MaterialTheme.colorScheme.onSurface
            } else {
                MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f)
            }
        )
    }
}
