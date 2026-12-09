package com.example.layanalyzer.ui.components

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.provider.DocumentsContract
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.cellular.CellularMessageFilter
import com.example.layanalyzer.capture.cellular.CellularMessageFilterStore
import com.example.layanalyzer.capture.cellular.CellularLiveClassification
import com.example.layanalyzer.data.*
import java.io.IOException
import kotlinx.coroutines.*

private enum class SaveFormat(
    val label: Int,
    val contents: Int,
    val filename: String,
    val mime: String,
    val signal: CellularSignalFormat? = null
) {
    Upper(R.string.cell_transfer_upper, R.string.cell_transfer_upper_contents,
        "cellular-upper-pdu.pcap", "application/vnd.tcpdump.pcap", CellularSignalFormat.UpperPdu),
    Gsmtap(R.string.cell_transfer_gsmtap, R.string.cell_transfer_gsmtap_contents,
        "cellular-gsmtap.pcap", "application/vnd.tcpdump.pcap", CellularSignalFormat.Gsmtap),
    Mixed(R.string.cell_transfer_mixed, R.string.cell_transfer_mixed_contents,
        "cellular-mixed.pcapng", "application/x-pcapng", CellularSignalFormat.Mixed),
    Structured(R.string.cell_transfer_structured, R.string.cell_transfer_structured_contents,
        "cellular-fields.jsonl", "application/octet-stream"),
    Bundle(R.string.cell_transfer_bundle, R.string.cell_transfer_bundle_contents,
        "cellular-session.zip", "application/zip");

    fun suggestedFilename(captureName: String): String {
        val basename = captureName.map { if (it in "<>:\"/\\|?*") '-' else it }.joinToString("").trim('.', ' ')
        return if (basename.isEmpty()) filename else "$basename-${filename.removePrefix("cellular-")}"
    }
}

internal fun cellularMessageFilterStore(context: Context): CellularMessageFilterStore {
    val preferences = context.getSharedPreferences("cellular_message_filters", Context.MODE_PRIVATE)
    return CellularMessageFilterStore(
        read = { key -> preferences.getStringSet(key, null)?.toSet() },
        write = { key, values -> preferences.edit().putStringSet(key, values.toSet()).apply() }
    )
}

@Composable
internal fun CellularSessionExportDialog(captureId: String, captureName: String, pcapOnly: Boolean = false, onDismiss: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var formatName by rememberSaveable { mutableStateOf(SaveFormat.Upper.name) }
    val format = SaveFormat.valueOf(formatName)
    var filtered by rememberSaveable { mutableStateOf(false) }
    var includeMixed by rememberSaveable { mutableStateOf(false) }
    var filterKeys by rememberSaveable { mutableStateOf(ArrayList(cellularMessageFilterStore(context).load())) }
    var showFilters by rememberSaveable { mutableStateOf(false) }
    var waitingForPicker by rememberSaveable { mutableStateOf(false) }
    var operation by remember { mutableStateOf<Job?>(null) }
    var status by remember { mutableStateOf<String?>(null) }
    val enabled = !waitingForPicker && operation == null
    val destination = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        waitingForPicker = false
        if (result.resultCode != Activity.RESULT_OK) return@rememberLauncherForActivityResult
        val uri = result.data?.data ?: return@rememberLauncherForActivityResult
        val selected = format
        val addMixed = includeMixed
        val filter = if (filtered) CellularMessageFilter(filterKeys.toSet()) else CellularMessageFilter.selectAll()
        operation = scope.launch {
            val job = currentCoroutineContext()
            val resolver = context.contentResolver
            var saved = false
            try {
                val count = withContext(Dispatchers.IO) {
                    val repository = CellularRawRepository(context)
                    val exporter = CellularSessionExport(repository)
                    resolver.openOutputStream(uri, "wt")?.buffered()?.use { output ->
                        when {
                            selected == SaveFormat.Bundle -> {
                                CellularSessionBundle(repository).export(captureId, output, addMixed) { !job.isActive }
                                1L
                            }
                            selected.signal != null -> exporter.signal(captureId, selected.signal, filter, output) { !job.isActive }
                            else -> exporter.structured(captureId, filter, output) { !job.isActive }
                        }
                    } ?: throw IOException()
                }
                saved = count > 0
                status = context.getString(if (saved) R.string.cell_full_export_saved else R.string.cell_transfer_empty)
            } catch (_: CancellationException) {
                status = null
            } catch (_: Exception) {
                status = context.getString(R.string.cell_full_export_failed)
            } finally {
                if (!saved) withContext(NonCancellable + Dispatchers.IO) { runCatching { DocumentsContract.deleteDocument(resolver, uri) } }
                operation = null
            }
        }
    }
    if (showFilters) {
        var failed by remember { mutableStateOf(false) }
        val types by produceState<List<CellularLiveClassification>?>(null, captureId) {
            val job = currentCoroutineContext()
            try {
                value = withContext(Dispatchers.IO) {
                    CellularSessionExport(CellularRawRepository(context)).classifications(captureId) { !job.isActive }
                }
            } catch (e: CancellationException) { throw e }
            catch (_: IOException) { failed = true }
        }
        val available = types
        if (available != null) {
            CellularMessageFilterDialog(available, CellularMessageFilter(filterKeys.toSet()), onChanged = {
                filterKeys = ArrayList(it)
                filtered = true
            }, onDismiss = { showFilters = false })
        } else AlertDialog(onDismissRequest = { showFilters = false }, title = { Text(stringResource(R.string.cell_live_type_filters)) },
            text = { Text(stringResource(if (failed) R.string.cell_raw_failed else R.string.cell_raw_loading)) },
            confirmButton = { TextButton(onClick = { showFilters = false }) { Text(stringResource(R.string.close)) } })
        return
    }
    AlertDialog(
        onDismissRequest = { if (enabled) onDismiss() },
        title = { Text(stringResource(if (pcapOnly) R.string.cell_full_export else R.string.cell_transfer_export)) },
        text = {
            Column {
                Text(stringResource(R.string.cell_transfer_sensitive_warning), style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(8.dp))
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Column(Modifier.selectableGroup()) {
                        SaveFormat.entries.filter { !pcapOnly || it.signal != null }.forEach { choice ->
                            val selected = format == choice
                            Row(
                                Modifier.fillMaxWidth().heightIn(min = 48.dp)
                                    .selectable(selected, enabled = enabled, role = Role.RadioButton,
                                        onClick = { formatName = choice.name; status = null })
                                    .padding(vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                RadioButton(selected = selected, enabled = enabled, onClick = null)
                                Column(Modifier.padding(start = 10.dp)) {
                                    Text(stringResource(choice.label))
                                    if (selected) {
                                        val contents = stringResource(choice.contents)
                                        Text(
                                            if (choice == SaveFormat.Bundle) contents
                                            else stringResource(R.string.cell_transfer_without_raw_archive, contents),
                                            style = MaterialTheme.typography.bodySmall
                                        )
                                    }
                                }
                            }
                        }
                    }
                    HorizontalDivider(Modifier.padding(vertical = 6.dp))
                    if (format == SaveFormat.Bundle) {
                        TransferCheckbox(R.string.cell_transfer_include_mixed, includeMixed, enabled) { includeMixed = it }
                    } else {
                        TransferCheckbox(R.string.cell_transfer_filter, filtered, enabled) { filtered = it }
                        TextButton(enabled = enabled, onClick = { showFilters = true }) {
                            Text(stringResource(R.string.cell_transfer_edit_filter))
                        }
                    }
                    if (operation != null) LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 8.dp))
                    status?.let { Text(it, Modifier.padding(top = 8.dp)) }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = enabled, onClick = {
                status = null
                waitingForPicker = true
                if (!destination.safeLaunch(
                        Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                            .setType(format.mime).putExtra(Intent.EXTRA_TITLE, format.suggestedFilename(captureName)),
                        context
                    )
                ) {
                    waitingForPicker = false
                }
            }) { Text(stringResource(R.string.cell_transfer_choose_location)) }
        },
        dismissButton = {
            TextButton(enabled = !waitingForPicker, onClick = { operation?.cancel() ?: onDismiss() }) {
                Text(stringResource(if (operation != null) R.string.cancel else R.string.close))
            }
        }
    )
}

@Composable
private fun TransferCheckbox(label: Int, checked: Boolean, enabled: Boolean, onToggle: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp)
            .toggleable(checked, enabled = enabled, role = Role.Checkbox, onValueChange = onToggle)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Checkbox(checked, onCheckedChange = null, enabled = enabled)
        Text(stringResource(label), Modifier.padding(start = 10.dp))
    }
}

@Composable
internal fun CellularSessionImportDialog(onImported: (String) -> Unit, onDismiss: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var operation by remember { mutableStateOf<Job?>(null) }
    var failed by remember { mutableStateOf(false) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) operation = scope.launch {
            val job = currentCoroutineContext()
            failed = false
            try {
                val id = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { input ->
                        CellularSessionBundle(CellularRawRepository(context)).import(input) { !job.isActive }.captureId
                    } ?: throw IOException()
                }
                onImported(id)
            } catch (_: CancellationException) {
                // The staged directory is removed when the import is cancelled.
            } catch (_: Exception) {
                failed = true
            } finally { operation = null }
        }
    }
    AlertDialog(
        onDismissRequest = { if (operation == null) onDismiss() },
        title = { Text(stringResource(R.string.cell_transfer_import)) },
        text = {
            Column {
                Text(stringResource(if (failed) R.string.cell_transfer_import_failed else R.string.cell_transfer_bundle_warning))
                if (operation != null) LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 8.dp))
            }
        },
        confirmButton = {
            TextButton(enabled = operation == null, onClick = { picker.safeLaunch(arrayOf("application/zip", "application/octet-stream"), context) }) {
                Text(stringResource(R.string.cell_transfer_choose_zip))
            }
        },
        dismissButton = { TextButton(onClick = { operation?.cancel() ?: onDismiss() }) { Text(stringResource(R.string.cancel)) } }
    )
}
