// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.ui.components

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import com.example.layanalyzer.R
import com.example.layanalyzer.data.DecoderOption
import com.example.layanalyzer.data.ProtobufFolders
import com.example.layanalyzer.data.ProtocolKeyStore
import com.example.layanalyzer.model.AnalyzerPreferences
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun ProtocolSettingsDialog(
    original: AnalyzerPreferences,
    session: Long,
    keysActive: Boolean,
    onKeys: (Long, List<List<String>>, Boolean) -> Unit,
    onApply: (AnalyzerPreferences) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val folders = remember { ProtobufFolders(context) }
    val scope = rememberCoroutineScope()
    var draft by remember(original) { mutableStateOf(original) }
    var tab by remember { mutableIntStateOf(0) }
    var editingKeys by remember { mutableStateOf(false) }
    var importing by remember { mutableStateOf(false) }
    var importError by remember { mutableStateOf(false) }
    val chooseFiles = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) scope.launch {
            importing = true
            val id = withContext(Dispatchers.IO) { runCatching { folders.importFiles(uris) }.getOrNull() }
            importing = false
            importError = id == null
            if (id != null) draft = draft.copy(protobufFolder = id)
        }
    }
    if (editingKeys) {
        key(session) {
            KeyTableDialog(session, keysActive, { rows, active ->
                onKeys(session, rows, active)
                editingKeys = false
            }, { editingKeys = false })
        }
        return
    }
    val titles = listOf(R.string.protocol_enabled, R.string.protocol_prefs, R.string.protocol_tables)
    Dialog(onDismiss, DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.safeDrawingPadding().imePadding()) {
                Text(stringResource(R.string.protocol_settings), Modifier.padding(16.dp),
                    style = MaterialTheme.typography.titleLarge)
                TabRow(tab) {
                    titles.forEachIndexed { i, title ->
                        Tab(tab == i, { tab = i }, text = { Text(stringResource(title)) })
                    }
                }
                Box(Modifier.weight(1f).padding(horizontal = 16.dp)) {
                    when (tab) {
                        0 -> DecoderBrowser(draft) { draft = it }
                        1 -> Column(Modifier.verticalScroll(rememberScrollState()).padding(vertical = 12.dp)) {
                            val tcp = draft.tcp
                            Text("TCP", style = MaterialTheme.typography.titleMedium)
                            PreferenceSwitch(stringResource(R.string.protocol_relative), tcp.relativeSequence) {
                                draft = draft.copy(tcp = tcp.copy(relativeSequence = it))
                            }
                            PreferenceSwitch(stringResource(R.string.protocol_checksum), tcp.verifyChecksum) {
                                draft = draft.copy(tcp = tcp.copy(verifyChecksum = it))
                            }
                            PreferenceSwitch(stringResource(R.string.protocol_reassemble), tcp.reassemble) {
                                draft = draft.copy(tcp = tcp.copy(reassemble = it))
                            }
                            HorizontalDivider(Modifier.padding(vertical = 12.dp))
                            PreferenceSwitch(stringResource(R.string.protocol_rtp), draft.rtpHeuristicEnabled) {
                                draft = draft.copy(rtpHeuristicEnabled = it)
                            }
                        }
                        else -> Column(Modifier.verticalScroll(rememberScrollState()).padding(vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text(stringResource(R.string.protocol_key_title), style = MaterialTheme.typography.titleMedium)
                            Text(stringResource(R.string.protocol_esp_scope), style = MaterialTheme.typography.bodySmall)
                            OutlinedButton({ editingKeys = true }) {
                                Text(stringResource(if (keysActive) R.string.protocol_active_keys else R.string.protocol_manage_keys))
                            }
                            HorizontalDivider()
                            Text("Protobuf", style = MaterialTheme.typography.titleMedium)
                            Text(stringResource(R.string.protocol_proto_hint), style = MaterialTheme.typography.bodySmall)
                            val files by produceState(emptyList<String>(), draft.protobufFolder) {
                                value = withContext(Dispatchers.IO) {
                                    runCatching { folders.names(draft.protobufFolder) }.getOrDefault(emptyList())
                                }
                            }
                            files.forEach { Text(it) }
                            if (importError) Text(stringResource(R.string.protocol_import_error), color = MaterialTheme.colorScheme.error)
                            if (importing) LinearProgressIndicator(Modifier.fillMaxWidth())
                            OutlinedButton({ chooseFiles.launch(arrayOf("*/*")) }, enabled = !importing) {
                                Text(stringResource(R.string.protocol_import))
                            }
                            if (draft.protobufFolder.isNotEmpty()) TextButton({ draft = draft.copy(protobufFolder = "") }) {
                                Text(stringResource(R.string.protocol_bundled))
                            }
                        }
                    }
                }
                HorizontalDivider()
                Row(Modifier.fillMaxWidth().padding(12.dp), horizontalArrangement = Arrangement.End) {
                    TextButton(onDismiss) { Text(stringResource(R.string.cancel)) }
                    Button({ onApply(draft) }, enabled = !importing) { Text(stringResource(R.string.apply)) }
                }
            }
        }
    }
}

@Composable
private fun DecoderBrowser(p: AnalyzerPreferences, change: (AnalyzerPreferences) -> Unit) {
    val catalog by produceState<List<DecoderOption>?>(null) {
        value = withContext(Dispatchers.Default) { runCatching { DecoderOption.load() }.getOrDefault(emptyList()) }
    }
    val options = catalog ?: return CircularProgressIndicator()
    if (options.isEmpty()) return Text(stringResource(R.string.profile_error))
    var query by remember { mutableStateOf("") }
    var heuristics by remember { mutableStateOf(false) }
    val matches = remember(options, query, heuristics) {
        options.filter { it.heuristic == heuristics && (it.name.contains(query, true) || it.label.contains(query, true)) }
    }
    Column {
        OutlinedTextField(query, { query = it.take(128) }, Modifier.fillMaxWidth(), singleLine = true,
            label = { Text(stringResource(R.string.search)) })
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(!heuristics, { heuristics = false }, { Text(stringResource(R.string.protocol_enabled)) })
            FilterChip(heuristics, { heuristics = true }, { Text(stringResource(R.string.protocol_heuristics)) })
            TextButton({ change(p.copy(protocolFlags = DecoderOption.basicFlags(options), rtpHeuristicEnabled = false)) }) {
                Text(stringResource(R.string.protocol_basic))
            }
            TextButton({ change(p.copy(protocolFlags = emptyMap(), rtpHeuristicEnabled = false)) }) {
                Text(stringResource(R.string.tool_reset))
            }
        }
        key(query, heuristics) {
            LazyColumn(Modifier.weight(1f)) {
                items(matches, key = { it.key }) { item ->
                    val checked = p.protocolFlags[item.key] ?: item.defaultEnabled
                    Row(
                        Modifier.fillMaxWidth().toggleable(checked, role = Role.Switch) { enabled ->
                            val flags = if (enabled == item.defaultEnabled) p.protocolFlags - item.key
                                else p.protocolFlags + (item.key to enabled)
                            change(p.copy(protocolFlags = flags))
                        },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
                            Text(item.name, style = MaterialTheme.typography.titleSmall)
                            Text(item.label, style = MaterialTheme.typography.bodySmall)
                        }
                        Switch(checked, onCheckedChange = null)
                    }
                }
            }
        }
    }
}

@Composable
private fun KeyTableDialog(session: Long, active: Boolean, save: (List<List<String>>, Boolean) -> Unit, close: () -> Unit) {
    val context = LocalContext.current
    var rows by remember { mutableStateOf<List<List<String>>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    var failed by remember { mutableStateOf(false) }
    var enable by remember { mutableStateOf(active) }
    var esp by remember { mutableStateOf(false) }
    var input by remember(esp) { mutableStateOf(List(if (esp) 5 else 1) { "" }) }
    LaunchedEffect(Unit) {
        val stored = withContext(Dispatchers.IO) { runCatching { ProtocolKeyStore(context).read() }.getOrNull() }
        failed = stored == null
        rows = stored.orEmpty()
        loading = false
    }
    AlertDialog(onDismissRequest = close,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text(stringResource(R.string.protocol_key_title)) },
        confirmButton = {
            Button({ save(rows, enable); close() }, enabled = !loading && !failed && input.all { it.isBlank() }) {
                Text(stringResource(R.string.protocol_save_keys))
            }
        },
        dismissButton = { TextButton(close) { Text(stringResource(R.string.cancel)) } },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.protocol_key_hint), style = MaterialTheme.typography.bodySmall)
                if (loading) return@Column LinearProgressIndicator()
                if (failed) return@Column Text(stringResource(R.string.protocol_keys_error))
                if (session != 0L) PreferenceSwitch(stringResource(R.string.protocol_key_enable), enable) { enable = it }
                rows.forEachIndexed { i, row ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(if (row.size == 1) "WPA PSK #" + (i + 1) else "ESP · SPI 0x" + row[2], Modifier.weight(1f))
                        TextButton({ rows = rows.filterIndexed { j, _ -> j != i } }) { Text(stringResource(R.string.delete)) }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(!esp, { esp = false }, { Text("WPA/WPA2") })
                    FilterChip(esp, { esp = true }, { Text("ESP SA") })
                }
                if (esp) Text(stringResource(R.string.protocol_sa_hint), style = MaterialTheme.typography.bodySmall)
                val labels = if (esp) listOf(R.string.protocol_src, R.string.protocol_dst, R.string.protocol_spi,
                    R.string.protocol_aes, R.string.protocol_mac) else listOf(R.string.protocol_wpa)
                labels.forEachIndexed { i, label ->
                    val secret = !esp || i >= 3
                    OutlinedTextField(input[i], { value -> input = input.toMutableList().apply { set(i, value.trim().take(128)) } },
                        Modifier.fillMaxWidth(), label = { Text(stringResource(label)) }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = if (secret) KeyboardType.Password else KeyboardType.Ascii),
                        visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None)
                }
                OutlinedButton({ rows = rows + listOf(input); input = List(input.size) { "" } },
                    enabled = rows.size < 32 && ProtocolKeyStore.valid(input) && input !in rows) {
                    Text(stringResource(R.string.add))
                }
            }
        })
}
