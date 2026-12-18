package com.example.layanalyzer.ui.components

import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.data.CellularTimeline
import com.example.layanalyzer.model.CellularRrcState
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import kotlinx.coroutines.*

private enum class CellularTimelineTab { Merge, Radio }

@Composable
internal fun CellularTimelineDialog(
    onOpen: (Uri) -> Unit,
    hasCapture: Boolean = false,
    cellularRrcState: CellularRrcState = CellularRrcState(),
    onLoadCellularRrc: () -> Unit = {},
    onOpenFrame: (Long) -> Unit = {},
    onDismiss: () -> Unit
) {
    val context = LocalContext.current.applicationContext
    val resolver = context.contentResolver
    val scope = rememberCoroutineScope()
    var activeTab by rememberSaveable { mutableStateOf(CellularTimelineTab.Merge) }
    var modem by rememberSaveable { mutableStateOf<Uri?>(null) }
    var phone by rememberSaveable { mutableStateOf<Uri?>(null) }
    var network by rememberSaveable { mutableStateOf<Uri?>(null) }
    var reference by rememberSaveable { mutableStateOf("") }
    var modemClock by rememberSaveable { mutableStateOf("") }
    var phoneClock by rememberSaveable { mutableStateOf("") }
    var networkClock by rememberSaveable { mutableStateOf("") }
    var setClock by rememberSaveable { mutableStateOf(false) }
    var awaitingDestination by rememberSaveable { mutableStateOf(false) }
    var result by rememberSaveable { mutableStateOf<Uri?>(null) }
    var message by rememberSaveable { mutableStateOf<String?>(null) }
    var operation by remember { mutableStateOf<Job?>(null) }
    val sources = listOf(
        Triple(CellularTimeline.Source.MODEM, modem, modemClock),
        Triple(CellularTimeline.Source.PHONE_IP, phone, phoneClock),
        Triple(CellularTimeline.Source.NETWORK, network, networkClock)
    ).filter { it.second != null }
    val create = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument(CellularTimeline.MIME)) { uri ->
        if (awaitingDestination && uri != null) {
            val inputs = sources.map { (role, input, clock) -> Triple(role, requireNotNull(input), clock) }
            val clockReference = if (setClock) reference.trim() else null
            if (inputs.any { it.second == uri }) {
                message = context.getString(R.string.cell_timeline_destination_conflict)
            } else {
                result = null
                operation = scope.launch {
                    try {
                        val summary = withContext(Dispatchers.IO) {
                            val job = currentCoroutineContext()
                            val temp = java.nio.file.Files.createTempDirectory(context.cacheDir.toPath(), "cell-x08-").toFile()
                            try {
                                var remaining = CellularTimeline.MAX_INPUT_BYTES
                                val copies = inputs.map { (role, selected, clock) ->
                                    val file = File(temp, role.label)
                                    val copied = resolver.openInputStream(selected)?.use { input ->
                                        file.outputStream().use { output -> copyTimelineBytes(input, output, remaining) { job.ensureActive() } }
                                    } ?: throw IOException()
                                    remaining -= copied
                                    CellularTimeline.Input(role, file, if (clockReference != null) parseClock(clock) else null)
                                }
                                val merged = File(temp, "cellular-timeline.pcapng")
                                val info = CellularTimeline.merge(copies, merged, clockReference) { job.ensureActive() }
                                resolver.openOutputStream(uri, "wt")?.use { output ->
                                    merged.inputStream().use { input -> copyTimelineBytes(input, output) { job.ensureActive() } }
                                } ?: throw IOException()
                                info
                            } finally {
                                temp.deleteRecursively()
                            }
                        }
                        result = uri
                        message = context.getString(R.string.cell_timeline_saved, summary.frameCount, summary.interfaceCount)
                    } catch (failure: Exception) {
                        withContext(NonCancellable + Dispatchers.IO) {
                            runCatching { DocumentsContract.deleteDocument(resolver, uri) }
                        }
                        message = when (failure) {
                            is CancellationException -> context.getString(R.string.cell_timeline_cancelled)
                            is IOException -> context.getString(R.string.cell_timeline_failed, failure.message.orEmpty())
                            else -> context.getString(R.string.cell_timeline_failed, "")
                        }
                    } finally {
                        operation = null
                    }
                }
            }
        }
        awaitingDestination = false
    }
    val enabled = operation == null && !awaitingDestination
    val canSave = enabled && modem != null && sources.size >= 2 && sources.map { it.second }.toSet().size == sources.size &&
        (!setClock || (reference.trim().matches(Regex("[A-Za-z0-9._-]{1,48}")) && sources.all { parseClock(it.third) != null }))
    LaunchedEffect(activeTab, hasCapture) {
        if (activeTab == CellularTimelineTab.Radio && hasCapture &&
            cellularRrcState.report == null && !cellularRrcState.isLoading && !cellularRrcState.failed
        ) {
            onLoadCellularRrc()
        }
    }
    AlertDialog(
        onDismissRequest = { if (enabled) onDismiss() },
        title = { Text(stringResource(R.string.cell_timeline_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                TabRow(selectedTabIndex = activeTab.ordinal) {
                    CellularTimelineTab.entries.forEach { tab ->
                        Tab(
                            selected = activeTab == tab,
                            enabled = enabled,
                            onClick = { activeTab = tab },
                            text = {
                                Text(
                                    text = stringResource(
                                        when (tab) {
                                            CellularTimelineTab.Merge -> R.string.cell_timeline_tab_merge
                                            CellularTimelineTab.Radio -> R.string.cell_timeline_tab_radio
                                        }
                                    ),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        )
                    }
                }
                if (activeTab == CellularTimelineTab.Merge) {
                    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(stringResource(R.string.cell_timeline_scope))
                        if (result == null) {
                            TimelineInput(R.string.cell_timeline_modem, modem, enabled) { modem = it }
                            TimelineInput(R.string.cell_timeline_phone, phone, enabled) { phone = it }
                            TimelineInput(R.string.cell_timeline_network, network, enabled) { network = it }
                            TextButton(enabled = enabled, onClick = { setClock = !setClock }) {
                                Text(stringResource(if (setClock) R.string.cell_timeline_clock_disable else R.string.cell_timeline_clock_enable))
                            }
                            if (setClock) {
                                Text(stringResource(R.string.cell_timeline_clock_hint), style = MaterialTheme.typography.bodySmall)
                                OutlinedTextField(reference, { if (it.length <= 48) reference = it }, enabled = enabled,
                                    singleLine = true, label = { Text(stringResource(R.string.cell_timeline_clock_reference)) })
                                if (modem != null) ClockField(R.string.cell_timeline_modem, modemClock, enabled) { modemClock = it }
                                if (phone != null) ClockField(R.string.cell_timeline_phone, phoneClock, enabled) { phoneClock = it }
                                if (network != null) ClockField(R.string.cell_timeline_network, networkClock, enabled) { networkClock = it }
                            }
                        }
                        if (operation != null) LinearProgressIndicator(Modifier.fillMaxWidth())
                        message?.let { Text(it) }
                    }
                } else {
                    if (!hasCapture) {
                        Text(
                            text = stringResource(R.string.rrc_radio_no_capture),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        Box(modifier = Modifier.fillMaxWidth().height(420.dp)) {
                            CellularRrcRadioContent(
                                state = cellularRrcState,
                                onRefresh = onLoadCellularRrc,
                                onPacketClick = { frame ->
                                    onDismiss()
                                    onOpenFrame(frame)
                                },
                                modifier = Modifier.fillMaxSize()
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (activeTab == CellularTimelineTab.Merge) {
                val saved = result
                if (saved != null) TextButton(onClick = { onDismiss(); onOpen(saved) }) { Text(stringResource(R.string.open_capture)) }
                else TextButton(enabled = canSave, onClick = {
                    message = null
                    awaitingDestination = true
                    if (!create.safeLaunch("cellular-timeline.pcapng", context)) {
                        awaitingDestination = false
                    }
                }) { Text(stringResource(R.string.cell_timeline_save)) }
            } else if (hasCapture) {
                TextButton(enabled = !cellularRrcState.isLoading, onClick = onLoadCellularRrc) {
                    Text(stringResource(R.string.refresh))
                }
            }
        },
        dismissButton = {
            if (activeTab == CellularTimelineTab.Merge) {
                TextButton(enabled = !awaitingDestination, onClick = { operation?.cancel() ?: onDismiss() }) {
                    Text(stringResource(R.string.cancel))
                }
            } else {
                TextButton(onClick = onDismiss) {
                    Text(stringResource(R.string.close))
                }
            }
        }
    )
}

@Composable
private fun TimelineInput(label: Int, uri: Uri?, enabled: Boolean, onSelect: (Uri?) -> Unit) {
    val context = LocalContext.current
    val resolver = context.contentResolver
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { if (it != null) onSelect(it) }
    var name by remember(uri) { mutableStateOf<String?>(null) }
    LaunchedEffect(uri) {
        if (uri != null) name = withContext(Dispatchers.IO) {
            runCatching {
                resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                    if (it.moveToFirst()) it.getString(0) else null
                }
            }.getOrNull()
        }
    }
    Column {
        Text(stringResource(label), style = MaterialTheme.typography.labelLarge)
        Row {
            TextButton(enabled = enabled, onClick = { picker.safeLaunch(arrayOf("*/*"), context) }, modifier = Modifier.weight(1f)) {
                Text(name ?: stringResource(if (uri == null) R.string.cell_timeline_choose else R.string.cell_timeline_selected), maxLines = 2)
            }
            if (uri != null) TextButton(enabled = enabled, onClick = { onSelect(null) }) { Text(stringResource(R.string.cell_timeline_clear)) }
        }
    }
}

@Composable
private fun ClockField(label: Int, value: String, enabled: Boolean, update: (String) -> Unit) {
    OutlinedTextField(value, { if (it.length <= 32) update(it) }, enabled = enabled,
        singleLine = true, isError = value.isNotEmpty() && parseClock(value) == null,
        label = { Text(stringResource(label)) })
}

private fun parseClock(value: String): CellularTimeline.Clock? {
    val fields = value.split(',')
    if (fields.size != 2) return null
    val offset = fields[0].trim().toLongOrNull() ?: return null
    val uncertainty = fields[1].trim().toLongOrNull() ?: return null
    if (offset !in -86_400_000_000L..86_400_000_000L || uncertainty !in 0..86_400_000_000L) return null
    return CellularTimeline.Clock(offset, uncertainty)
}

private fun copyTimelineBytes(input: InputStream, output: OutputStream, max: Long = Long.MAX_VALUE, check: () -> Unit): Long {
    var total = 0L
    val buffer = ByteArray(65536)
    while (true) {
        check()
        val count = input.read(buffer)
        if (count < 0) return total
        total += count
        if (total > max) throw IOException("Combined input limit: 256 MiB.")
        output.write(buffer, 0, count)
    }
}
