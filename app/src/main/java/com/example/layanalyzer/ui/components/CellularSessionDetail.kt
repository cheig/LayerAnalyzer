package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.model.CaptureHistoryStatus
import com.example.layanalyzer.model.cellularIntegrityStatus
import java.io.IOException
import kotlinx.coroutines.*

private enum class SessionTab { Records, Readable, Coverage, Radio }

/** Full-screen route matching live message details; child views retain this route's state. */
@Composable
internal fun CellularRawRecordsDialog(
    captureId: String,
    onOpen: (RecentCapture) -> Unit = {},
    onOpenRrcRadio: ((RecentCapture) -> Unit)? = null,
    loadPage: suspend (CellularRawRepository, String, Long) -> CellularRawPage = ::loadCellularRawPage,
    loadCoverage: suspend (CellularRawRepository, String) -> CellularArchiveCoverage = ::loadCellularCoverage,
    reconvert: suspend (CellularRawRepository, String, (Long?) -> Unit) -> Unit = ::reconvertCellularSession,
    onDismiss: () -> Unit
) = key(captureId) {
    val context = LocalContext.current.applicationContext
    val repository = remember(context) { CellularRawRepository(context) }
    val scope = rememberCoroutineScope()
    var after by rememberSaveable { mutableLongStateOf(0) }
    var tab by rememberSaveable { mutableStateOf(SessionTab.Records) }
    var selectedRecordId by rememberSaveable { mutableStateOf<Long?>(null) }
    var expanded by rememberSaveable { mutableStateOf(false) }
    val recordsState = rememberLazyListState()
    val readableState = rememberLazyListState()
    val coverageState = rememberScrollState()
    var revision by remember { mutableIntStateOf(0) }
    var page by remember { mutableStateOf<CellularRawPage?>(null) }
    var captureName by remember { mutableStateOf<String?>(null) }
    var showRename by rememberSaveable { mutableStateOf(false) }
    var showExport by rememberSaveable { mutableStateOf(false) }
    var showMenu by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(true) }
    var failed by remember { mutableStateOf(false) }
    var reprocessing by remember { mutableStateOf(false) }
    var processed by remember { mutableStateOf<Long?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    var operation by remember { mutableStateOf<Job?>(null) }
    var coverage by remember(revision) { mutableStateOf<CellularArchiveCoverage?>(null) }
    var coverageFailed by remember(revision) { mutableStateOf(false) }
    var coverageAttempt by remember { mutableIntStateOf(0) }
    // Refreshes and child views keep the list position. Only page navigation resets it.
    LaunchedEffect(after, revision) {
        busy = true
        failed = false
        try {
            page = loadPage(repository, captureId, after)
            captureName = page?.name
        } catch (_: IOException) {
            currentCoroutineContext().ensureActive()
            failed = true
        } finally { if (currentCoroutineContext().isActive) busy = false }
    }
    LaunchedEffect(tab, revision, coverageAttempt, busy) {
        if (tab != SessionTab.Coverage || busy || failed || coverage != null) return@LaunchedEffect
        coverageFailed = false
        try { coverage = loadCoverage(repository, captureId) }
        catch (_: IOException) { currentCoroutineContext().ensureActive(); coverageFailed = true }
    }
    val manifest = page?.manifest
    val records = page?.records.orEmpty()
    val ready = !busy && !failed
    val selectedRecord = records.firstOrNull { it.recordId == selectedRecordId }
    val back: () -> Unit = {
        when {
            selectedRecordId != null -> selectedRecordId = null
            reprocessing -> operation?.cancel()
            tab != SessionTab.Records -> tab = SessionTab.Records
            else -> onDismiss()
        }
    }
    val startConversion: () -> Unit = {
        operation = scope.launch {
            busy = true; reprocessing = true; processed = 0; message = null
            try { reconvert(repository, captureId) { processed = it } }
            catch (e: CancellationException) {
                message = context.getString(R.string.cell_session_conversion_cancelled)
                throw e
            } catch (_: IOException) {
                message = context.getString(R.string.cell_session_conversion_failed)
            } finally { reprocessing = false; busy = false; revision++ }
        }
    }
    Dialog(onDismissRequest = back, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding(), color = MaterialTheme.colorScheme.surface) {
            Column(Modifier.fillMaxSize().padding(horizontal = 16.dp).testTag("cell_session_detail")) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    if (selectedRecordId != null || tab != SessionTab.Records) IconButton(onClick = back) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.cell_session_back))
                    }
                    Text(captureName ?: stringResource(R.string.cell_session_detail), Modifier.weight(1f),
                        style = MaterialTheme.typography.titleLarge, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    Box {
                        IconButton(onClick = { showMenu = true }, enabled = ready && selectedRecordId == null) {
                            Icon(Icons.Default.MoreVert, stringResource(R.string.cell_session_actions))
                        }
                        DropdownMenu(expanded = showMenu, onDismissRequest = { showMenu = false }) {
                            DropdownMenuItem(text = { Text(stringResource(R.string.cell_capture_rename)) },
                                enabled = manifest?.let { it.finalized || it.interrupted } == true,
                                onClick = { showMenu = false; showRename = true })
                            DropdownMenuItem(text = { Text(stringResource(R.string.cell_transfer_export)) },
                                enabled = manifest?.finalized == true, onClick = { showMenu = false; showExport = true })
                            DropdownMenuItem(text = { Text(stringResource(R.string.cell_full_reconvert)) },
                                enabled = manifest?.finalized == true, onClick = { showMenu = false; startConversion() })
                        }
                    }
                    TextButton(onClick = { if (reprocessing) operation?.cancel() else onDismiss() }) {
                        Text(stringResource(if (busy) R.string.cancel else R.string.close))
                    }
                }
                manifest?.let { CellularSessionWarnings(it) }
                if (reprocessing) {
                    CellularStatusLine(if (processed == null) stringResource(R.string.cell_full_verifying)
                        else stringResource(R.string.cell_full_processing_count, processed!!, manifest?.archived ?: 0), StatusTone.Processing)
                    val count = processed
                    val total = manifest?.archived ?: 0
                    if (count == null || total == 0L) LinearProgressIndicator(Modifier.fillMaxWidth())
                    else LinearProgressIndicator(progress = { (count.toDouble() / total).toFloat().coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth())
                }
                message?.let { Text(it, Modifier.padding(vertical = 4.dp), style = MaterialTheme.typography.bodySmall) }
                if (selectedRecord != null && ready) {
                    val indexStatus = page?.statuses?.get(selectedRecord.recordId)
                    val archivedStatus = if (page?.partialRecordIds?.contains(selectedRecord.recordId) == true)
                        "partially_parsed" else indexStatus?.first?.wire
                    CellularRawRecordDetail(selectedRecord, manifest?.takeIf { it.schemaVersion == 4 }?.subscriptionSnapshot,
                        archivedStatus, Modifier.weight(1f))
                } else {
                    TabRow(selectedTabIndex = tab.ordinal) {
                        SessionTab.entries.forEach { value ->
                            Tab(selected = tab == value, enabled = !reprocessing, onClick = { tab = value }) {
                                Text(stringResource(when (value) {
                                    SessionTab.Records -> R.string.cell_session_records
                                    SessionTab.Readable -> R.string.cell_session_readable
                                    SessionTab.Coverage -> R.string.cell_session_coverage
                                    SessionTab.Radio -> R.string.cell_session_radio
                                }), Modifier.padding(horizontal = 4.dp, vertical = 14.dp),
                                    style = MaterialTheme.typography.labelLarge, textAlign = TextAlign.Center)
                            }
                        }
                    }
                    when {
                        busy -> Column(Modifier.weight(1f).padding(vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            if (!reprocessing) {
                                Text(stringResource(R.string.cell_raw_loading))
                                LinearProgressIndicator(Modifier.fillMaxWidth())
                                Text(stringResource(R.string.cell_raw_loading_hint), style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        failed -> Column(Modifier.weight(1f).padding(vertical = 16.dp)) {
                            Text(stringResource(R.string.cell_raw_failed), color = MaterialTheme.colorScheme.error)
                            TextButton(onClick = { revision++ }) { Text(stringResource(R.string.retry)) }
                        }
                        tab == SessionTab.Records -> {
                            LazyColumn(state = recordsState, modifier = Modifier.weight(1f).testTag("cell_session_records"),
                                contentPadding = PaddingValues(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                item(key = "overview") {
                                    manifest?.let { m ->
                                        Text(stringResource(R.string.cell_full_summary, m.archived, m.conversion.frameCount),
                                            style = MaterialTheme.typography.bodyMedium)
                                        TextButton(onClick = { expanded = !expanded }) {
                                            Text(stringResource(if (expanded) R.string.cell_session_collapse else R.string.cell_session_expand))
                                        }
                                        if (expanded) Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                            Text(captureName.orEmpty(), style = MaterialTheme.typography.titleSmall)
                                            CellularFullResultSummary(m)
                                        }
                                    }
                                }
                                if (records.isEmpty()) item { Text(stringResource(R.string.cell_raw_empty)) }
                                items(records, key = { it.recordId }) { record ->
                                    Column {
                                        TextButton(onClick = { selectedRecordId = record.recordId },
                                            modifier = Modifier.testTag("cell_raw_record_${record.recordId}")) {
                                            Text(stringResource(R.string.cell_raw_record, record.recordId,
                                                "0x%04X".format(record.code), record.callbackBytes.size))
                                        }
                                        CellularRawRecordSummary(record, manifest, page?.statuses?.get(record.recordId),
                                            page?.partialRecordIds?.contains(record.recordId) == true)
                                        HorizontalDivider(Modifier.padding(top = 8.dp))
                                    }
                                }
                            }
                        }
                        tab == SessionTab.Readable -> LazyColumn(state = readableState,
                            modifier = Modifier.weight(1f).testTag("cell_session_readable"),
                            contentPadding = PaddingValues(vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            item {
                                if ((manifest?.conversion?.frameCount ?: 0) > 0) Button(onClick = {
                                    operation = scope.launch {
                                        busy = true
                                        try {
                                            val recent = withContext(Dispatchers.IO) { requireNotNull(repository.historyEntry(captureId)) }
                                            onOpen(recent); onDismiss()
                                        } catch (e: CancellationException) { throw e }
                                        catch (_: Exception) { failed = true }
                                        finally { busy = false }
                                    }
                                }) { Text(stringResource(R.string.cell_full_open)) }
                                else Text(stringResource(R.string.cell_session_readable_empty))
                            }
                            item {
                                OutlinedButton(enabled = manifest?.finalized == true, onClick = startConversion) {
                                    Text(stringResource(R.string.cell_full_reconvert))
                                }
                            }
                            item { Text(stringResource(R.string.cell_full_synthetic_headers), style = MaterialTheme.typography.bodySmall) }
                            item { manifest?.let { CellularFullResultSummary(it) } }
                        }
                        tab == SessionTab.Coverage -> Column(Modifier.weight(1f).verticalScroll(coverageState).testTag("cell_session_coverage"),
                            verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(stringResource(R.string.cell_coverage_archive_action), style = MaterialTheme.typography.titleSmall)
                            CellularCoverageContent(coverage, captureId, failed = coverageFailed)
                            if (coverageFailed) TextButton(onClick = { coverageAttempt++ }) { Text(stringResource(R.string.retry)) }
                            else if (coverage == null) LinearProgressIndicator(Modifier.fillMaxWidth())
                        }
                        else -> Column(
                            Modifier.weight(1f).padding(vertical = 16.dp).testTag("cell_session_radio"),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.cell_session_radio_hint),
                                style = MaterialTheme.typography.bodyMedium
                            )
                            if ((manifest?.conversion?.frameCount ?: 0) > 0) {
                                Button(onClick = {
                                    operation = scope.launch {
                                        busy = true
                                        try {
                                            val recent = withContext(Dispatchers.IO) {
                                                requireNotNull(repository.historyEntry(captureId))
                                            }
                                            (onOpenRrcRadio ?: onOpen)(recent)
                                            onDismiss()
                                        } catch (e: CancellationException) {
                                            throw e
                                        } catch (_: Exception) {
                                            failed = true
                                        } finally {
                                            busy = false
                                        }
                                    }
                                }) {
                                    Text(stringResource(R.string.cell_session_radio_open))
                                }
                            } else {
                                Text(
                                    text = stringResource(R.string.cell_session_radio_need_convert),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                OutlinedButton(enabled = manifest?.finalized == true, onClick = startConversion) {
                                    Text(stringResource(R.string.cell_full_reconvert))
                                }
                            }
                        }
                    }
                    if (tab == SessionTab.Records) {
                        HorizontalDivider()
                        if (ready && records.isNotEmpty()) Text(stringResource(R.string.cell_session_record_range,
                            records.first().recordId, records.last().recordId), style = MaterialTheme.typography.labelSmall)
                        Row(Modifier.fillMaxWidth()) {
                            TextButton(enabled = ready && after > 0, modifier = Modifier.weight(1f), onClick = {
                                scope.launch { recordsState.scrollToItem(0); after = 0 }
                            }) { Text(stringResource(R.string.cell_raw_first)) }
                            TextButton(enabled = ready && records.size == 50, modifier = Modifier.weight(1f), onClick = {
                                scope.launch { recordsState.scrollToItem(0); after = records.last().recordId }
                            }) { Text(stringResource(R.string.cell_raw_next)) }
                        }
                    }
                }
            }
        }
    }
    // Small action dialogs overlay the still-composed screen.
    val name = captureName
    if (showExport && name != null) CellularSessionExportDialog(captureId, name) { showExport = false }
    if (showRename && name != null) CellularCaptureRenameDialog(captureId, name,
        onSaved = { captureName = it; showRename = false }) { showRename = false }
}

@Composable
private fun CellularSessionWarnings(manifest: CellularRawManifest) {
    if (manifest.interrupted || manifest.rawComplete != true || !manifest.cleanup.confirmed) {
        Column(Modifier.fillMaxWidth().padding(vertical = 8.dp).testTag("cell_session_warnings")) {
            if (manifest.interrupted) CellularHistoryStatusLine(CaptureHistoryStatus.Interrupted)
            if (manifest.rawComplete != true) CellularHistoryStatusLine(cellularIntegrityStatus(manifest.rawComplete))
            if (!manifest.cleanup.confirmed) {
                val failed = manifest.cleanup.run {
                    helperExited == false || FullCleanup.Failed in listOf(unsubscribe, release, deinit)
                }
                CellularStatusLine(stringResource(R.string.cell_session_cleanup),
                    if (failed) StatusTone.Abnormal else StatusTone.Unknown)
            }
        }
    }
}

@Composable
private fun CellularRawRecordSummary(record: FullLogRecord, manifest: CellularRawManifest?,
                                     status: Pair<RawRecordStatus, List<Long>>?, partial: Boolean) {
    val source = manifest?.subscriptionSnapshot?.firstOrNull { it.code == record.code }
    if (source != null) Text(source.subscriptionId, style = MaterialTheme.typography.bodySmall)
    else CellularCoverageCatalog.byCode[record.code]?.let {
        Text(stringResource(cellularFullItemLabel(it.item)), style = MaterialTheme.typography.bodySmall)
    }
    if (status == null) {
        val state = when (manifest?.conversion?.state) {
            "running" -> CaptureHistoryStatus.Converting
            "failed" -> CaptureHistoryStatus.ConversionFailed
            "cancelled" -> CaptureHistoryStatus.ConversionCancelled
            "not_started" -> CaptureHistoryStatus.NotConverted
            else -> CaptureHistoryStatus.ConversionUnknown
        }
        CellularHistoryStatusLine(state)
    } else {
        CellularStatusLine(cellularRecordStatus(if (partial) "partially_parsed" else status.first.wire))
        if (status.second.isNotEmpty()) {
            val frames = status.second.map { cellularCount(it) }.joinToString()
            Text(stringResource(R.string.cell_status_record_frames, frames), style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun CellularRawRecordDetail(record: FullLogRecord, snapshot: List<RawSubscriptionSnapshot>?,
                                    archivedStatus: String?, modifier: Modifier) = key(record.recordId) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var offset by rememberSaveable { mutableIntStateOf(0) }
    val fieldsState = rememberLazyListState()
    val bytesState = rememberLazyListState()
    val parsed by produceState<CellularParseResult?>(null, record, snapshot) {
        // v4 uses the archived snapshot even when empty; only v3 lacks that snapshot.
        // Each record gets an independent parser, never an out-of-order session context.
        value = withContext(Dispatchers.Default) { CellularRecordParser(snapshot).parse(record) }
    }
    Column(modifier.testTag("cell_session_record_detail"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.cell_raw_record, record.recordId, "0x%04X".format(record.code), record.callbackBytes.size),
            style = MaterialTheme.typography.titleSmall)
        TabRow(selectedTabIndex = tab) {
            listOf(R.string.cell_live_fields, R.string.cell_live_bytes).forEachIndexed { index, label ->
                Tab(selected = tab == index, onClick = { tab = index }, text = { Text(stringResource(label)) })
            }
        }
        if (tab == 0) LazyColumn(state = fieldsState, modifier = Modifier.weight(1f).testTag("cell_session_fields")) {
            item {
                val result = parsed
                when {
                    result == null -> LinearProgressIndicator(Modifier.fillMaxWidth())
                    result.entries.isEmpty() -> Text(stringResource(R.string.cell_session_fields_empty))
                    else -> CellularRawParsedFields(result, archivedStatus)
                }
            }
        } else {
            val end = minOf(offset + 256, record.callbackBytes.size)
            Text(stringResource(R.string.cell_raw_hex, offset, (end - 1).coerceAtLeast(0), record.callbackBytes.size),
                style = MaterialTheme.typography.labelSmall)
            Row {
                TextButton(enabled = offset > 0, onClick = { offset = (offset - 256).coerceAtLeast(0) }) {
                    Text(stringResource(R.string.cell_live_previous_bytes))
                }
                TextButton(enabled = end < record.callbackBytes.size, onClick = { offset = end }) {
                    Text(stringResource(R.string.cell_raw_more_bytes))
                }
            }
            LazyColumn(state = bytesState, modifier = Modifier.weight(1f).testTag("cell_session_bytes")) {
                item {
                    Text(remember(record, offset) {
                        record.callbackBytes.sliceArray(offset until end).asList().chunked(8).joinToString("\n") { line ->
                            line.joinToString(" ") { "%02x".format(it.toInt() and 255) }
                        }
                    }, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

private suspend fun loadCellularCoverage(repository: CellularRawRepository, captureId: String): CellularArchiveCoverage =
    withContext(Dispatchers.IO) {
        val loading = currentCoroutineContext()
        repository.coverage(captureId) { !loading.isActive }
    }

private suspend fun reconvertCellularSession(repository: CellularRawRepository, captureId: String, onProgress: (Long?) -> Unit) {
    withContext(Dispatchers.IO) {
        val job = currentCoroutineContext()
        var last = 0L
        CellularLteConversion(repository).convert(captureId, onProgress = { count ->
            val now = android.os.SystemClock.elapsedRealtime()
            if (count == null || now - last >= 250) { last = now; onProgress(count) }
        }) { !job.isActive }
    }
}
