package com.example.layanalyzer.ui.components

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.text.format.Formatter
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModelProvider
import com.example.layanalyzer.R
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalogRefreshStatus
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentPart
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import com.example.layanalyzer.viewmodel.ReferenceDocumentLibraryViewModel
import com.example.layanalyzer.viewmodel.ReferenceLibraryDocument
import com.example.layanalyzer.viewmodel.referenceLibraryGroups
import kotlinx.coroutines.launch

internal class ProtocolDocumentLibraryActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val model = ViewModelProvider(this)[ReferenceDocumentLibraryViewModel::class.java]
        setContent { LayerAnalyzerTheme { ProtocolDocumentLibraryScreen(model, ::finish) } }
    }

    companion object {
        fun open(context: Context) = context.startActivity(Intent(context, ProtocolDocumentLibraryActivity::class.java))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProtocolDocumentLibraryScreen(model: ReferenceDocumentLibraryViewModel, onClose: () -> Unit) {
    val context = LocalContext.current
    val snapshot by model.library.collectAsState()
    val notice by model.message.collectAsState()
    val checking by model.checkingCatalog.collectAsState()
    val catalogResult by model.catalogResult.collectAsState()
    val mirror by model.mirror.collectAsState()
    val pins by model.pins.collectAsState()
    var query by rememberSaveable { mutableStateOf("") }
    var protocol by rememberSaveable { mutableStateOf<String?>(null) }
    var showBookmarks by rememberSaveable { mutableStateOf(false) }
    var showMirror by rememberSaveable { mutableStateOf(false) }
    Surface(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(stringResource(R.string.reference_library), Modifier.weight(1f).padding(top = 10.dp),
                    style = MaterialTheme.typography.titleLarge)
                TextButton(onClick = onClose) { Text(stringResource(R.string.close)) }
            }
            val library = snapshot
            val documents = library?.documents.orEmpty()
            val protocols = remember(documents) { documents.flatMap { it.protocols }.distinct().sorted() }
            val selectedProtocol = protocol?.takeIf { it in protocols }
            val groups = remember(documents, selectedProtocol, query) {
                referenceLibraryGroups(documents, selectedProtocol, query)
            }
            ReferenceLibraryLayout(Modifier.fillMaxWidth().weight(1f), controls = {
                Column {
                    if (model.distributionEnabled) {
                        FlowRow {
                            TextButton(enabled = !checking, onClick = model::refreshCatalog) {
                                Text(stringResource(if (checking) R.string.reference_catalog_checking else R.string.reference_catalog_check))
                            }
                            TextButton(enabled = !checking, onClick = { showMirror = true }) {
                                Text(stringResource(R.string.reference_catalog_mirror))
                            }
                        }
                        val result = when (catalogResult) {
                            ReferenceCatalogRefreshStatus.Updated -> R.string.reference_catalog_updated
                            ReferenceCatalogRefreshStatus.Unchanged -> R.string.reference_catalog_unchanged
                            ReferenceCatalogRefreshStatus.Failed -> R.string.reference_catalog_refresh_failed
                            ReferenceCatalogRefreshStatus.Throttled, null -> null
                        }
                        result?.let { Text(stringResource(it), style = MaterialTheme.typography.bodySmall) }
                    }
                    notice?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }

                    if (library != null) {
                        val usage = library.storage
                        fun bytes(count: Long) = Formatter.formatShortFileSize(context, count)
                        Text(stringResource(R.string.reference_storage_usage, bytes(usage.sourceBytes), bytes(usage.sectionBytes),
                            bytes(usage.databaseBytes), bytes(usage.cacheBytes)), style = MaterialTheme.typography.bodySmall)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            FilterChip(selected = !showBookmarks, onClick = { showBookmarks = false },
                                label = { Text(stringResource(R.string.reference_documents)) })
                            FilterChip(selected = showBookmarks, onClick = { showBookmarks = true },
                                label = { Text(stringResource(R.string.reference_bookmarks)) })
                        }
                        if (!showBookmarks) {
                            OutlinedTextField(value = query, onValueChange = { query = it.take(128) },
                                modifier = Modifier.fillMaxWidth(), singleLine = true,
                                label = { Text(stringResource(R.string.reference_library_filter)) })
                            if (protocols.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                FilterChip(selected = selectedProtocol == null, onClick = { protocol = null },
                                    label = { Text(stringResource(R.string.reference_all_protocols)) })
                                for (item in protocols) FilterChip(selected = selectedProtocol == item, onClick = { protocol = item },
                                    label = { Text(item.uppercase()) })
                            }
                            for ((family, edition) in pins) if (library.documents.none { family.substringBefore('/') in it.protocols && it.identity.editionId == edition }) {
                                TextButton(onClick = { model.setPin(family, null) }) {
                                    Text(stringResource(R.string.reference_clear_pin, family))
                                }
                            }
                        }
                    }
                }
            }) {
                if (library == null) {
                    if (notice == null) item { CircularProgressIndicator() }
                    return@ReferenceLibraryLayout
                }
                if (showBookmarks) {
                    if (library.bookmarks.isEmpty()) item { Text(stringResource(R.string.reference_bookmarks_empty)) }
                    items(library.bookmarks, key = { it.id }) { bookmark ->
                        val request = bookmark.readerRequest()
                        val location = bookmark.position
                        Row(Modifier.fillMaxWidth()) {
                            TextButton(onClick = { ProtocolDocumentActivity.open(context, request) },
                                modifier = Modifier.weight(1f)) {
                                val label = location.pageIndex?.let { stringResource(R.string.reference_bookmarked_page, it + 1) }
                                    ?: referenceHeading(location.sectionId, location.sectionTitle)
                                Text(listOf(bookmark.title, bookmark.version, label).filter { it.isNotBlank() }.joinToString(" · "))
                            }
                            TextButton(onClick = { model.removeBookmark(bookmark.id) }) { Text(stringResource(R.string.delete)) }
                        }
                    }
                } else {
                    if (groups.isEmpty()) item { Text(stringResource(R.string.reference_library_empty)) }
                    for (group in groups) {
                        item(key = group.key) {
                            Surface(
                                modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                                shape = MaterialTheme.shapes.small,
                                color = MaterialTheme.colorScheme.primaryContainer
                            ) {
                                Text(group.heading, Modifier.semantics { heading() }.padding(horizontal = 12.dp, vertical = 8.dp),
                                    style = MaterialTheme.typography.titleSmall)
                            }
                        }
                        items(group.rows, key = { it.identity.toString() }) { row ->
                            ReferenceLibraryRow(model, group.heading, row, pins)
                        }
                    }
                }
            }
        }
    }
    if (showMirror) ReferenceCatalogMirrorDialog(mirror, onSave = model::updateMirror, onClose = { showMirror = false })
}

@Composable
private fun ReferenceLibraryLayout(
    modifier: Modifier,
    controls: @Composable () -> Unit,
    content: LazyListScope.() -> Unit
) {
    BoxWithConstraints(modifier) {
        if (maxWidth >= 660.dp) {
            Row(Modifier.fillMaxSize(), horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                Column(Modifier.width(300.dp).verticalScroll(rememberScrollState())) { controls() }
                LazyColumn(Modifier.weight(1f), content = content)
            }
        } else {
            LazyColumn(Modifier.fillMaxSize()) {
                item(key = "library-controls") { controls() }
                content()
            }
        }
    }
}

@Composable
private fun ReferenceCatalogMirrorDialog(initial: String, onSave: (String) -> Boolean, onClose: () -> Unit) {
    var draft by rememberSaveable { mutableStateOf(initial) }
    var invalid by rememberSaveable { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = onClose, title = { Text(stringResource(R.string.reference_catalog_mirror)) },
        text = {
            OutlinedTextField(value = draft, onValueChange = {
                draft = it.take(2048)
                invalid = false
            }, singleLine = true, isError = invalid, label = { Text(stringResource(R.string.reference_catalog_mirror_address)) },
                supportingText = {
                    Text(stringResource(if (invalid) R.string.reference_catalog_mirror_invalid else R.string.reference_catalog_mirror_default))
                })
        },
        dismissButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.cancel)) } },
        confirmButton = {
            TextButton(onClick = {
                if (onSave(draft)) onClose() else invalid = true
            }) { Text(stringResource(R.string.save)) }
        }
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReferenceLibraryRow(
    model: ReferenceDocumentLibraryViewModel, heading: String, row: ReferenceLibraryDocument, pins: Map<String, String>
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val active by model.activeDownloads.collectAsState()
    val requests by model.requested.collectAsState()
    val finished by model.lastDownload.collectAsState()
    val progress = active[row.identity]?.collectAsState()?.value ?: finished[row.identity]
    val busy = progress?.terminal == false || row.identity in requests
    val rawBytes = row.installed?.sourceBytes ?: 0L
    val sections = row.installed?.sectionCount ?: 0
    val mode = row.installed?.mode
    val source = row.descriptor
    val canRead = sections > 0 || (mode == ReferenceOpenMode.Pdf && rawBytes > 0)
    val rebuild = rawBytes > 0 && mode == ReferenceOpenMode.Sections && sections == 0
    val canDownload = source != null && model.distributionEnabled && (rebuild || rawBytes == 0L && source.downloadAvailable)
    val label = row.label.ifBlank { row.identity.artifactSha256.take(8) }
    val description = "$heading · $label"
    var delete by remember { mutableStateOf<ReferenceDocumentPart?>(null) }
    var expanded by remember { mutableStateOf(false) }
    Row(
        Modifier.fillMaxWidth().padding(start = 12.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(label, style = MaterialTheme.typography.titleSmall)
                if (row.recommended) {
                    Surface(shape = MaterialTheme.shapes.extraSmall, color = MaterialTheme.colorScheme.primary) {
                        Text(stringResource(R.string.reference_library_recommended),
                            Modifier.padding(horizontal = 6.dp, vertical = 2.dp), style = MaterialTheme.typography.labelMedium)
                    }
                }
                if (row.protocols.any { (pins[model.pinKey(it, row.identity.editionId)] ?: pins[it]) == row.identity.editionId }) {
                    Text(stringResource(R.string.reference_edition_pinned), style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary)
                }
            }
            val status = if (rawBytes == 0L && sections == 0 && source?.downloadAvailable == true) {
                stringResource(R.string.reference_library_not_downloaded,
                    Formatter.formatShortFileSize(context, source.download.downloadBytes.toLong()))
            } else {
                stringResource(R.string.reference_library_document_status, row.identity.indexRevision,
                    Formatter.formatShortFileSize(context, rawBytes), sections)
            }
            Text(status, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            progress?.let { Text(referenceDownloadLabel(it), style = MaterialTheme.typography.bodySmall) }
            if (source?.downloadAvailable == false) Text(stringResource(R.string.reference_source_unavailable))
        }
        if (canRead) {
            TextButton(onClick = { ProtocolDocumentActivity.open(context, ReferenceReaderRequest(row.identity, row.title, row.version)) }) {
                Text(stringResource(R.string.reference_read_offline))
            }
        }
        if (row.identity in requests) {
            TextButton(onClick = { model.cancel(row.identity) }) { Text(stringResource(R.string.cancel)) }
        } else if (!canRead && !busy && canDownload && source != null) {
            TextButton(onClick = { model.download(source) }) {
                Text(stringResource(if (rebuild) R.string.reference_restore_sections else R.string.reference_library_download))
            }
        }
        if (row.protocols.isNotEmpty() || rawBytes > 0 || sections > 0) Box {
            IconButton(onClick = { expanded = true }) {
                Icon(Icons.Default.MoreVert, stringResource(R.string.reference_library_actions, description))
            }
            DropdownMenu(expanded, onDismissRequest = { expanded = false }) {
                for (protocol in row.protocols.sorted()) {
                    val key = model.pinKey(protocol, row.identity.editionId).takeIf { it in pins } ?: protocol
                    val pinned = pins[key] == row.identity.editionId
                    DropdownMenuItem(
                        text = { Text(stringResource(if (pinned) R.string.reference_clear_pin else R.string.reference_pin_version, protocol.uppercase())) },
                        onClick = {
                            expanded = false
                            model.setPin(if (pinned) key else protocol, row.identity.editionId.takeUnless { pinned })
                        }
                    )
                }
                if (canRead && !busy && canDownload && source != null) {
                    DropdownMenuItem(text = { Text(stringResource(R.string.reference_download_document,
                        Formatter.formatShortFileSize(context, source.download.downloadBytes.toLong()))) },
                        onClick = { expanded = false; model.download(source) })
                }
                if (rawBytes > 0) {
                    DropdownMenuItem(text = { Text(stringResource(R.string.reference_open_original)) }, onClick = {
                        expanded = false
                        scope.launch { openReferenceOriginal(context, model.store, row.identity) }
                    })
                    DropdownMenuItem(text = { Text(stringResource(R.string.reference_remove_original)) },
                        enabled = !busy, onClick = { expanded = false; delete = ReferenceDocumentPart.Source })
                }
                if (sections > 0) {
                    DropdownMenuItem(text = { Text(stringResource(R.string.reference_remove_sections)) },
                        enabled = !busy, onClick = { expanded = false; delete = ReferenceDocumentPart.Sections })
                }
            }
        }
    }
    HorizontalDivider(Modifier.padding(start = 12.dp))
    delete?.let { part ->
        val action = if (part == ReferenceDocumentPart.Source) R.string.reference_remove_original else R.string.reference_remove_sections
        AlertDialog(onDismissRequest = { delete = null },
            title = { Text(stringResource(action)) }, text = { Text(description) },
            confirmButton = {
                TextButton(onClick = {
                    model.remove(row.identity, part)
                    delete = null
                }) { Text(stringResource(R.string.delete)) }
            },
            dismissButton = { TextButton(onClick = { delete = null }) { Text(stringResource(R.string.cancel)) } })
    }
}
