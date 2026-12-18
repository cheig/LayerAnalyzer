package com.example.layanalyzer.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.data.reference.clauseLines
import com.example.layanalyzer.data.reference.compareClauses
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.storage.*
import java.io.IOException
import kotlinx.coroutines.*

@Composable
internal fun ReferenceSectionTools(
    store: ReferenceDocumentStore, reader: ReferenceReadingLease, request: ReferenceReaderRequest,
    section: ReferenceReaderSection, anchor: String?
) = key(reader.identity, section.fileKey, anchor) {
    val location = section.fileKey + "#" + anchor.orEmpty()
    var saved by remember { mutableStateOf<ClauseAnnotation?>(null) }
    var failed by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf(false) }
    var comparing by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(location) {
        try {
            saved = store.annotation(reader.identity, location) ?: ClauseAnnotation(link = request.fieldLink.take(256))
        } catch (_: IOException) { failed = true }
    }
    val color = if (saved?.highlighted == true) MaterialTheme.colorScheme.tertiaryContainer else Color.Transparent
    Text(referenceHeading(section.id, section.title), Modifier.fillMaxWidth().background(color), style = MaterialTheme.typography.titleMedium)
    Row {
        TextButton({ editing = true }, enabled = saved != null) {
            Text(stringResource(R.string.reference_personal_note) + if (saved?.note.isNullOrEmpty()) "" else " •")
        }
        TextButton({ comparing = true }) { Text(stringResource(R.string.reference_compare)) }
    }
    if (failed) Text(stringResource(R.string.reference_note_error), color = MaterialTheme.colorScheme.error)
    if (editing) {
        var draft by remember { mutableStateOf(requireNotNull(saved)) }
        AlertDialog(onDismissRequest = { editing = false }, text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(draft.note, { draft = draft.copy(note = it.take(4096)) },
                    label = { Text(stringResource(R.string.reference_personal_note)) }, maxLines = 6)
                OutlinedTextField(draft.link, { draft = draft.copy(link = it.take(256)) },
                    label = { Text(stringResource(R.string.reference_frame_link)) })
                FilterChip(draft.highlighted, { draft = draft.copy(highlighted = !draft.highlighted) },
                    label = { Text(stringResource(R.string.reference_highlight)) })
            }
        }, confirmButton = {
            TextButton({
                val value = draft
                editing = false
                scope.launch {
                    try {
                        store.annotate(reader.identity, location, value)
                        saved = value
                        failed = false
                    } catch (_: IOException) { failed = true }
                }
            }) { Text(stringResource(R.string.reference_save_note)) }
        })
    }
    if (comparing) EditionDiff(store, reader, section) { comparing = false }
}

@Composable
private fun EditionDiff(store: ReferenceDocumentStore, reader: ReferenceReadingLease,
    section: ReferenceReaderSection, close: () -> Unit) {
    var editions by remember { mutableStateOf<List<ReferenceDocumentArtifact>?>(null) }
    var selected by remember { mutableStateOf<ReferenceDocumentArtifact?>(null) }
    var changes by remember { mutableStateOf<List<String>?>(null) }
    var error by remember { mutableIntStateOf(0) }
    LaunchedEffect(reader) {
        try {
            val current = store.historicalDocument(reader.identity)
            editions = store.storedDocuments().filter { it.sectionCount > 0 }.mapNotNull { it.descriptor }.filter {
                it.identity != reader.identity && !current?.specificationId.isNullOrBlank() &&
                    it.specificationId == current?.specificationId && it.publisher == current?.publisher
            }
        } catch (_: IOException) { editions = emptyList() }
    }
    LaunchedEffect(selected) {
        val doc = selected ?: return@LaunchedEffect
        error = 0
        changes = null
        try {
            store.withReader(doc.identity) { other ->
                val target = other?.uniqueSection(section.id) ?: return@withReader
                val first = reader.read(section.fileKey, 1024L * 1024) ?: return@withReader
                val second = other.read(target.fileKey, 1024L * 1024) ?: return@withReader
                changes = withContext(Dispatchers.Default) {
                    compareClauses(clauseLines(first, reader.format == "rfc_txt"), clauseLines(second, other.format == "rfc_txt"))
                }
                if (changes == null) error = R.string.reference_too_long
            }
        } catch (_: IOException) { error = R.string.reference_position_unverified }
        if (error == 0 && changes == null) error = R.string.reference_no_edition
    }
    AlertDialog(onDismissRequest = close, title = { Text("− " + reader.identity.editionId + " " + referenceHeading(section.id, section.title, marked = true)) },
        confirmButton = { TextButton(close) { Text(stringResource(R.string.close)) } }, text = {
            LazyColumn(Modifier.heightIn(max = 480.dp)) {
                if (editions == null) item { CircularProgressIndicator() }
                if (editions?.isEmpty() == true) item { Text(stringResource(R.string.reference_no_edition)) }
                items(editions.orEmpty()) { doc ->
                    FilterChip(selected == doc, { selected = doc }, label = { Text("+ " + doc.identity.editionId + " " + doc.version) })
                }
                if (error != 0) item { Text(stringResource(error)) }
                else if (selected != null && changes == null) item { CircularProgressIndicator() }
                else if (changes?.isEmpty() == true) item { Text(stringResource(R.string.reference_unchanged)) }
                items(changes.orEmpty()) { line ->
                    Text(line, Modifier.fillMaxWidth().background(if (line.startsWith('+'))
                        MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer).padding(4.dp))
                }
            }
        })
}

/** Unnumbered RFC 768 titles use stable keys only inside the index. */
internal fun referenceHeading(id: String?, title: String?, marked: Boolean = false): String {
    if (id?.startsWith("rfc768-") == true) return title.orEmpty()
    val number = if (marked && id != null) "§$id" else id
    return listOfNotNull(number, title).joinToString(" ")
}
