package com.example.layanalyzer.ui.components

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.LayerAnalyzerApplication
import com.example.layanalyzer.R
import com.example.layanalyzer.data.reference.ReferenceSearchPage
import com.example.layanalyzer.data.reference.ReferenceSearchQuery
import com.example.layanalyzer.data.reference.ReferenceSearchRepository
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalogRepository
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.io.IOException
import kotlinx.coroutines.delay

internal class ProtocolReferenceSearchActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val request = intent.readerRequest() ?: run { finish(); return }
        val application = application as LayerAnalyzerApplication
        setContent {
            LayerAnalyzerTheme {
                ProtocolReferenceSearchScreen(application.protocolReferenceDocuments, application.protocolReferenceCatalog,
                    request, intent.getStringExtra("query").orEmpty(), intent.getStringExtra("fieldName"),
                    intent.getStringExtra("ieName"), intent.getStringExtra("parentMessage"), onClose = ::finish)
            }
        }
    }

    companion object {
        fun open(context: Context, request: ReferenceReaderRequest, query: String, fieldName: String? = null,
            ieName: String? = null, parentMessage: String? = null) {
            context.startActivity(ProtocolDocumentActivity.intent(context, request)
                .setClass(context, ProtocolReferenceSearchActivity::class.java).putExtra("query", query)
                .putExtra("fieldName", fieldName).putExtra("ieName", ieName).putExtra("parentMessage", parentMessage))
        }
    }
}

@Composable
internal fun ProtocolReferenceSearchScreen(
    store: ReferenceDocumentStore, catalog: ReferenceCatalogRepository?, request: ReferenceReaderRequest,
    initialQuery: String, fieldName: String? = null, ieName: String? = null, parentMessage: String? = null,
    onClose: () -> Unit, onOpen: ((ReferenceReaderRequest) -> Unit)? = null
) {
    val context = LocalContext.current
    val repository = remember(store) { ReferenceSearchRepository(store) }
    var text by rememberSaveable { mutableStateOf(initialQuery.take(512)) }
    var protocolScope by rememberSaveable { mutableStateOf(false) }
    var offset by rememberSaveable(text, protocolScope) { mutableStateOf(0) }
    val documents by produceState<List<ReferenceDocumentArtifact>>(emptyList(), catalog, request.identity) {
        val data = catalog?.catalog()
        val route = data?.routes?.values?.singleOrNull { request.identity.editionId in it.editionIds }
        value = data?.documents?.values?.filter { it.identity == request.identity ||
            route != null && it.identity.editionId in route.editionIds }.orEmpty()
    }
    val indexes = if (protocolScope && documents.isNotEmpty()) documents.map { it.identity }.distinct().take(128)
        else listOf(request.identity)
    val query = ReferenceSearchQuery(text, indexes, request.identity, fieldName, ieName, parentMessage, offset)
    val state by produceState<SearchState>(SearchState.Loading, repository, query) {
        value = SearchState.Loading
        delay(200)
        value = try { SearchState.Ready(repository.search(query)) } catch (_: IOException) { SearchState.Unavailable }
    }
    Surface(Modifier.fillMaxSize()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row {
                Text("${request.title} ${request.version}", Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                TextButton(onClick = onClose) { Text(stringResource(R.string.close)) }
            }
            OutlinedTextField(text, { text = it.take(512) }, label = { Text(stringResource(R.string.search)) },
                modifier = Modifier.fillMaxWidth(), singleLine = true)
            if (documents.size > 1) Row {
                TextButton(onClick = { protocolScope = false }, enabled = protocolScope) {
                    Text(stringResource(R.string.reference_search_document))
                }
                TextButton(onClick = { protocolScope = true }, enabled = !protocolScope) {
                    Text(stringResource(R.string.reference_search_protocol))
                }
            }
            when (val current = state) {
                SearchState.Loading -> CircularProgressIndicator()
                SearchState.Unavailable -> Text(stringResource(R.string.reference_search_unavailable))
                is SearchState.Ready -> {
                    val page = current.page
                    if (page.availableIndexes.isEmpty()) Text(stringResource(R.string.reference_body_missing))
                    else if (page.results.isEmpty()) Text(stringResource(if (text.isBlank())
                        R.string.reference_search_prompt else R.string.reference_search_empty))
                    LazyColumn(Modifier.weight(1f)) {
                        items(page.results, key = { "${it.identity}:${it.chunkId}" }) { result ->
                            val document = documents.singleOrNull { it.identity == result.identity }
                            Column(Modifier.fillMaxWidth().clickable {
                                val target = if (document == null) request.copy(sectionId = result.sectionId,
                                    sectionTitle = result.sectionTitle, fileKey = result.chunkId, anchor = null,
                                    pageIndex = null, expectedSliceSha256 = null)
                                else ReferenceReaderRequest(document, result.sectionId, result.sectionTitle, result.chunkId)
                                if (onOpen != null) onOpen(target) else ProtocolDocumentActivity.open(context, target)
                            }.padding(vertical = 12.dp)) {
                                Text(referenceHeading(result.sectionId, result.sectionTitle), style = MaterialTheme.typography.titleMedium)
                                Text("${document?.title ?: request.title} ${document?.version ?: request.version}",
                                    style = MaterialTheme.typography.bodySmall)
                                Text(highlightReferenceSnippet(result.snippet,
                                    SpanStyle(background = MaterialTheme.colorScheme.tertiaryContainer)))
                            }
                        }
                    }
                    Row {
                        TextButton(onClick = { offset = (offset - query.limit).coerceAtLeast(0) }, enabled = offset > 0) {
                            Text(stringResource(R.string.reference_previous_page))
                        }
                        TextButton(onClick = { offset += query.limit }, enabled = page.hasMore) {
                            Text(stringResource(R.string.reference_next_page))
                        }
                    }
                }
            }
        }
    }
}

private sealed interface SearchState {
    data object Loading : SearchState
    data object Unavailable : SearchState
    data class Ready(val page: ReferenceSearchPage) : SearchState
}

internal fun highlightReferenceSnippet(snippet: String, style: SpanStyle) = buildAnnotatedString {
    var start: Int? = null
    for (char in snippet) when (char) {
        '\u0001' -> start = length
        '\u0002' -> { start?.let { addStyle(style, it, length) }; start = null }
        else -> append(char)
    }
}
