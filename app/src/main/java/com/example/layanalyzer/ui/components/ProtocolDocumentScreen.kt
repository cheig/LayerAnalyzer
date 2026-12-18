package com.example.layanalyzer.ui.components

import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import android.view.ViewGroup
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.example.layanalyzer.R
import com.example.layanalyzer.data.reference.download.ReferenceDownloadManager
import com.example.layanalyzer.data.reference.download.ReferenceDownloadState
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalogRepository
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.storage.ReferenceBookmarkPosition
import com.example.layanalyzer.data.reference.storage.REFERENCE_READER_KEY
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import com.example.layanalyzer.data.reference.storage.ReferenceReadingLease
import java.io.File
import java.io.IOException
import java.util.Locale
import kotlin.math.roundToInt
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun ProtocolDocumentScreen(
    store: ReferenceDocumentStore, request: ReferenceReaderRequest, onClose: () -> Unit,
    repository: ReferenceCatalogRepository? = null,
    downloads: ReferenceDownloadManager? = null,
    onVisible: () -> Unit = {}
) {
    var reopen by remember { mutableStateOf(0) }
    var loading by remember(store, request.identity) { mutableStateOf(true) }
    val reader by produceState<ReferenceReadingLease?>(null, store, request.identity, reopen) {
        value = null
        loading = true
        try {
            store.withReader(request.identity) {
                value = it
                loading = false
                awaitCancellation()
            }
        } catch (_: IOException) { loading = false }
    }
    Surface(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            val context = LocalContext.current
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("${request.title} ${request.version}", Modifier.weight(1f).padding(top = 10.dp),
                    style = MaterialTheme.typography.titleLarge)
                TextButton(onClick = { ProtocolReferenceSearchActivity.open(context, request.copy(expectedSliceSha256 = null), "") }) {
                    Text(stringResource(R.string.search))
                }
                TextButton(onClick = onClose) { Text(stringResource(R.string.close)) }
            }
            val document = reader
            when {
                loading -> CircularProgressIndicator()
                document == null -> MissingReferenceDocument(store, request, repository, downloads) { reopen++ }
                document.mode == ReferenceOpenMode.Sections -> SectionReader(store, document, request, onVisible)
                request.expectedSliceSha256 != null -> Text(stringResource(R.string.reference_position_unverified))
                document.mode == ReferenceOpenMode.Pdf && document.source != null ->
                    PdfReferenceReader(store, document.source, request, onVisible)
                else -> {
                    Text(stringResource(R.string.reference_external_only))
                    val scope = rememberCoroutineScope()
                    TextButton(onClick = { scope.launch { openReferenceOriginal(context, store, request.identity) } }) {
                        Text(stringResource(R.string.reference_open_original))
                    }
                }
            }
        }
    }
}

internal class ProtocolReferenceRestoreViewModel : ViewModel() {
    private val jobs = mutableMapOf<ReferenceIndexIdentity, Job>()
    private val states = MutableStateFlow<Map<ReferenceIndexIdentity, ReferenceDownloadState>>(emptyMap())

    fun stateFor(): StateFlow<Map<ReferenceIndexIdentity, ReferenceDownloadState>> = states

    fun isRecovering(identity: ReferenceIndexIdentity): Boolean =
        jobs[identity]?.isActive == true

    fun start(
        document: ReferenceDocumentArtifact,
        downloads: ReferenceDownloadManager,
        onRestored: () -> Unit
    ) {
        val identity = document.identity
        if (jobs[identity]?.isActive == true) return
        jobs[identity] = viewModelScope.launch {
            try {
                downloads.request(document).use { download ->
                    val observer = launch {
                        download.state.collect { progress ->
                            states.value += (identity to progress)
                        }
                    }
                    try {
                        val terminal = download.await()
                        states.value += (identity to terminal)
                        if (terminal.phase == ReferenceInstallPhase.Ready) onRestored()
                    } finally {
                        observer.cancel()
                    }
                }
            } finally {
                jobs.remove(identity)
            }
        }
    }

    fun cancel(identity: ReferenceIndexIdentity) {
        jobs.remove(identity)?.cancel()
        states.value += (identity to ReferenceDownloadState(ReferenceInstallPhase.Cancelled))
    }

    override fun onCleared() {
        jobs.values.forEach { it.cancel() }
        jobs.clear()
    }
}

@Composable
private fun MissingReferenceDocument(
    store: ReferenceDocumentStore,
    request: ReferenceReaderRequest,
    repository: ReferenceCatalogRepository?,
    downloads: ReferenceDownloadManager?,
    onRestored: () -> Unit
) {
    Text(stringResource(R.string.reference_body_missing))
    request.sectionId?.let { Text(referenceHeading(it, request.sectionTitle, marked = true)) }
    Text(stringResource(R.string.reference_saved_identity, request.identity.editionId, request.identity.indexRevision,
        request.identity.artifactSha256), style = MaterialTheme.typography.bodySmall)
    if (repository == null || downloads == null) return
    val target by produceState<ReferenceRestoreTarget?>(null, request.identity) {
        value = try {
            val document = repository.cachedCatalog()?.documents?.get(request.identity) ?: store.historicalDocument(request.identity)
            ReferenceRestoreTarget(document, store.withSource(request.identity) { true } == true)
        } catch (_: IOException) {
            ReferenceRestoreTarget(null, false)
        }
    }
    val available = target ?: return
    val document = available.document
    if (document == null || !available.local && !document.downloadAvailable) {
        Text(stringResource(R.string.reference_source_unavailable))
        return
    }
    val restoreOwner = LocalViewModelStoreOwner.current
    val hostModel = restoreOwner?.let {
        viewModel(viewModelStoreOwner = it, key = "protocol-reference-restore") { ProtocolReferenceRestoreViewModel() }
    }
    val scope = rememberCoroutineScope()
    var localJob by remember(request.identity) { mutableStateOf<Job?>(null) }
    var localRecovering by remember(request.identity) { mutableStateOf(false) }
    var localState by remember(request.identity) { mutableStateOf<ReferenceDownloadState?>(null) }
    val hostedStates by hostModel?.stateFor()?.collectAsState()
        ?: remember { mutableStateOf(emptyMap<ReferenceIndexIdentity, ReferenceDownloadState>()) }
    val state = if (hostModel != null) hostedStates[request.identity] else localState
    val recovering = if (hostModel != null) {
        hostModel.isRecovering(request.identity) || state?.terminal == false
    } else localRecovering
    val latestOnRestored by rememberUpdatedState(onRestored)
    LaunchedEffect(state?.phase) {
        if (hostModel != null && state?.phase == ReferenceInstallPhase.Ready) latestOnRestored()
    }
    state?.let { Text(referenceDownloadLabel(it), style = MaterialTheme.typography.bodySmall) }
    if (recovering) {
        TextButton(onClick = {
            if (hostModel != null) {
                hostModel.cancel(request.identity)
            } else {
                localJob?.cancel()
                localState = ReferenceDownloadState(ReferenceInstallPhase.Cancelled)
            }
        }) { Text(stringResource(R.string.cancel)) }
    } else {
        TextButton(onClick = {
            if (hostModel != null) {
                hostModel.start(document, downloads) { latestOnRestored() }
            } else {
                localRecovering = true
                localJob = scope.launch {
                    try {
                        downloads.request(document).use { download ->
                            val observer = launch { download.state.collect { localState = it } }
                            try {
                                localState = download.await()
                                if (localState?.phase == ReferenceInstallPhase.Ready) latestOnRestored()
                            } finally {
                                observer.cancel()
                            }
                        }
                    } finally {
                        localRecovering = false
                    }
                }
            }
        }) {
            Text(stringResource(if (available.local) R.string.reference_restore_sections else R.string.reference_redownload_same))
        }
    }
}

private data class ReferenceRestoreTarget(
    val document: ReferenceDocumentArtifact?,
    val local: Boolean
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SectionReader(
    store: ReferenceDocumentStore, reader: ReferenceReadingLease, request: ReferenceReaderRequest, onVisible: () -> Unit
) {
    val initial = when {
        request.fileKey != null -> reader.section(request.fileKey)
        request.sectionId != null -> reader.uniqueSection(request.sectionId)
        else -> reader.sections.firstOrNull()
    }
    if (request.expectedSliceSha256 != null &&
        (initial == null || initial.id != request.sectionId ||
            request.expectedSliceSha256 != if (reader.format == "rfc_txt") initial.textSha256 else initial.htmlSha256)
    ) {
        Text(stringResource(R.string.reference_position_unverified))
        return
    }
    var stack by rememberSaveable {
        val target = initial?.fileKey?.let { key ->
            request.anchor?.takeIf(REFERENCE_READER_KEY::matches)?.let { "$key#$it" } ?: key
        }
        mutableStateOf(arrayListOf<String>().apply { if (target != null) add(target) })
    }
    var contents by rememberSaveable { mutableStateOf(false) }
    var zoom by rememberSaveable { mutableStateOf(100) }
    var missingLink by rememberSaveable { mutableStateOf(false) }
    val position = stack.lastOrNull()
    val section = position?.substringBefore('#')?.let(reader::section)
    val anchor = position?.substringAfter('#', "")?.takeIf(String::isNotEmpty)
    val index = reader.sections.indexOf(section)
    val clipboard = LocalClipboardManager.current
    fun navigate(key: String, fragment: String? = null) {
        val address = if (fragment == null) key else "$key#$fragment"
        if (address != position) stack = ArrayList(stack.takeLast(63)).apply { add(address) }
        contents = false
        missingLink = false
    }
    fun back() {
        if (contents) contents = false
        else stack = ArrayList(stack.dropLast(1))
        missingLink = false
    }
    BackHandler(enabled = contents || stack.size > 1, onBack = ::back)
    FlowRow {
        TextButton(enabled = contents || stack.size > 1, onClick = ::back) { Text(stringResource(R.string.back)) }
        TextButton(onClick = { contents = !contents }) { Text(stringResource(R.string.reference_contents)) }
        TextButton(enabled = index > 0, onClick = { navigate(reader.sections[index - 1].fileKey) }) {
            Text(stringResource(R.string.reference_previous_section))
        }
        TextButton(enabled = index >= 0 && index < reader.sections.lastIndex,
            onClick = { navigate(reader.sections[index + 1].fileKey) }) {
            Text(stringResource(R.string.reference_next_section))
        }
    }
    if (contents) {
        LazyColumn {
            items(reader.sections, key = { it.fileKey }) { item ->
                TextButton(onClick = { navigate(item.fileKey) }, modifier = Modifier.fillMaxWidth()
                    .padding(start = (8 * item.level.coerceIn(0, 5)).dp)) { Text(referenceHeading(item.id, item.title)) }
            }
        }
        return
    }
    if (section == null) {
        Text(stringResource(R.string.reference_position_unverified))
        return
    }
    ReferenceSectionTools(store, reader, request, section, anchor)
    FlowRow {
        TextButton(enabled = zoom > 75, onClick = { zoom -= 25 }) { Text(stringResource(R.string.reference_smaller_text)) }
        TextButton(enabled = zoom < 200, onClick = { zoom += 25 }) { Text(stringResource(R.string.reference_larger_text)) }
        TextButton(onClick = {
            clipboard.setText(AnnotatedString("${request.title} ${request.version} " +
                referenceHeading(section.id, section.title, marked = true) +
                (anchor?.let { " #$it" } ?: "")))
        }) { Text(stringResource(R.string.reference_copy_location)) }
        ReferenceBookmarkButton(store, request, ReferenceBookmarkPosition(section.fileKey, section.id, section.title, anchor))
    }
    if (missingLink) Text(stringResource(R.string.reference_position_unverified))
    key(reader, position) {
        val page by produceState<SectionPage>(SectionPage.Loading) {
            value = reader.read(section.fileKey)?.let(SectionPage::Content) ?: SectionPage.Unavailable
        }
        when (val current = page) {
            SectionPage.Loading -> CircularProgressIndicator()
            SectionPage.Unavailable -> Text(stringResource(R.string.reference_position_unverified))
            is SectionPage.Content -> if (reader.format == "rfc_txt") {
                LaunchedEffect(current) { onVisible() }
                SelectionContainer {
                    Text(current.raw, Modifier.fillMaxSize().verticalScroll(rememberScrollState())
                        .horizontalScroll(rememberScrollState()), softWrap = false, fontFamily = FontFamily.Monospace,
                        fontSize = MaterialTheme.typography.bodyMedium.fontSize * (zoom / 100f))
                }
            } else {
                HtmlReferenceSection(reader, section.fileKey, current.raw, anchor, zoom, follow = { link ->
                    val target = reader.uniqueSection(link.sectionId)
                    if (target == null) missingLink = true else navigate(target.fileKey, link.anchor)
                }, onVisible = onVisible)
            }
        }
    }
}

@Composable
private fun ReferenceBookmarkButton(store: ReferenceDocumentStore, request: ReferenceReaderRequest, position: ReferenceBookmarkPosition) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var saved by remember(request.identity, position) { mutableStateOf(false) }
    TextButton(enabled = !saved, onClick = {
        scope.launch {
            try {
                store.saveBookmark(request.identity, request.title, request.version, position)
                saved = true
            } catch (_: IOException) {
                Toast.makeText(context, R.string.reference_library_storage_error, Toast.LENGTH_SHORT).show()
            }
        }
    }) { Text(stringResource(if (saved) R.string.reference_bookmark_saved else R.string.reference_add_bookmark)) }
}

private sealed interface SectionPage {
    data object Loading : SectionPage
    data object Unavailable : SectionPage
    data class Content(val raw: String) : SectionPage
}

@Composable
private fun HtmlReferenceSection(
    reader: ReferenceReadingLease, fileKey: String, html: String, anchor: String?, zoom: Int,
    follow: (ReferenceSectionLink) -> Unit, onVisible: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val textZoom = (zoom * LocalDensity.current.fontScale).roundToInt()
    val followCurrent by rememberUpdatedState(follow)
    val notifyVisible by rememberUpdatedState(onVisible)
    key(colors.background, colors.onBackground, colors.primary) {
        val rendered by produceState<ByteArray?>(null) {
            value = withContext(Dispatchers.Default) {
                offlineReferenceHtml(html, reader.anchorSections, colors.background.css(),
                    colors.onBackground.css(), colors.primary.css(), colors.background.luminance() < 0.5f)
            }
        }
        val bytes = rendered
        if (bytes != null) AndroidView(
            factory = { context ->
                val client = OfflineReferenceWebClient(fileKey, bytes, reader::media,
                    { followCurrent(it) }, { notifyVisible() })
                offlineReferenceWebView(context, client).apply {
                    settings.textZoom = textZoom
                    loadUrl(client.url(anchor))
                }
            },
            modifier = Modifier.fillMaxSize(),
            update = { it.settings.textZoom = textZoom },
            onRelease = {
                it.stopLoading()
                it.webViewClient = WebViewClient()
                (it.parent as? ViewGroup)?.removeView(it)
                it.destroy()
            }
        )
    }
}

private fun Color.css() = String.format(Locale.ROOT, "#%06x", toArgb() and 0xffffff)

@Composable
private fun PdfReferenceReader(store: ReferenceDocumentStore, file: File, request: ReferenceReaderRequest, onVisible: () -> Unit) {
    var page by rememberSaveable { mutableStateOf(request.pageIndex ?: 0) }
    val result = key(file, page) {
        val rendered by produceState<PdfReferencePage?>(null) {
            value = withContext(Dispatchers.IO) { renderReferencePdfPage(file, page) }
        }
        rendered
    }
    request.sectionId?.let { Text(referenceHeading(it, request.sectionTitle, marked = true), style = MaterialTheme.typography.titleMedium) }
    when (val loaded = result) {
        null -> CircularProgressIndicator()
        PdfReferencePage.Unavailable -> Text(stringResource(R.string.reference_position_unverified))
        is PdfReferencePage.Ready -> {
            LaunchedEffect(loaded) { onVisible() }
            ReferenceBookmarkButton(store, request, ReferenceBookmarkPosition(
                sectionId = request.sectionId, sectionTitle = request.sectionTitle, pageIndex = page))
            Row {
                TextButton(onClick = { if (page > 0) page-- }, enabled = page > 0) {
                    Text(stringResource(R.string.reference_previous_page))
                }
                Text(stringResource(R.string.reference_page_number, page + 1, loaded.pageCount), Modifier.padding(12.dp))
                TextButton(onClick = { if (page < loaded.pageCount - 1) page++ }, enabled = page < loaded.pageCount - 1) {
                    Text(stringResource(R.string.reference_next_page))
                }
            }
            Image(loaded.bitmap.asImageBitmap(), stringResource(R.string.reference_page_number, page + 1, loaded.pageCount),
                Modifier.fillMaxWidth().verticalScroll(rememberScrollState()))
        }
    }
}

internal sealed interface PdfReferencePage {
    data object Unavailable : PdfReferencePage
    data class Ready(val bitmap: Bitmap, val pageCount: Int) : PdfReferencePage
}

internal fun renderReferencePdfPage(file: File, pageIndex: Int): PdfReferencePage = try {
    ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { descriptor ->
        PdfRenderer(descriptor).use { renderer ->
            if (pageIndex !in 0 until renderer.pageCount) PdfReferencePage.Unavailable
            else renderer.openPage(pageIndex).use { page ->
                val scale = minOf(2f, 1800f / maxOf(page.width, page.height))
                val bitmap = Bitmap.createBitmap((page.width * scale).roundToInt().coerceAtLeast(1),
                    (page.height * scale).roundToInt().coerceAtLeast(1), Bitmap.Config.ARGB_8888)
                bitmap.eraseColor(AndroidColor.WHITE)
                try {
                    page.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                    PdfReferencePage.Ready(bitmap, renderer.pageCount)
                } catch (failure: RuntimeException) {
                    bitmap.recycle()
                    throw failure
                }
            }
        }
    }
} catch (_: IOException) {
    PdfReferencePage.Unavailable
} catch (_: SecurityException) {
    PdfReferencePage.Unavailable
} catch (_: IllegalArgumentException) {
    PdfReferencePage.Unavailable
} catch (_: IllegalStateException) {
    PdfReferencePage.Unavailable
}
