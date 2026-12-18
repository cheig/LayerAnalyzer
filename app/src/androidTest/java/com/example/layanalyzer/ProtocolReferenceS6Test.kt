package com.example.layanalyzer

import android.graphics.Point
import android.graphics.Rect
import android.net.ConnectivityManager
import android.os.Bundle
import android.os.Debug
import android.os.SystemClock
import android.text.format.Formatter
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.webkit.WebView
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToKey
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.lifecycle.lifecycleScope
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.CellularLiveDecoderClient
import com.example.layanalyzer.data.ProtocolTreeJson
import com.example.layanalyzer.data.reference.ReferenceCatalogVerifier
import com.example.layanalyzer.data.reference.ReferenceJson
import com.example.layanalyzer.data.reference.ReferenceSearchQuery
import com.example.layanalyzer.data.reference.ReferenceSearchRepository
import com.example.layanalyzer.data.reference.arrayValue
import com.example.layanalyzer.data.reference.download.ReferenceBodyDownload
import com.example.layanalyzer.data.reference.download.ReferenceDownloadManager
import com.example.layanalyzer.data.reference.download.ReferenceStaging
import com.example.layanalyzer.data.reference.runtime.preferenceKey
import kotlinx.coroutines.cancel
import okhttp3.ResponseBody.Companion.toResponseBody
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.finishSha256
import com.example.layanalyzer.data.reference.objectValue
import com.example.layanalyzer.data.reference.runtime.EditionLocation
import com.example.layanalyzer.data.reference.runtime.EditionSelectionReason
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolution
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolver
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalog
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalogRepository
import com.example.layanalyzer.data.reference.runtime.ReferenceContentSource
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceMappingPackage
import com.example.layanalyzer.data.reference.runtime.ReferenceMappingShard
import com.example.layanalyzer.data.reference.runtime.ReferenceProtocolRoute
import com.example.layanalyzer.data.reference.runtime.ReferenceReadiness
import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentPart
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.data.reference.storage.ReferenceRemoval
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import com.example.layanalyzer.model.ProtocolFieldOccurrence
import com.example.layanalyzer.model.ProtocolNode
import com.example.layanalyzer.ui.components.ProtocolDocumentActivity
import com.example.layanalyzer.ui.components.ProtocolDocumentScreen
import com.example.layanalyzer.ui.components.ProtocolReferencePanel
import com.example.layanalyzer.ui.components.ProtocolReferenceSearchActivity
import com.example.layanalyzer.ui.components.ProtocolTreeView
import com.example.layanalyzer.ui.components.ReferenceReaderRequest
import com.example.layanalyzer.ui.components.readerRequest
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import com.example.layanalyzer.viewmodel.ProtocolReferenceAction
import com.example.layanalyzer.viewmodel.ProtocolReferenceViewModel
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestRule
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolReferenceS6Test {
    private val compose = createEmptyComposeRule()

    @get:Rule val composeInteractions = TestRule { test, description ->
        // Timing cases use the Android frame clock and the WebView's first visible page callback.
        when (description.methodName) {
            "measureColdChapterOpen", "measureWarmChapterOpenAndSearch" -> test
            else -> compose.apply(test, description)
        }
    }

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val app get() = instrumentation.targetContext.applicationContext as LayerAnalyzerApplication
    private val store get() = app.protocolReferenceDocuments
    private val html get() = frozenRfc9293.first()
    private val request get() = windowRequest(html)
    private val connectivity get() = app.getSystemService(ConnectivityManager::class.java)
    private val signedAcceptance get() = app.packageName.endsWith(".s8check")
    private val officialRfc get() = InstrumentationRegistry.getArguments().getString("officialRfc") == "true"
    private val frameSource = FieldReferenceSource.Frame(1, 1, 1)

    @Before
    fun requireIsolation() {
        assumeTrue((app.packageName.endsWith(".s6check") || signedAcceptance) &&
            InstrumentationRegistry.getArguments().getString("s6Accept") == "true")
        ensureForeground()
    }

    private fun ensureForeground() {
        if (InstrumentationRegistry.getArguments().getString("deviceUiForeground") != "true") return
        val command = "am start -W -n "+ app.packageName + "/androidx.activity.ComponentActivity"
        instrumentation.uiAutomation.executeShellCommand(command).use { descriptor ->
            val result = java.io.FileInputStream(descriptor.fileDescriptor).bufferedReader().readText()
            check("Status: ok" in result) { result }
        }
    }

    @Test
    fun prepareOfficialTcpDocument() {
        runBlocking { withTimeout(30_000) { while (connectivity.activeNetwork == null) delay(100) } }
        if (signedAcceptance) downloadRfcFromField()
        runBlocking {
            val sizes = frozenRfc9293.map { document ->
                val readiness = app.protocolReferenceDownloads.request(document).use { withTimeout(90_000) { it.await() } }
                assertEquals("${document.format} ${readiness.failedPhase}", ReferenceInstallPhase.Ready, readiness.phase)
                val source = checkNotNull(store.openSource(document.identity))
                assertEquals(document.identity.artifactSha256, digest(source.readBytes()))
                var sections = 0
                store.withReader(document.identity) { sections = checkNotNull(it).sections.size }
                assertTrue(sections > 0)
                "${document.format}Bytes=${source.length()} ${document.format}Sections=$sections"
            }
            report("source", sizes.joinToString(" "))
            val usage = store.storageUsage()
            report("storage", "sourceBytes=${usage.sourceBytes} sectionBytes=${usage.sectionBytes} dbBytes=${usage.databaseBytes}")
        }
    }

    private fun downloadRfcFromField() {
        runBlocking {
            for (document in frozenRfc9293) {
                for (part in ReferenceDocumentPart.entries) {
                    assertTrue(store.remove(document.identity, part) != ReferenceRemoval.InUse)
                }
                assertNull(store.readerMode(document.identity))
                assertNull(store.openSource(document.identity))
            }
        }
        val tree = decodedTcpTree()
        val repository = signedCatalog(allowAssets = true)
        val resolver = FieldReferenceResolver(store)
        val resolved = AtomicReference<FieldReferenceResolution>()
        ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
            scenario.showFieldTree(tree, NativeReferenceIdentity.current(), frameSource) {
                resolver.resolve(it, repository).also(resolved::set)
            }
            openField(tree, "tcp.window_size_value")
            compose.waitUntil(10_000) { resolved.get() != null }
            val candidates = resolved.get() as? FieldReferenceResolution.Candidates
                ?: error("Expected reviewed locations without installed body, got ${resolved.get()}")
            awaitText(app.getString(R.string.reference_candidates))
            assertTrue(candidates.references.all { it.readiness == ReferenceReadiness.BodyMissing })
            val document = candidates.references.map { it.document }.distinct().single()
            assertEquals(html.identity, document.identity)
            assertEquals(html.identity.editionId, candidates.edition.document.identity.editionId)
            assertEquals(EditionSelectionReason.CompatibleDefault, candidates.edition.reason)
            awaitText(app.getString(R.string.reference_edition, document.title, document.version,
                app.getString(R.string.reference_edition_default)))
            val baselinePss = processPssKiB()
            val peakPss = AtomicInteger(baselinePss)
            val samples = AtomicInteger(1)
            val sampler = CoroutineScope(Dispatchers.Default).launch {
                while (isActive) {
                    peakPss.updateAndGet { maxOf(it, processPssKiB()) }
                    samples.incrementAndGet()
                    delay(100)
                }
            }
            val start = SystemClock.elapsedRealtime()
            try {
                click(app.getString(R.string.reference_download_document,
                    Formatter.formatShortFileSize(app, html.download.downloadBytes.toLong())))
                val reader = awaitActivity<ProtocolDocumentActivity>(90_000)
                assertReaderRequest(reader, windowRequest(document).copy(fieldLink = "#1 tcp.window_size_value"))
                awaitText("3.1 Header Format")
                compose.waitUntil(15_000) {
                    compose.runOnUiThread {
                        val view = webView(reader.window.decorView)
                        view?.url?.endsWith("#$WINDOW_ANCHOR") == true && view.progress == 100
                    }
                }
                assertTrue(resolved.get() is FieldReferenceResolution.Exact)
                report("first_download", "milliseconds=${SystemClock.elapsedRealtime() - start} " +
                    "baselinePssKiB=$baselinePss peakPssKiB=${peakPss.get()} samples=${samples.get()} " +
                    "artifactSha256=${html.identity.artifactSha256} indexRevision=${html.identity.indexRevision}")
                compose.runOnUiThread { reader.finish() }
            } finally {
                runBlocking { sampler.cancelAndJoin() }
            }
        }
    }

    @Test
    fun tcpLongPressOpensVerifiedRfcAndFallsBackToOfflineSearch() {
        requireOffline()
        val tree = decodedTcpTree()
        val identity = NativeReferenceIdentity.current()
        assertEquals(NativeReferenceIdentity("5.0.0", "wireshark-5.0.0-r1:1cdbfdb40b21c414"), identity)
        val resolve = tcpResolver()
        val resolved = AtomicReference<FieldReferenceResolution>()
        var aliasSection = ""
        ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
            scenario.showFieldTree(tree, identity, frameSource) {
                resolve(it).also(resolved::set)
            }
            openField(tree, "tcp.window_size_value")
            val reader = awaitActivity<ProtocolDocumentActivity>()
            val exact = resolved.get() as FieldReferenceResolution.Exact
            assertEquals("tcp.pilot.tcp.window_size_value", exact.reference.mappingId)
            assertEquals("bits 112..127", exact.reference.location.bitRange)
            assertEquals(WINDOW_ANCHOR, exact.reference.location.anchor)
            val expected = windowRequest(exact.reference.document)
            assertReaderRequest(reader, expected.copy(fieldLink = "#1 tcp.window_size_value"))
            awaitText("3.1 Header Format")
            compose.waitUntil(10_000) {
                compose.runOnUiThread {
                    val view = webView(reader.window.decorView)
                    view?.url?.endsWith("#$WINDOW_ANCHOR") == true && view.progress == 100
                }
            }
            click(app.getString(R.string.reference_add_bookmark))
            compose.waitUntil(10_000) { runBlocking { store.bookmarks().any { it.readerRequest() == expected.copy(fileKey = "3.1") } } }
            compose.runOnUiThread { reader.finish() }
            awaitActivity<ComponentActivity>()

            openField(tree, "tcp.payload")
            compose.waitUntil(10_000) { resolved.get() is FieldReferenceResolution.SearchRequired }
            click(app.getString(R.string.search))
            val search = awaitActivity<ProtocolReferenceSearchActivity>()
            val fallback = resolved.get() as FieldReferenceResolution.SearchRequired
            val fallbackDocument = fallback.edition.document
            assertEquals(fallbackDocument.identity, search.intent.readerRequest()?.identity)
            val terms = checkNotNull(search.intent.getStringExtra("query"))
            assertTrue(terms, terms.contains("tcp.payload"))
            val fieldName = search.intent.getStringExtra("fieldName")
            val parent = search.intent.getStringExtra("parentMessage")
            assertTrue("TCP payload".equals(fieldName, ignoreCase = true))
            assertEquals("tcp", parent)
            val searchRepository = ReferenceSearchRepository(store)
            fun lookup(input: String) = runBlocking {
                searchRepository.search(ReferenceSearchQuery(input, listOf(fallbackDocument.identity),
                    fieldName = fieldName, parentMessage = parent))
            }
            val first = lookup(terms).results.first()
            awaitText("${first.sectionId} ${first.sectionTitle}")
            compose.onNode(hasSetTextAction()).performTextReplacement("源端口")
            val alias = lookup("源端口")
            assertTrue(alias.terms.containsAll(listOf("source", "port")))
            val hit = alias.results.first()
            awaitText(hit.snippet.replace("\u0001", "").replace("\u0002", ""))
            click("${hit.sectionId} ${hit.sectionTitle}")
            val searchHit = awaitActivity<ProtocolDocumentActivity>()
            assertReaderRequest(searchHit, ReferenceReaderRequest(fallbackDocument, hit.sectionId, hit.sectionTitle, fileKey = hit.chunkId))
            aliasSection = hit.sectionId
            compose.runOnUiThread { searchHit.finish(); search.finish() }
        }
        requireOffline()
        report("tcp", "nativeVersion=${identity.version} nativeBuildId=${identity.buildId} exact=3.1 fallback=tcp.payload alias=source-port:$aliasSection")
    }

    @Test
    fun nasLongPressKeepsRepeatedFieldsInTheirOwnMessageContext() {
        assumeTrue(signedAcceptance)
        requireOffline()
        val reply = runBlocking {
            val decoder = CellularLiveDecoderClient(app)
            try {
                decoder.detailsWithIdentity(authoredReferenceNasPdu(REFERENCE_NESTED_NAS))
            } finally {
                decoder.close()
            }
        }
        assertEquals(NativeReferenceIdentity.current(), reply.nativeIdentity)
        val tree = ProtocolTreeJson.parse(JSONObject(reply.tree).also { assertTrue(it.getBoolean("success")) })
        val source = FieldReferenceSource.Cellular(1, 0, 1, 0, 0)
        val occurrences = referenceFieldOccurrences(tree, "nas-5gs.pdu_session_id").associateWith {
            checkNotNull(FieldReferenceContext.from(it, source, reply.nativeIdentity))
        }
        assertEquals(3, occurrences.values.map { it.occurrencePath }.distinct().size)
        val repository = signedCatalog(allowAssets = true)
        val resolver = FieldReferenceResolver(store)
        val selected = AtomicReference<Pair<FieldReferenceContext, FieldReferenceResolution>>()
        ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
            scenario.showFieldTree(tree, reply.nativeIdentity, source, expansionDepth = 6) { field ->
                resolver.resolve(field, repository).also { selected.set(field to it) }
            }
            for ((iei, mapping) in listOf("0x12" to "ul_transport_current", "0x59" to "ul_transport_old")) {
                val occurrence = occurrences.entries.single { it.value.iei == iei }.key
                selected.set(null)
                openField(occurrence)
                compose.waitUntil(10_000) { selected.get() != null }
                val (field, resolution) = selected.get()
                assertEquals(occurrence.occurrencePath, field.occurrencePath)
                assertEquals("0x67", field.messageType)
                assertEquals(iei, field.iei)
                val candidates = resolution as FieldReferenceResolution.Candidates
                assertEquals(EditionSelectionReason.CompatibleDefault, candidates.edition.reason)
                assertEquals("3gpp-ts-24.501-18.8.0-en", candidates.edition.document.identity.editionId)
                assertTrue(candidates.references.isNotEmpty())
                assertTrue(candidates.references.all {
                    it.mappingId == "nas_5gs.pilot.pdu_session_id.$mapping" && it.readiness == ReferenceReadiness.BodyMissing
                })
                awaitText(app.getString(R.string.reference_message_type, "0x67"))
                awaitText(app.getString(R.string.reference_iei, iei))
                val document = candidates.edition.document
                awaitText(app.getString(R.string.reference_edition, document.title, document.version,
                    app.getString(R.string.reference_edition_default)))
                click(app.getString(R.string.close))
            }
        }
        report("nas", "occurrences=3 message=0x67 ieis=0x12,0x59 edition=3gpp-ts-24.501-18.8.0-en " +
            "basis=compatible-default resolution=Candidates body=missing")
    }

    @Test
    fun linkNavigationAndWideTableWorkInTheOfflineWebView() {
        requireOffline()
        val work = Files.createTempDirectory(app.cacheDir.toPath(), "reference-s6-table-").toFile()
        val body = File(work, "source.html").apply {
            writeText("""<html><body><section id="section-1">
                <table><tr><td>${"W".repeat(40)}</td><td><a href="#destination">S6 second clause link</a></td></tr></table>
                <h2>1 Wide table</h2>
                </section><section id="section-2"><h2>2 Destination clause</h2><p id="destination">Arrival</p></section>
                </body></html>""")
        }
        val document = fixtureReferenceDocument(body, "rfc_html")
        try {
            ReferenceDocumentStore(app, File(work, "store")).use { local ->
                runBlocking { local.install(document, body) {} }
                ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
                    val visible = AtomicLong()
                    val linkColor = AtomicInteger()
                    scenario.onActivity { host ->
                        host.setContent {
                            LayerAnalyzerTheme {
                                val primary = MaterialTheme.colorScheme.primary.toArgb()
                                SideEffect { linkColor.set(primary) }
                                ProtocolDocumentScreen(local, ReferenceReaderRequest(document, "1"), onClose = host::finish,
                                    onVisible = { visible.incrementAndGet() })
                            }
                        }
                    }
                    compose.waitUntil(15_000) { visible.get() >= 1 }
                    val host = awaitActivity<ComponentActivity>()
                    val view = compose.runOnUiThread { checkNotNull(webView(host.window.decorView)) }
                    val viewport = compose.runOnUiThread {
                        val point = IntArray(2).also(view::getLocationOnScreen)
                        Rect(point[0], point[1], point[0] + view.width, point[1] + view.height)
                    }
                    val density = view.resources.displayMetrics.density
                    val row = Rect(viewport.left, viewport.top, viewport.right, viewport.top + (52 * density).toInt())
                    assertTrue(viewport.contains(row))
                    assertNull(renderedLink(row, linkColor.get()))
                    repeat(2) { swipeLeft(viewport, viewport.top + (30 * density).toInt()) }
                    var link: Point? = null
                    compose.waitUntil(8_000) {
                        link = renderedLink(row, linkColor.get())
                        link != null
                    }
                    val point = checkNotNull(link)
                    val pressed = SystemClock.uptimeMillis()
                    touch(pressed, MotionEvent.ACTION_DOWN, point.x.toFloat(), point.y.toFloat())
                    touch(pressed, MotionEvent.ACTION_UP, point.x.toFloat(), point.y.toFloat())
                    compose.waitUntil(15_000) { visible.get() >= 2 }
                    awaitText("2 Destination clause")
                    compose.runOnUiThread { host.onBackPressedDispatcher.onBackPressed() }
                    compose.waitUntil(15_000) { visible.get() >= 3 }
                    awaitText("1 Wide table")
                }
            }
        } finally { work.deleteRecursively() }
        report("webview", "wideTableTouchScroll=PASS internalLinkAndBack=PASS")
    }

    @Test
    fun measureColdChapterOpen() {
        requireOffline()
        report("cold_us", measureOpenMicros().toString())
    }

    @Test
    fun measureWarmChapterOpenAndSearch() = runBlocking {
        requireOffline()
        measureOpenMicros()
        report("warm_us", List(20) { measureOpenMicros() }.joinToString(","))
        val queries = listOf(
            Triple("Window size", "Window", "3.1"),
            Triple("源端口", "Source Port", "3.1"),
            Triple("tcp.window_size_value", "Window", "3.1"),
            Triple("Maximum Segment Size Option", null, "3.7.1"),
            Triple("Event Processing", null, "3.10"),
            Triple("Establishing a Connection", null, "3.5")
        )
        val search = ReferenceSearchRepository(store)
        val samples = mutableListOf<Long>()
        val failures = mutableListOf<String>()
        val identities = listOf(html.identity)
        search.search(ReferenceSearchQuery("Window", identities))
        repeat(5) { pass ->
            for ((input, field, section) in queries) {
                val start = SystemClock.elapsedRealtimeNanos()
                val page = search.search(ReferenceSearchQuery(input, identities, fieldName = field))
                samples.add((SystemClock.elapsedRealtimeNanos() - start) / 1_000)
                val top = page.results.take(5).map { it.sectionId }
                assertTrue(page.results.all { it.identity == html.identity })
                if (pass == 0) {
                    report("query", "$input | ${field.orEmpty()} | $section | ${top.joinToString(",")}")
                    if (section !in top) failures.add(input)
                }
            }
        }
        report("search_us", samples.joinToString(","))
        report("top5", "${queries.size - failures.size}/${queries.size}")
        assertTrue("Top 5 misses: $failures", (queries.size - failures.size) * 100 >= queries.size * 90)
        if (signedAcceptance) {
            val tree = decodedTcpTree()
            val native = NativeReferenceIdentity.current()
            val fields = listOf("tcp.window_size_value", "tcp.payload").map { abbreviation ->
                checkNotNull(FieldReferenceContext.from(referenceFieldOccurrences(tree, abbreviation).single(), frameSource, native))
            }
            val resolve = tcpResolver()
            fields.forEach { resolve(it) }
            val timings = List(30) { index ->
                val start = SystemClock.elapsedRealtimeNanos()
                val result = resolve(fields[index % fields.size])
                val elapsed = (SystemClock.elapsedRealtimeNanos() - start) / 1_000
                if (index % fields.size == 0) assertTrue(result is FieldReferenceResolution.Exact)
                else assertTrue(result is FieldReferenceResolution.SearchRequired)
                elapsed
            }
            report("mapping_us", timings.joinToString(","))
        }
    }

    @Test
    fun redownloadKeepsTheOldReadingIdentityAndAnchor() = runBlocking {
        val bookmark = store.bookmarks().single { it.identity == html.identity && it.position.anchor == WINDOW_ANCHOR }
        val old = bookmark.readerRequest()
        assertEquals(request.copy(fileKey = "3.1", title = old.title), old)
        val newer = html.copy(identity = html.identity.copy(indexRevision = 2))
        try {
            store.install(newer, checkNotNull(store.openSource(html.identity))) {}
            assertEquals(ReferenceRemoval.Removed, store.remove(html.identity, ReferenceDocumentPart.Source))
            store.withReader(old.identity) { assertEquals(html.identity, it?.identity) }
            assertTrue(ReferenceSearchRepository(store).search(ReferenceSearchQuery("window", listOf(old.identity))).results.isNotEmpty())
            assertEquals(ReferenceRemoval.Removed, store.remove(html.identity, ReferenceDocumentPart.Sections))
            store.withReader(old.identity) { assertNull(it) }
            assertEquals(old, store.bookmarks().single { it.id == bookmark.id }.readerRequest())
            withTimeout(30_000) { while (connectivity.activeNetwork == null) delay(100) }
            if (signedAcceptance) {
                val repository = signedCatalog(allowAssets = false)
                ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
                    scenario.onActivity { host ->
                        host.setContent {
                            LayerAnalyzerTheme {
                                ProtocolDocumentScreen(store, old, host::finish,
                                    repository = repository, downloads = app.protocolReferenceDownloads)
                            }
                        }
                    }
                    awaitText(app.getString(R.string.reference_body_missing))
                    click(app.getString(R.string.reference_redownload_same))
                    compose.waitUntil(90_000) { runBlocking { store.readerMode(old.identity) != null } }
                    awaitText("3.1 Header Format")
                }
            } else {
                val sameArtifact = checkNotNull(store.historicalDocument(old.identity))
                val restored = app.protocolReferenceDownloads.request(sameArtifact).use { withTimeout(90_000) { it.await() } }
                assertEquals(ReferenceInstallPhase.Ready, restored.phase)
            }
            assertEquals(html.identity.artifactSha256, digest(checkNotNull(store.openSource(old.identity)).readBytes()))
            store.withReader(old.identity) {
                assertEquals(html.identity, it?.identity)
                assertEquals("3.1", it?.anchorSections?.get(old.anchor))
            }
        } finally {
            store.remove(newer.identity, ReferenceDocumentPart.Sections)
            store.remove(newer.identity, ReferenceDocumentPart.Source)
        }
        report("history", "removedSourceOfflineIndex=PASS newerRevisionIsolation=PASS exactIdentityRedownload=PASS")
    }

    private fun measureOpenMicros(): Long {
        ensureForeground()
        val visible = CountDownLatch(1)
        val elapsed = AtomicLong()
        val start = SystemClock.elapsedRealtimeNanos()
        ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
            scenario.onActivity { host ->
                host.setContent {
                    LayerAnalyzerTheme {
                        ProtocolDocumentScreen(store, request, onClose = host::finish, onVisible = {
                            if (elapsed.compareAndSet(0, (SystemClock.elapsedRealtimeNanos() - start) / 1_000)) {
                                visible.countDown()
                            }
                        })
                    }
                }
            }
            assertTrue("Timed out waiting for the target chapter to render", visible.await(15, TimeUnit.SECONDS))
            scenario.onActivity { host ->
                assertTrue(webView(host.window.decorView)?.url?.endsWith("#$WINDOW_ANCHOR") == true)
            }
        }
        return elapsed.get()
    }

    private fun requireOffline() = runBlocking {
        withTimeout(10_000) { while (connectivity.activeNetwork != null) delay(100) }
        assertNull(connectivity.activeNetwork)
    }

    private fun fixtureDownloads(documents: Collection<ReferenceDocumentArtifact>, offline: Boolean,
        scope: CoroutineScope): ReferenceDownloadManager {
        val client = okhttp3.OkHttpClient.Builder().addInterceptor { chain ->
            check(!offline)
            val request = chain.request()
            val document = documents.single { it.download.url == request.url.toString() }
            val bytes = instrumentation.context.assets.open("protocol-reference-s7/rfc" + document.version + ".txt").use { it.readBytes() }
            okhttp3.Response.Builder().request(request).protocol(okhttp3.Protocol.HTTP_1_1).code(200)
                .message("OK").body(bytes.toResponseBody()).build()
        }.build()
        return ReferenceDownloadManager(scope, ReferenceStaging(File(app.cacheDir, "reference-fixture-download")),
            ReferenceBodyDownload(client), store)
    }

    @Test
    fun networkFromTree() = checkNetwork(offline = false)

    @Test
    fun networkOfflineRestart() = checkNetwork(offline = true)

    @Test
    fun webFromTree() = checkNetwork(offline = false, batch = "web")

    @Test
    fun webOfflineRestart() = checkNetwork(offline = true, batch = "web")

    @Test
    fun mediaFromTree() = checkNetwork(offline = false, batch = "media")

    @Test
    fun mediaOfflineRestart() = checkNetwork(offline = true, batch = "media")

    @Test
    fun accessFromTree() = checkNetwork(offline = false, batch = "access")

    @Test
    fun accessOfflineRestart() = checkNetwork(offline = true, batch = "access")

    @Test
    fun tunnelFromTree() = checkNetwork(offline = false, batch = "tunnel")

    @Test
    fun tunnelOfflineRestart() = checkNetwork(offline = true, batch = "tunnel")

    @Test
    fun switchInstalledNasReleases() = runBlocking {
        assumeTrue(signedAcceptance && InstrumentationRegistry.getArguments().getString("nasSwitch") == "true")
        val repository = signedCatalog(allowAssets = true)
        val catalog = checkNotNull(repository.catalog())
        val resolver = FieldReferenceResolver(store)
        val preferences = app.protocolReferencePreferences
        val key = catalog.preferenceKey("nas-5gs", frozenTs24501.first().identity.editionId)
        val saved = preferences.preferredEdition(key)
        val name = "nas-5gs.mm.nvl_satnr_b1"
        val field = FieldReferenceContext(
            fieldAbbreviation = name, fieldName = "NVL-SATNR", fieldType = "FT_BOOLEAN", generated = false,
            protocolFamily = "nas-5gs", protocolPath = listOf("nas-5gs", "text", name),
            semanticParentPath = listOf("nas-5gs"), parentIeLabels = listOf("5GMM capability"),
            occurrencePath = "0.3.4", sourceReference = FieldReferenceSource.Cellular(1, 0, 1, 0, 0),
            nativeIdentity = NativeReferenceIdentity.current(), messageType = "0x41",
            messageTypeField = "nas-5gs.mm.message_type", extendedProtocolDiscriminator = "0x7e", iei = "0x10"
        )
        try {
            for (identity in frozenTs24501.map { it.identity }) {
                val document = catalog.documents.getValue(identity)
                val state = app.protocolReferenceDownloads.request(document).use { withTimeout(240_000) { it.await() } }
                assertEquals(ReferenceInstallPhase.Ready, state.phase)
            }
            for (release in listOf(18L, 17L, 18L)) {
                val document = catalog.documents.values.single { it.identity.editionId.startsWith("3gpp-ts-24.501-") && it.release == release }
                preferences.setPreferredEdition(key, document.identity.editionId)
                val result = resolver.resolve(field, repository, preferences::preferredEdition)
                if (release == 17L) assertTrue(result is FieldReferenceResolution.VersionUnavailable)
                else {
                    val candidates = result as FieldReferenceResolution.Candidates
                    assertEquals(document.identity, candidates.edition.document.identity)
                    assertTrue(candidates.references.isNotEmpty())
                    assertTrue(candidates.references.all {
                        it.document.identity == document.identity && it.readiness != ReferenceReadiness.BodyMissing
                    })
                    assertTrue(candidates.references.any {
                        it.location.sectionId == "9.11.3.1" && it.readiness == ReferenceReadiness.PositionUnverified
                    })
                }
                report("nas_switch", "$release " + result.javaClass.simpleName)
                val request = ReferenceReaderRequest(document, "9.11.3.1", null)
                val start = SystemClock.elapsedRealtimeNanos()
                ActivityScenario.launch<ProtocolDocumentActivity>(ProtocolDocumentActivity.intent(app, request)).use {
                    val activity = awaitActivity<ProtocolDocumentActivity>()
                    verifyRenderedBody(activity, request, "nas-$release", start)
                }
            }
        } finally {
            preferences.setPreferredEdition(key, saved)
            for (document in frozenTs24501) for (part in ReferenceDocumentPart.entries) {
                assertTrue(store.remove(document.identity, part) != ReferenceRemoval.InUse)
            }
        }
    }

    @Test
    fun removeCellularTestDocuments() {
        assumeTrue(signedAcceptance && InstrumentationRegistry.getArguments().getString("removeCellular") == "true")
        runBlocking {
            val catalog = checkNotNull(signedCatalog(allowAssets = false).catalog())
            for (protocol in accessFields.keys + tunnelFields.keys) {
                val edition = catalog.routes.getValue(protocol).editionIds.single()
                val identity = catalog.documents.keys.single { it.editionId == edition }
                for (part in ReferenceDocumentPart.entries) {
                    assertTrue(store.remove(identity, part) != ReferenceRemoval.InUse)
                }
                assertNull(store.readerMode(identity))
                assertNull(store.openSource(identity))
            }
        }
    }

    private fun checkNetwork(offline: Boolean, batch: String = "network") {
        assumeTrue(signedAcceptance && InstrumentationRegistry.getArguments().getString(batch + "Accept") == "true")
        if (offline) assertNull(connectivity.activeNetwork)
        val repository = signedCatalog(allowAssets = !offline)
        val catalog = runBlocking { checkNotNull(repository.catalog()) }
        val (trees, frozenFields) = when (batch) {
            "access" -> accessTrees() to accessFields
            "tunnel" -> tunnelTrees() to tunnelFields
            "web" -> webTrees() to webFields
            "media" -> mediaTrees() to mediaFields
            else -> networkTrees() to networkFields
        }
        val native = NativeReferenceIdentity.current()
        val resolver = FieldReferenceResolver(store)
        val search = ReferenceSearchRepository(store)
        val cellular = batch == "access" || batch == "tunnel"
        val numbers = when (batch) {
            "access" -> mapOf("nas-eps" to "24.301-18.9.0", "lte-rrc" to "36.331-18.11.0",
                "nr-rrc" to "38.331-18.11.0", "s1ap" to "36.413-18.4.0", "ngap" to "38.413-18.11.0")
            "tunnel" -> mapOf("gtpv2" to "29.274-18.8.0", "gtp" to "29.281-18.4.0", "pfcp" to "29.244-18.10.0")
            "media" -> mapOf("sip" to "3261", "rtp" to "3550", "rtcp" to "3550", "sdp" to "8866")
            "web" -> mapOf("tls" to "8446", "http" to "9110", "http2" to "9113", "quic" to "9000")
            else -> mapOf("udp" to "768", "ip" to "791", "ipv6" to "8200", "sctp" to "9260")
        }
        val questions = if (cellular) mapOf(
            "nas-eps" to listOf("EMM cause" to "9.9.3.9", "ESM cause" to "9.9.4.4"),
            "lte-rrc" to listOf("Message definitions" to "6.2.2"),
            "nr-rrc" to listOf("Message definitions" to "6.2.2"),
            "s1ap" to listOf("S1 SETUP REQUEST" to "9.1.8.4", "S1 SETUP FAILURE" to "9.1.8.6"),
            "ngap" to listOf("NG SETUP FAILURE" to "9.2.6.3", "DOWNLINK NAS TRANSPORT" to "9.2.5.2"),
            "gtpv2" to listOf("EPC specific GTP-C header" to "5.4"),
            "gtp" to listOf("General format" to "5.1"),
            "pfcp" to listOf("PFCP Header for Session Related Messages" to "7.2.2.3", "Message Types" to "7.3")
        ) else if (batch == "media") mapOf(
            "sip" to listOf("Request-Line contains" to "7.1", "numeric Status-Code" to "7.2",
                "single decimal sequence" to "20.16"),
            "rtp" to listOf("RTP Fixed Header Fields" to "5.1", "payload type (PT)" to "5.1"),
            "rtcp" to listOf("Sender Report RTCP Packet" to "6.4.1", "Receiver Report RTCP Packet" to "6.4.2",
                "Source Description RTCP Packet" to "6.5"),
            "sdp" to listOf("Media Descriptions" to "5.14", "media-field has several subfields" to "5.14")
        ) else if (batch == "web") mapOf(
            "tls" to listOf("Handshake Protocol" to "4", "Alert Protocol" to "6"),
            "http" to listOf("request method token" to "9.1", "Status Codes" to "15"),
            "http2" to listOf("Frame Format" to "4.1", "DATA frames" to "6.1", "HEADERS frame" to "6.2"),
            "quic" to listOf("Long Header Packets" to "17.2", "Version Negotiation Packet" to "17.2.1",
                "1-RTT Packet" to "17.3.1")
        ) else mapOf(
            "udp" to listOf("source port" to "rfc768-fields", "checksum" to "rfc768-fields"),
            "ip" to listOf("Internet Header Format" to "3.1", "Fragment Offset" to "3.1"),
            "ipv6" to listOf("IPv6 Header Format" to "3", "IPv6 Extension Headers" to "4"),
            "sctp" to listOf("Common Header Field Descriptions" to "3.1", "Chunk Field Descriptions" to "3.2",
                "Payload Data" to "3.3.1", "Verification Tag" to "3.1")
        )
        val documents = numbers.mapValues { (protocol, number) ->
            val edition = catalog.routes.getValue(protocol).editionIds.single()
            assertEquals(if (cellular) "3gpp-ts-$number-en" else "ietf-rfc-$number-en", edition)
            catalog.documents.values.single { it.identity.editionId == edition }
        }
        val scope = CoroutineScope(Dispatchers.IO)
        val downloads = if (cellular || officialRfc && !offline) app.protocolReferenceDownloads
            else fixtureDownloads(documents.values.distinctBy { it.identity }, offline, scope)
        val installed = mutableSetOf<String>()
        try {
            if (batch == "access") runBlocking {
                val nested = referenceFieldOccurrences(trees[10], "nas-5gs.mm.message_type").single()
                val context = checkNotNull(FieldReferenceContext.from(nested, FieldReferenceSource.Frame(11, 1, 1), native))
                assertEquals("nas-5gs", context.protocolFamily)
                assertEquals("0x44", context.messageType)
                val resolution = resolver.resolve(context, repository)
                assertTrue(resolution is FieldReferenceResolution.Candidates)
                val targets = (resolution as FieldReferenceResolution.Candidates).references
                assertTrue(targets.isNotEmpty())
                assertTrue(targets.all { it.document.identity.editionId == "3gpp-ts-24.501-18.8.0-en" &&
                    it.location.sectionId == "9.7" })
                report("nested", "ngap nas-5gs.mm.message_type 0x44 24.501 9.7 Candidates")
            }
            for ((protocol, names) in frozenFields) {
                val document = documents.getValue(protocol)
                val shard = runBlocking { checkNotNull(repository.mapping(catalog, protocol)) }
                val samples = mutableListOf<Long>()
                val fields = mutableListOf<FieldReferenceContext>()
                runBlocking {
                    if (!offline && installed.add(document.identity.editionId)) {
                        if (!cellular) for (part in ReferenceDocumentPart.entries) store.remove(document.identity, part)
                        val installStart = SystemClock.elapsedRealtime()
                        val status = downloads.request(document).use { it.await() }
                        report("install_ms", "$protocol " + (SystemClock.elapsedRealtime() - installStart))
                        assertEquals("$protocol $status", ReferenceInstallPhase.Ready, status.phase)
                    }
                    if (cellular) store.withReader(document.identity) { reader ->
                        report("sections", "$protocol " + checkNotNull(reader).sections.size)
                    }
                    for (name in names) trees.forEachIndexed { index, tree ->
                        for (hit in referenceFieldOccurrences(tree, name)) {
                            val field = checkNotNull(FieldReferenceContext.from(hit,
                                FieldReferenceSource.Frame(index + 1L, 1, 1), native))
                            val start = SystemClock.elapsedRealtimeNanos()
                            val result = resolver.resolve(field, repository)
                            samples.add((SystemClock.elapsedRealtimeNanos() - start) / 1000)
                            if (protocol == "tls" && index == 1) {
                                assertNull(field.messageType)
                                assertTrue(result is FieldReferenceResolution.Candidates)
                                report("negative", "tls no-version Candidates")
                                continue
                            }
                            assertTrue("$name type=" + field.messageType + " result=" + result,
                                result is FieldReferenceResolution.Exact)
                            val ref = (result as FieldReferenceResolution.Exact).reference
                            assertEquals(document.identity, ref.document.identity)
                            assertEquals(networkSection(name, index + 1, hit.occurrencePath), ref.location.sectionId)
                            fields.add(field)
                            report("hit", listOf(index + 1, name, field.occurrencePath, document.identity.editionId,
                                ref.location.sectionId).joinToString(" "))
                        }
                    }
                    assertEquals(names.toSet(), fields.map { it.fieldAbbreviation }.toSet())
                    report(batch + "_lookup_us", protocol + " " + samples.joinToString(","))
                    val selected = fields.last()
                    for ((label, context) in mapOf(
                        "missing" to selected.copy(semanticParentPath = emptyList()),
                        "wrong" to selected.copy(referenceEditionId = "ietf-rfc-9293-en"),
                        "generated" to selected.copy(generated = true),
                        "foreign" to selected.copy(protocolFamily = "other"),
                        "type" to selected.copy(fieldType = "FT_NONE")
                    )) {
                        val result = resolver.resolve(context, catalog, shard)
                        assertTrue(result !is FieldReferenceResolution.Exact)
                        report("negative", "$protocol $label " + result.javaClass.simpleName)
                    }
                    val conflict = resolver.resolve(selected, catalog, shard.copy(mappings = shard.mappings + shard.mappings))
                    assertTrue(conflict is FieldReferenceResolution.Candidates)
                    val invalid = FieldReferenceResolver { store.locations(it.copy(textSha256 = "0".repeat(64))) }
                        .resolve(selected, catalog, shard)
                    assertTrue(invalid is FieldReferenceResolution.Candidates)
                    report("negative", "$protocol conflict Candidates")
                    report("negative", "$protocol hash Candidates")
                    if (cellular) {
                        assertTrue(resolver.resolve(selected.copy(release = 17), catalog, shard)
                            is FieldReferenceResolution.VersionUnavailable)
                        report("negative", "$protocol release VersionUnavailable")
                        if (selected.messageType != null) {
                            val missing = resolver.resolve(selected.copy(messageType = null), catalog, shard)
                            val other = resolver.resolve(selected.copy(messageType = "0"), catalog, shard)
                            if (protocol == "gtp") {
                                assertTrue(missing is FieldReferenceResolution.NoReference)
                                assertTrue(other is FieldReferenceResolution.NoReference)
                            } else {
                                assertTrue(missing is FieldReferenceResolution.Candidates)
                                assertTrue(other is FieldReferenceResolution.SearchRequired)
                            }
                            report("negative", "$protocol no-condition " + missing.javaClass.simpleName)
                            report("negative", "$protocol other-condition " + other.javaClass.simpleName)
                        }
                    }
                    if (protocol in setOf("tls", "http2", "quic", "rtcp")) {
                        val unknown = selected.copy(messageType = null)
                        assertTrue(resolver.resolve(unknown, catalog, shard) is FieldReferenceResolution.Candidates)
                        val other = when (protocol) {
                            "tls" -> "0x0303"
                            "http2" -> "4"
                            "rtcp" -> "207"
                            else -> "0x6b3343cf"
                        }
                        assertTrue(resolver.resolve(selected.copy(messageType = other), catalog, shard)
                            is FieldReferenceResolution.SearchRequired)
                        report("negative", "$protocol no-condition Candidates")
                        report("negative", "$protocol other-condition SearchRequired")
                    }
                    if (protocol == "sctp") {
                        assertTrue(resolver.resolve(selected.copy(messageType = null), catalog, shard) is FieldReferenceResolution.Candidates)
                        assertTrue(resolver.resolve(selected.copy(messageType = "0x40"), catalog, shard) is FieldReferenceResolution.SearchRequired)
                    }
                    for ((query, answer) in questions.getValue(protocol)) {
                        val start = SystemClock.elapsedRealtimeNanos()
                        val page = search.search(ReferenceSearchQuery(query, listOf(document.identity)))
                        val micros = (SystemClock.elapsedRealtimeNanos() - start) / 1000
                        val top = page.results.take(5).map { it.sectionId }
                        report(batch + "_query", "$protocol|$micros|$query|$answer|" + top.joinToString(","))
                        assertTrue("$query expected $answer in $top", answer in top)
                    }
                }
                val frame = when (protocol) {
                    "nas-eps", "gtpv2" -> 2
                    "lte-rrc", "gtp" -> 3
                    "nr-rrc" -> 12
                    "s1ap" -> 7
                    "ngap" -> 10
                    "pfcp" -> 5
                    "sip" -> 2
                    "rtp" -> 4
                    "rtcp" -> 5
                    "ipv6" -> 2
                    "sctp" -> 3
                    "http" -> 4
                    "http2" -> 5
                    "quic" -> 7
                    else -> 1
                }
                val tree = trees[frame - 1]
                val name = if (protocol == "ip") "ip.dst" else names.last()
                val occurrence = referenceFieldOccurrences(tree, name).last()
                val resolved = AtomicReference<FieldReferenceResolution>()
                var negative = false
                var started = 0L
                ensureForeground()
                ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
                    scenario.showFieldTree(tree, native, FieldReferenceSource.Frame(frame.toLong(), 1, 1),
                        if (cellular) 16 else 5, downloads) { field ->
                        val context = if (!negative) field else when (protocol) {
                            "ip" -> field.copy(semanticParentPath = listOf("ip", "ip.options"))
                            "sctp" -> field.copy(messageType = "0x40")
                            else -> if (cellular) field.copy(semanticParentPath = listOf(protocol, "unknown")) else field
                        }
                        resolver.resolve(context, repository).also {
                            started = SystemClock.elapsedRealtimeNanos()
                            resolved.set(it)
                        }
                    }
                    openField(occurrence)
                    val activity = awaitActivity<ProtocolDocumentActivity>(20_000)
                    val request = checkNotNull(activity.intent.readerRequest())
                    assertEquals(document.identity, request.identity)
                    assertEquals(networkSection(name, frame, occurrence.occurrencePath), request.sectionId)
                    val heading = if (protocol == "udp") "Fields" else request.sectionId + " " + request.sectionTitle
                    awaitText(heading)
                    report(batch + "_open_us", protocol + " " + (SystemClock.elapsedRealtimeNanos() - started) / 1000)
                    verifyRenderedBody(activity, request, protocol, started)
                    if (!offline) {
                        // Let the reader finish its window transition before cropping out the document body.
                        if (cellular && !protocol.endsWith("-rrc")) SystemClock.sleep(1_500)
                        val bottom = compose.onNodeWithText(heading).assertIsDisplayed().fetchSemanticsNode()
                            .boundsInWindow.bottom.toInt()
                        referenceScreenshot(protocol, bottom, batch)
                    }
                    compose.runOnUiThread { activity.finish() }
                    awaitActivity<ComponentActivity>()
                    if (!offline) {
                        negative = true
                        resolved.set(null)
                        val target = when (protocol) {
                            "tls" -> {
                                // Show the actual standalone alert without a preceding TLS selection.
                                val standalone = trees[1]
                                scenario.showFieldTree(standalone, native, FieldReferenceSource.Frame(2, 1, 1), 5, downloads) { field ->
                                    resolver.resolve(field, repository).also(resolved::set)
                                }
                                referenceFieldOccurrences(standalone, name).single()
                            }
                            "sip" -> referenceFieldOccurrences(tree, "sip.Call-ID").single()
                            "rtp" -> referenceFieldOccurrences(tree, "rtp.ssrc").single()
                            "rtcp" -> referenceFieldOccurrences(tree, "rtcp.length")[1]
                            "sdp" -> referenceFieldOccurrences(tree, "sdp.media.format").last()
                            "http" -> referenceFieldOccurrences(tree, "http.response.phrase").single()
                            "http2" -> referenceFieldOccurrences(tree, "http2.flags.ack.settings").single()
                            "quic" -> referenceFieldOccurrences(tree, "quic.supported_version").single()
                            "udp" -> referenceFieldOccurrences(tree, "udp.checksum.status").single()
                            "ipv6" -> referenceFieldOccurrences(tree, "ipv6.hopopts.nxt").single()
                            else -> occurrence
                        }
                        openField(target)
                        compose.waitUntil(10_000) { resolved.get() != null }
                        if (protocol == "udp") {
                            assertTrue(resolved.get() is FieldReferenceResolution.NoReference)
                        } else if (protocol == "tls") {
                            assertTrue(resolved.get() is FieldReferenceResolution.Candidates)
                        } else {
                            assertTrue(resolved.get() is FieldReferenceResolution.SearchRequired)
                        }
                        report("negative", "$protocol ui " + resolved.get().javaClass.simpleName)
                        awaitText(app.getString(R.string.close))
                        referenceScreenshot("$protocol-fallback", prefix = batch)
                        click(app.getString(R.string.close))
                    }
                }
            }
        } finally { scope.cancel() }
    }

    private fun networkSection(name: String, frame: Int, path: String) = when (name) {
        "nas-eps.nas_msg_emm_type", "nas-eps.nas_msg_esm_type" -> "9.8"
        "nas-eps.emm.cause" -> "9.9.3.9"
        "nas-eps.esm.cause" -> "9.9.4.4"
        "lte-rrc.rrcConnectionReconfigurationComplete_element", "lte-rrc.rrc_TransactionIdentifier",
        "nr-rrc.RRCReconfigurationComplete_element", "nr-rrc.rrc_TransactionIdentifier" -> "6.2.2"
        "s1ap.procedureCode" -> listOf("9.1.8.4", "9.1.8.5", "9.1.8.6")[frame - 5]
        "s1ap.Cause" -> "9.2.1.3"
        "ngap.procedureCode" -> listOf("9.2.6.1", "9.2.6.2", "9.2.6.3", "9.2.5.2")[frame - 8]
        "ngap.Cause" -> "9.3.1.2"
        "gtpv2.message_type" -> "6.1.0"
        "gtpv2.teid" -> "5.4"
        "gtpv2.cause" -> "8.4"
        "gtp.message", "gtp.teid" -> "5.1"
        "pfcp.msg_type" -> "7.3"
        "pfcp.seid" -> "7.2.2.3"
        "pfcp.cause" -> "8.2.1"
        "sip.Method" -> "7.1"
        "sip.Status-Code" -> "7.2"
        "sip.CSeq", "sip.CSeq.seq", "sip.CSeq.method" -> "20.16"
        "rtp.seq", "rtp.timestamp", "rtp.p_type" -> "5.1"
        "rtcp.pt", "rtcp.ssrc.fraction", "rtcp.ssrc.jitter" -> when {
            path.startsWith("0.4.") -> "6.4.1"
            path.startsWith("0.5.") -> "6.4.2"
            path.startsWith("0.6.") && name == "rtcp.pt" -> "6.5"
            else -> error("Unexpected RTCP packet")
        }
        "sdp.media.media", "sdp.media.port", "sdp.media.proto" -> "5.14"
        "tls.handshake.type" -> "4"
        "tls.alert_message.desc" -> "6"
        "http.request.method" -> "9.1"
        "http.response.code" -> "15"
        "http2.flags.end_stream" -> if (path.startsWith("0.6.")) "6.2" else "6.1"
        "http2.length", "http2.type", "http2.streamid" -> "4.1"
        "quic.version", "quic.dcid", "quic.scid" -> when (frame) {
            6 -> "17.2"
            7 -> "17.2.1"
            8 -> "17.3.1"
            else -> error("Unexpected QUIC packet")
        }
        "sctp.data_tsn_raw" -> "3.3.1"
        "sctp.chunk_type" -> "3.2"
        else -> when (name.substringBefore('.')) {
            "udp" -> "rfc768-fields"
            "ipv6" -> "3"
            else -> "3.1"
        }
    }

    @Test
    fun dnsFromTree() = checkDnsTree(offline = false)

    @Test
    fun dnsOfflineRestart() = checkDnsTree(offline = true)

    private fun checkDnsTree(offline: Boolean) {
        assumeTrue(signedAcceptance && InstrumentationRegistry.getArguments().getString("dnsAccept") == "true")
        if (offline) assertNull(connectivity.activeNetwork)
        val repository = signedCatalog(allowAssets = !offline)
        val catalog = runBlocking { checkNotNull(repository.catalog()) }
        val shard = runBlocking { checkNotNull(repository.mapping(catalog, "dns")) }
        val dns = catalog.documents.values.filter { it.identity.editionId in catalog.routes.getValue("dns").editionIds }
        val header = dns.single { it.number == "RFC 1035" }
        val opt = dns.single { it.number == "RFC 6891" }
        val preferences = app.protocolReferencePreferences
        val scope = CoroutineScope(Dispatchers.IO)
        val downloads = if (officialRfc && !offline) app.protocolReferenceDownloads else fixtureDownloads(dns, offline, scope)
        if (!offline) runBlocking {
            for (document in dns) {
                preferences.setPreferredEdition(catalog.preferenceKey("dns", document.identity.editionId), null)
                for (part in ReferenceDocumentPart.entries) store.remove(document.identity, part)
            }
            assertEquals(ReferenceInstallPhase.Ready, downloads.request(header).use { it.await() }.phase)
            assertNull(store.readerMode(opt.identity))
        }
        val trees = dnsTrees()
        val native = NativeReferenceIdentity.current()
        val tree = trees.last()
        val resolver = FieldReferenceResolver(store)
        val resolved = AtomicReference<FieldReferenceResolution>()
        var mode = "normal"
        var started = 0L
        try {
            ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
                scenario.showFieldTree(tree, native, FieldReferenceSource.Frame(3, 1, 1), 8, downloads) { field ->
                    val context = when (mode) {
                        "missing" -> field.copy(semanticParentPath = listOf("dns"))
                        "wrong" -> field.copy(referenceEditionId = opt.identity.editionId)
                        else -> field
                    }
                    val result = when (mode) {
                        "conflict" -> resolver.resolve(context, catalog, shard.copy(mappings = shard.mappings + shard.mappings))
                        "hash" -> FieldReferenceResolver { store.locations(it.copy(textSha256 = "0".repeat(64))) }
                            .resolve(context, catalog, shard)
                        "unsupported" -> resolver.resolve(context, catalog.copy(routes = emptyMap()), null)
                        else -> resolver.resolve(context, repository, preferences::preferredEdition)
                    }
                    started = SystemClock.elapsedRealtimeNanos()
                    result.also(resolved::set)
                }
                fun select(name: String, index: Int = 0) {
                    val occurrence = referenceFieldOccurrences(tree, name)[index]
                    resolved.set(null)
                    openField(occurrence)
                    compose.waitUntil(10_000) { resolved.get() != null }
                    report("selected", listOf(mode, name, occurrence.occurrencePath, resolved.get().javaClass.simpleName).joinToString(" "))
                }
                fun reader(document: ReferenceDocumentArtifact, section: String, screenshot: String) {
                    val activity = awaitActivity<ProtocolDocumentActivity>(20_000)
                    val exact = resolved.get() as FieldReferenceResolution.Exact
                    val expected = checkNotNull(activity.intent.readerRequest())
                    assertEquals(document.identity, expected.identity)
                    assertEquals(section, expected.sectionId)
                    assertEquals(section, exact.reference.location.sectionId)
                    awaitText(section + " " + expected.sectionTitle)
                    report("dns_open_us", screenshot + " " + (SystemClock.elapsedRealtimeNanos() - started) / 1000)
                    verifyRenderedBody(activity, expected, "dns-$screenshot", started)
                    val bottom = compose.onNodeWithText(section + " " + expected.sectionTitle)
                        .fetchSemanticsNode().boundsInWindow.bottom.toInt()
                    referenceScreenshot(screenshot, bottom)
                    compose.runOnUiThread { activity.finish() }
                    awaitActivity<ComponentActivity>()
                }
                select("dns.resp.ext_rcode")
                if (!offline) {
                    val candidate = resolved.get() as FieldReferenceResolution.Candidates
                    assertEquals(opt.identity, candidate.edition.document.identity)
                    assertEquals(ReferenceReadiness.BodyMissing, candidate.references.single().readiness)
                    awaitText(app.getString(R.string.reference_candidates))
                    referenceScreenshot("download")
                    click(app.getString(R.string.reference_download_document,
                        Formatter.formatShortFileSize(app, opt.download.downloadBytes.toLong())))
                }
                reader(opt, "6.1.3", if (offline) "offline" else "installed")
                if (offline) return@use
                for (pinned in listOf(false, true)) {
                    if (pinned) runBlocking {
                        preferences.setPreferredEdition(catalog.preferenceKey("dns", header.identity.editionId), header.identity.editionId)
                    }
                    select("dns.flags.rcode")
                    reader(header, "4.1.1", "base-" + pinned)
                    select("dns.resp.ext_rcode")
                    reader(opt, "6.1.3", "extended-" + pinned)
                }
                repeat(2) {
                    select("dns.resp.ttl", it)
                    reader(header, "4.1.3", "ttl-" + it)
                }
                select("dns.resp.edns0_version")
                reader(opt, "6.1.3", "version")
                for (case in listOf("missing", "conflict", "hash", "wrong", "unsupported", "generated", "unmapped")) {
                    mode = case
                    select(when (case) {
                        "generated" -> "dns.qry.name.len"
                        "unmapped" -> "dns.count.answers"
                        else -> "dns.flags.rcode"
                    })
                    when (case) {
                        "generated" -> assertEquals(FieldReferenceResolution.NoReference(
                            FieldReferenceResolution.NoReference.Reason.ImplementationOnly), resolved.get())
                        "wrong" -> assertTrue(resolved.get() is FieldReferenceResolution.VersionUnavailable)
                        "unsupported" -> awaitText(app.getString(R.string.reference_official_source, "RFC 1035"))
                        "unmapped" -> {
                            assertTrue(resolved.get() is FieldReferenceResolution.ChooseDocument)
                            referenceScreenshot("choice")
                            click(header.number + " · " + header.title)
                            compose.waitUntil(10_000) { resolved.get() is FieldReferenceResolution.SearchRequired }
                        }
                        else -> {
                            val candidates = resolved.get() as FieldReferenceResolution.Candidates
                            if (case == "hash") assertEquals(ReferenceReadiness.PositionUnverified, candidates.references.single().readiness)
                        }
                    }
                    awaitText(app.getString(R.string.close))
                    referenceScreenshot(case)
                    click(app.getString(R.string.close))
                }
            }
            measureDns(trees, native, dns, repository)
        } finally { scope.cancel() }
    }

    private fun verifyRenderedBody(activity: ProtocolDocumentActivity, target: ReferenceReaderRequest,
        label: String, started: Long) {
        if (InstrumentationRegistry.getArguments().getString("measureBody") != "true") return
        var plainText: String? = null
        var fileKey = ""
        var format = ""
        runBlocking {
            store.withReader(target.identity) { lease ->
                val reader = checkNotNull(lease)
                format = reader.format
                val section = checkNotNull(reader.uniqueSection(checkNotNull(target.sectionId)))
                fileKey = section.fileKey
                val body = checkNotNull(reader.read(fileKey))
                check(body.isNotBlank())
                if (reader.format == "rfc_txt") plainText = body
            }
        }
        var rows = 0
        var elapsed = 0L
        var lastState = "init format=$format fileKey=$fileKey"
        try {
            compose.waitUntil(20_000) {
                val bounds = plainText?.let { body ->
                    val nodes = compose.onAllNodes(hasText(body)).fetchSemanticsNodes()
                    if (nodes.size != 1) {
                        lastState = "format=$format fileKey=$fileKey textNodes=${nodes.size} focus=${activity.hasWindowFocus()}"
                        return@waitUntil false
                    }
                    val area = nodes.single().boundsInWindow
                    Rect(area.left.toInt(), area.top.toInt(), area.right.toInt(), area.bottom.toInt())
                } ?: compose.runOnUiThread {
                    val view = webView(activity.window.decorView)
                    if (view == null) {
                        lastState = "format=$format fileKey=$fileKey webView=null focus=${activity.hasWindowFocus()}"
                        return@runOnUiThread null
                    }
                    val expectedUrl = "https://appassets.androidplatform.net/reader/sections/$fileKey.html"
                    val visibleRect = Rect()
                    val visible = view.getGlobalVisibleRect(visibleRect)
                    if (view.progress != 100 || view.contentHeight <= 0 ||
                        view.url?.substringBefore('#') != expectedUrl || !visible
                    ) {
                        lastState = "format=$format fileKey=$fileKey progress=${view.progress} contentHeight=${view.contentHeight} " +
                            "url=${view.url} visible=$visible rect=$visibleRect focus=${activity.hasWindowFocus()}"
                        return@runOnUiThread null
                    }
                    visibleRect
                } ?: return@waitUntil false
                val screen = instrumentation.uiAutomation.takeScreenshot()
                if (screen == null) {
                    lastState = "format=$format fileKey=$fileKey screenshot=null bounds=$bounds focus=${activity.hasWindowFocus()}"
                    return@waitUntil false
                }
                try {
                    elapsed = (SystemClock.elapsedRealtimeNanos() - started) / 1000
                    val intersected = bounds.intersect(0, 0, screen.width, screen.height)
                    if (!intersected || bounds.width() < 100) {
                        lastState = "format=$format fileKey=$fileKey intersected=$intersected bounds=$bounds " +
                            "screen=${screen.width}x${screen.height} focus=${activity.hasWindowFocus()}"
                        return@waitUntil false
                    }
                    var maxChanges = 0
                    rows = (bounds.top + 4 until bounds.bottom - 4 step 4).count { row ->
                        var changes = 0
                        var previous = screen.getPixel(bounds.left + 4, row) and 255
                        for (column in bounds.left + 8 until bounds.right - 4 step 4) {
                            val value = screen.getPixel(column, row) and 255
                            if (kotlin.math.abs(previous - value) > 45) changes++
                            previous = value
                        }
                        if (changes > maxChanges) maxChanges = changes
                        changes >= 8
                    }
                    lastState = "format=$format fileKey=$fileKey bounds=$bounds screen=${screen.width}x${screen.height} " +
                        "rows=$rows maxChanges=$maxChanges focus=${activity.hasWindowFocus()}"
                    rows >= 4
                } finally {
                    screen.recycle()
                }
            }
        } catch (failure: Throwable) {
            val focus = runCatching {
                val descriptor = instrumentation.uiAutomation.executeShellCommand(
                    "dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'"
                )
                android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor).bufferedReader().use { it.readText().trim() }
            }.getOrElse { it.toString() }
            runCatching {
                instrumentation.uiAutomation.takeScreenshot()?.let { screen ->
                    try {
                        File(app.cacheDir, "body-timeout-$label.png").outputStream().use {
                            screen.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it)
                        }
                    } finally {
                        screen.recycle()
                    }
                }
            }
            throw AssertionError("verifyRenderedBody failed for $label: $lastState; window=[$focus]", failure)
        }
        report("body_us", "$label $elapsed $rows $fileKey")
    }

    private fun referenceScreenshot(name: String, headingBottom: Int? = null, prefix: String = "dns") {
        compose.waitForIdle()
        SystemClock.sleep(400) // Allow window transitions to settle before capturing the dialog or heading.
        val capture = instrumentation.uiAutomation.executeShellCommand("screencap -p")
        val screen = android.os.ParcelFileDescriptor.AutoCloseInputStream(capture).use {
            checkNotNull(android.graphics.BitmapFactory.decodeStream(it))
        }
        val image = headingBottom?.let { android.graphics.Bitmap.createBitmap(screen, 0, 0, screen.width, it) } ?: screen
        File(app.cacheDir, prefix + "-" + name + ".png").outputStream().use {
            check(image.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it))
        }
        image.recycle()
        if (image !== screen) screen.recycle()
    }

    private fun measureDns(trees: List<ProtocolNode>, native: NativeReferenceIdentity,
        documents: List<ReferenceDocumentArtifact>, repository: ReferenceCatalogRepository) = runBlocking {
        val resolver = FieldReferenceResolver(store)
        val samples = mutableListOf<Long>()
        val sections = listOf("4.1.1", "4.1.1", "4.1.1", "4.1.1", "4.1.2", "4.1.2", "4.1.3", "6.1.3", "6.1.3", "6.1.4")
        trees.forEachIndexed { index, tree ->
            dnsFields.zip(sections).forEach { (name, section) ->
                for (occurrence in referenceFieldOccurrences(tree, name)) {
                    val field = checkNotNull(FieldReferenceContext.from(occurrence, FieldReferenceSource.Frame(index + 1L, 1, 1), native))
                    val start = SystemClock.elapsedRealtimeNanos()
                    val result = resolver.resolve(field, repository) as FieldReferenceResolution.Exact
                    samples.add((SystemClock.elapsedRealtimeNanos() - start) / 1000)
                    assertEquals(section, result.reference.location.sectionId)
                    val number = if (section.startsWith("4")) "RFC 1035" else "RFC 6891"
                    assertEquals(documents.single { it.number == number }.identity, result.reference.document.identity)
                    report("hit", listOf(index + 1, name, field.occurrencePath, result.reference.document.identity.editionId, section).joinToString(" "))
                }
            }
        }
        assertEquals(24, samples.size)
        report("dns_lookup_us", samples.joinToString(","))
        val search = ReferenceSearchRepository(store)
        val questions = listOf("Header section format", "Question section format", "Resource record format", "QTYPE values",
            "TYPE values", "OPT Record TTL Field Use", "Flags", "OPCODE", "QNAME", "EXTENDED-RCODE")
        val answers = listOf("4.1.1", "4.1.2", "4.1.3", "3.2.3", "3.2.2", "6.1.3", "6.1.4", "4.1.1", "4.1.2", "6.1.3")
        val times = mutableListOf<Long>()
        var hits = 0
        for ((input, answer) in questions.zip(answers)) {
            val document = documents.single { it.number == if (answer.startsWith("6")) "RFC 6891" else "RFC 1035" }
            val start = SystemClock.elapsedRealtimeNanos()
            val page = search.search(ReferenceSearchQuery(input, listOf(document.identity)))
            times.add((SystemClock.elapsedRealtimeNanos() - start) / 1000)
            val top = page.results.take(5).map { it.sectionId }
            report("dns_query", input + " | " + answer + " | " + top.joinToString(","))
            if (answer in top) hits++
        }
        report("dns_search_us", times.joinToString(","))
        assertTrue("DNS top5 hits: " + hits, hits >= 9)
    }

    private fun decodedTcpTree(): ProtocolNode {
        NativeTestSupport.awaitApplicationEngine()
        val file = File.createTempFile("s6-authored-", ".pcap", app.cacheDir)
        try {
            val data = authoredReferenceTcpFrame(32)
            RawPcapWriter(file.outputStream().buffered()).use { writer ->
                writer.writeHeader()
                writer.writePacketMicros(1_700_000_000_000_000L, data, data.size)
            }
            val handle = NativeEngine.openFile(file.absolutePath, null)
            assertTrue(handle > 0)
            try {
                val json = JSONObject(NativeEngine.getPacketDetails(handle, 0))
                assertTrue(json.getBoolean("success"))
                return ProtocolTreeJson.parse(json)
            } finally { NativeEngine.closeFile(handle) }
        } finally { file.delete() }
    }

    private fun tcpMapping(): Pair<ReferenceCatalog, ReferenceMappingShard> {
        val bytes = instrumentation.context.assets.open("protocol-reference-s6/tcp.json").use { it.readBytes() }
        val data = ReferenceJson.decode(bytes).objectValue()
        val dependencies = data["mappings"].arrayValue(4096).flatMap { entry ->
            entry.objectValue()["targets"].arrayValue(256).map { target ->
                EditionLocation.from(target.objectValue()["location"].objectValue()).index
            }
        }.toSet()
        val hash = digest(bytes)
        val resource = ReferenceResource("https://example.invalid/tcp.json", "none", bytes.size, hash, bytes.size, hash)
        val pkg = ReferenceMappingPackage("tcp", data["bundleRevision"] as Long, data["nativeVersion"] as String,
            data["nativeBuildId"] as String, resource, dependencies)
        val route = ReferenceProtocolRoute("tcp", listOf("tcp."), dependencies.map { it.editionId }.toSet())
        val catalog = ReferenceCatalog(1, mapOf("tcp" to route), frozenRfc9293.associateBy { it.identity }, mapOf("tcp" to pkg))
        return catalog to ReferenceMappingShard.from(bytes, pkg)
    }

    private fun tcpResolver(): suspend (FieldReferenceContext) -> FieldReferenceResolution {
        val resolver = FieldReferenceResolver(store)
        if (signedAcceptance) {
            val repository = signedCatalog(allowAssets = false)
            return { resolver.resolve(it, repository) }
        }
        val (catalog, shard) = tcpMapping()
        return { resolver.resolve(it, catalog, shard) }
    }

    private fun signedCatalog(allowAssets: Boolean): ReferenceCatalogRepository {
        val assets = instrumentation.context.assets
        val prefix = "protocol-reference-s8"
        val keyBytes = assets.open("$prefix/fixture-keys.json").use { it.readBytes() }
        val keys = ReferenceJson.decode(keyBytes).objectValue().mapValues {
            ReferenceCatalogVerifier.decodePublicKey(it.value as String)
        }
        return ReferenceCatalogRepository(File(app.cacheDir, "s8-catalog-${digest(keyBytes)}"),
            "https://example.invalid/releases/r1".toHttpUrl(), keys, BuildConfig.VERSION_NAME,
            ReferenceContentSource { url, maximumBytes ->
                if (!allowAssets) throw IOException("Expected to use the signed local cache")
                val name = url.toHttpUrl().pathSegments.last()
                val asset = if (name.endsWith(".gz")) "$name.fixture" else name
                assets.open("$prefix/r1/$asset").use { it.readBytes().also { bytes -> require(bytes.size <= maximumBytes) } }
            }, allowFixture = true)
    }

    private fun ActivityScenario<ComponentActivity>.showFieldTree(
        tree: ProtocolNode, identity: NativeReferenceIdentity, source: FieldReferenceSource,
        expansionDepth: Int = 2, downloads: ReferenceDownloadManager = app.protocolReferenceDownloads,
        resolve: suspend (FieldReferenceContext) -> FieldReferenceResolution
    ) = onActivity { host ->
        val model = ProtocolReferenceViewModel(host.lifecycleScope, resolve, store::readerMode, downloads::request)
        host.setContent {
            LayerAnalyzerTheme {
                ProtocolTreeView(root = tree, selectedNode = null, defaultExpansionDepth = expansionDepth,
                    onFieldSelected = {}, onApplyFieldAsFilter = {}, showAnalysisActions = false,
                    onOpenFieldReference = { occurrence ->
                        val field = checkNotNull(FieldReferenceContext.from(occurrence, source, identity))
                        model.open(field, ProtocolReferenceAction.ViewSpecification) { true }
                    })
                ProtocolReferencePanel(model)
            }
        }
    }

    private fun openField(tree: ProtocolNode, abbreviation: String) =
        openField(referenceFieldOccurrences(tree, abbreviation).single())

    private fun openField(occurrence: ProtocolFieldOccurrence) {
        val path = occurrence.occurrencePath
        compose.onNode(hasScrollAction()).performScrollToKey(path)
        compose.onNodeWithTag("protocol-tree:$path").assertIsDisplayed().performTouchInput { longClick() }
        click(app.getString(R.string.reference_view_specification))
    }

    private fun assertReaderRequest(activity: ProtocolDocumentActivity, expected: ReferenceReaderRequest) {
        assertEquals(expected, activity.intent.readerRequest())
    }

    private fun windowRequest(document: ReferenceDocumentArtifact) =
        ReferenceReaderRequest(document, "3.1", "Header Format", anchor = WINDOW_ANCHOR)

    private fun processPssKiB(): Int = Debug.MemoryInfo().also(Debug::getMemoryInfo).totalPss

    private inline fun <reified T : ComponentActivity> awaitActivity(timeoutMs: Long = 10_000): T {
        var active: T? = null
        compose.waitUntil(timeoutMs) {
            active = compose.runOnUiThread {
                ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED).filterIsInstance<T>().singleOrNull()
            }
            active != null
        }
        return checkNotNull(active)
    }

    private fun click(label: String) {
        awaitText(label)
        compose.onNodeWithText(label).performClick()
    }

    private fun awaitText(label: String) {
        compose.waitUntil(10_000) { compose.onAllNodes(hasText(label)).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText(label).assertIsDisplayed()
    }

    private fun webView(view: View): WebView? {
        if (view is WebView) return view
        if (view is ViewGroup) {
            for (index in 0 until view.childCount) webView(view.getChildAt(index))?.let { return it }
        }
        return null
    }

    private fun swipeLeft(bounds: Rect, y: Int) {
        val start = SystemClock.uptimeMillis()
        for (step in 0..10) {
            val action = when (step) {
                0 -> MotionEvent.ACTION_DOWN
                10 -> MotionEvent.ACTION_UP
                else -> MotionEvent.ACTION_MOVE
            }
            val x = bounds.left + bounds.width() * (0.9f - 0.08f * step)
            touch(start, action, x, y.toFloat())
            SystemClock.sleep(20)
        }
    }

    private fun touch(start: Long, action: Int, x: Float, y: Float) {
        val event = MotionEvent.obtain(start, SystemClock.uptimeMillis(), action, x, y, 0)
        try { instrumentation.sendPointerSync(event) } finally { event.recycle() }
    }

    private fun renderedLink(row: Rect, color: Int): Point? {
        // The test link is the only element drawn in the theme's primary color in this row.
        val pixels = IntArray(row.width() * row.height())
        val bitmap = checkNotNull(instrumentation.uiAutomation.takeScreenshot())
        try { bitmap.getPixels(pixels, 0, row.width(), row.left, row.top, row.width(), row.height()) }
        finally { bitmap.recycle() }
        val ink = Rect()
        for (index in pixels.indices) {
            if (pixels[index] != color) continue
            val x = row.left + index % row.width()
            val y = row.top + index / row.width()
            ink.union(x, y, x + 1, y + 1)
        }
        return if (ink.width() > 20 && ink.height() > 5) Point(ink.centerX(), ink.centerY()) else null
    }

    private fun report(key: String, value: String) =
        instrumentation.sendStatus(2, Bundle().apply { putString("s6_$key", value) })

    private fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").apply { update(bytes) }.finishSha256()

    private companion object {
        const val WINDOW_ANCHOR = "section-3.1-6.16.2"
    }
}
