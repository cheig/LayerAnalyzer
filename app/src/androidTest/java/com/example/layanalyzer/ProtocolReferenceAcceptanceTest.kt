package com.example.layanalyzer

import android.database.sqlite.SQLiteDatabase
import android.os.Bundle
import android.os.Debug
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.reference.download.ReferenceBodyDownload
import com.example.layanalyzer.data.reference.download.ReferenceDownloadManager
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.download.ReferenceStaging
import com.example.layanalyzer.data.reference.download.finishSha256
import com.example.layanalyzer.data.reference.runtime.EditionLocation
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolution
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolver
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import com.example.layanalyzer.data.reference.runtime.packagedReferenceCatalog
import com.example.layanalyzer.data.reference.sections.REFERENCE_TEXT_NORMALIZATION
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.Call
import okhttp3.EventListener
import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolReferenceAcceptanceTest {
    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val crashWork get() = File(context.cacheDir, "protocol-reference-s5-crash")

    @Test
    fun officialRfcDownloadsThenReopensOffline() = withWork { root ->
        assumeTrue(InstrumentationRegistry.getArguments().getString("s5OfficialRfc") == "true")
        val (html, text) = frozenRfc9293
        val client = OkHttpClient.Builder().callTimeout(30, TimeUnit.SECONDS).eventListener(object : EventListener() {
            override fun callFailed(call: Call, ioe: IOException) {
                report("s5_rfc_http_error", ioe.javaClass.simpleName)
            }
        }).build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            ReferenceDocumentStore(context, root).use { store ->
                val manager = ReferenceDownloadManager(scope, ReferenceStaging(root), ReferenceBodyDownload(client), store)
                for (document in listOf(html, text)) {
                    val state = manager.request(document).use { withTimeout(45_000) { it.await() } }
                    assertEquals("${document.format} ${state.failedPhase}", ReferenceInstallPhase.Ready, state.phase)
                    assertEquals(document.identity.artifactSha256, hash(checkNotNull(store.openSource(document.identity))))
                }
            }
            ReferenceDocumentStore(context, root).use { reopened ->
                val calls = AtomicInteger()
                val offline = OkHttpClient.Builder().addInterceptor {
                    calls.incrementAndGet()
                    throw IOException("Offline in acceptance harness")
                }.build()
                val manager = ReferenceDownloadManager(scope, ReferenceStaging(root), ReferenceBodyDownload(offline), reopened)
                for (document in listOf(html, text)) {
                    val state = manager.request(document).use { withTimeout(5_000) { it.await() } }
                    assertEquals(ReferenceInstallPhase.Ready, state.phase)
                    assertTrue(checkNotNull(reopened.openSection(document.identity, "3.1")).text.readText().contains("Sequence Number"))
                }
                assertEquals(0, calls.get())
                val window = EditionLocation(html.identity, "rfc9293-sec3.1-window", "3.1", "Header Format", "paragraph",
                    "section-3.1-6.16.2", null, null, "bits 112..127", null,
                    "d8e084ca64075b666cebe9e81303a488b4d94b9928f979bf775a838c917d7ded",
                    REFERENCE_TEXT_NORMALIZATION, html.format, null)
                assertEquals(listOf(window), reopened.locations(window))
                assertEquals(emptyList<EditionLocation>(), reopened.locations(window.copy(bitRange = "bits 144..159")))
                report("s5_rfc", "htmlBytes=532829 txtBytes=263696 offlineNetworkCalls=${calls.get()} windowProof=PASS")
            }
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun measuresLargeSyntheticDocxImports() = withWork { work ->
        assumeTrue(InstrumentationRegistry.getArguments().getString("s5MeasureDocx") == "true")
        for ((xmlTarget, expectedSections) in listOf(43_575_352L to 1266, 53_395_874L to 1371)) {
            val root = File(work, "store-$expectedSections")
            val input = File(work, "source.docx")
            val xmlBytes = syntheticDocx(input, xmlTarget, expectedSections)
            val doc = fixture(input, "3gpp_docx_zip")
            val baselinePss = pss()
            val baselineHeap = heap()
            val peakPss = AtomicInteger(baselinePss)
            val peakHeap = AtomicLong(baselineHeap)
            val samples = AtomicInteger(1)
            val sampler = CoroutineScope(Dispatchers.Default).launch {
                while (isActive) {
                    peakPss.updateAndGet { maxOf(it, pss()) }
                    peakHeap.updateAndGet { maxOf(it, heap()) }
                    samples.incrementAndGet()
                    delay(35)
                }
            }
            val start = SystemClock.elapsedRealtime()
            val elapsed = try {
                ReferenceDocumentStore(context, root).use { store ->
                    assertEquals(ReferenceOpenMode.Sections, store.install(doc, input) {})
                }
                SystemClock.elapsedRealtime() - start
            } finally {
                sampler.cancelAndJoin()
            }
            val sectionCount = integerQuery(root, "SELECT COUNT(*) FROM document_sections")
            assertEquals(expectedSections, sectionCount)
            assertEquals(sectionCount, integerQuery(root, "SELECT COUNT(*) FROM document_fts"))
            report("s5_docx_metric", "synthetic=true xmlBytes=$xmlBytes inputBytes=${input.length()} inputSha256=${doc.identity.artifactSha256} " +
                "milliseconds=$elapsed sections=$sectionCount dbBytes=${File(root, "reference.db").length()} " +
                "baselinePssKiB=$baselinePss peakPssKiB=${peakPss.get()} baselineHeapBytes=$baselineHeap peakHeapBytes=${peakHeap.get()} samples=${samples.get()}")
        }
    }

    @Test
    fun officialTs24501DownloadsSlicesAndVerifiesOnDevice() = withWork { work ->
        assumeTrue(InstrumentationRegistry.getArguments().getString("s5OfficialTs24501") == "true")
        val client = OkHttpClient.Builder().callTimeout(120, TimeUnit.SECONDS).eventListener(object : EventListener() {
            override fun callFailed(call: Call, ioe: IOException) {
                report("s5_ts24501_http_error", ioe.javaClass.simpleName)
            }
        }).build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            for (document in frozenTs24501) {
                val root = File(work, "store-${document.version}")
                val downloadStart = SystemClock.elapsedRealtime()
                ReferenceDocumentStore(context, root).use { store ->
                    val manager = ReferenceDownloadManager(scope, ReferenceStaging(root), ReferenceBodyDownload(client), store)
                    val state = manager.request(document).use { withTimeout(240_000) { it.await() } }
                    assertEquals("${document.version} ${state.failedPhase} unavailable=${state.sourceUnavailable}", ReferenceInstallPhase.Ready, state.phase)
                    assertEquals(document.identity.artifactSha256, hash(checkNotNull(store.openSource(document.identity))))
                }
                val downloadAndInstallMs = SystemClock.elapsedRealtime() - downloadStart

                val sliceOnlyRoot = File(work, "slice-only-${document.version}")
                val baselinePss = pss()
                val baselineHeap = heap()
                val peakPss = AtomicInteger(baselinePss)
                val peakHeap = AtomicLong(baselineHeap)
                val samples = AtomicInteger(1)
                val sampler = CoroutineScope(Dispatchers.Default).launch {
                    while (isActive) {
                        peakPss.updateAndGet { maxOf(it, pss()) }
                        peakHeap.updateAndGet { maxOf(it, heap()) }
                        samples.incrementAndGet()
                        delay(35)
                    }
                }
                val sliceOnlyMs = try {
                    ReferenceDocumentStore(context, root).use { downloaded ->
                        val sourceFile = checkNotNull(downloaded.openSource(document.identity))
                        val sliceStart = SystemClock.elapsedRealtime()
                        ReferenceDocumentStore(context, sliceOnlyRoot).use { sliceStore ->
                            assertEquals(ReferenceOpenMode.Sections, sliceStore.install(document, sourceFile) {})
                        }
                        SystemClock.elapsedRealtime() - sliceStart
                    }
                } finally {
                    sampler.cancelAndJoin()
                }

                val sectionCount = integerQuery(root, "SELECT COUNT(*) FROM document_sections")
                val ftsRows = integerQuery(root, "SELECT COUNT(*) FROM document_fts")
                assertTrue("Expected >= 1200 sections for ${document.version}, got $sectionCount", sectionCount >= 1200)
                assertEquals(sectionCount, ftsRows)

                ReferenceDocumentStore(context, root).use { reopened ->
                    val calls = AtomicInteger()
                    val offline = OkHttpClient.Builder().addInterceptor {
                        calls.incrementAndGet()
                        throw IOException("Offline in acceptance harness")
                    }.build()
                    val manager = ReferenceDownloadManager(scope, ReferenceStaging(root), ReferenceBodyDownload(offline), reopened)
                    val state = manager.request(document).use { withTimeout(5_000) { it.await() } }
                    assertEquals(ReferenceInstallPhase.Ready, state.phase)
                    assertEquals(0, calls.get())

                    val secIdentity = checkNotNull(reopened.openSection(document.identity, "9.11.3.4"))
                    val identityHtml = secIdentity.html.readText()
                    val identityText = secIdentity.text.readText()
                    assertTrue(identityHtml.contains("<table") && identityHtml.contains("colspan="))
                    assertTrue(identityText.contains("5GS mobile identity", ignoreCase = true))

                    val secDnn = checkNotNull(reopened.openSection(document.identity, "9.11.2.1B"))
                    assertTrue(secDnn.text.readText().contains("DNN"))

                    val secReleaseCheck = checkNotNull(reopened.openSection(document.identity, "9.11.3.1"))
                    val nvlSatnrPresent = secReleaseCheck.text.readText().contains("NVL-SATNR")
                    assertEquals(document.release == 18L, nvlSatnrPresent)

                    val sectionsBytes = File(root, "artifacts").walkTopDown()
                        .filter { it.isFile && (it.parentFile.name == "sections" || it.parentFile.name == "media") }
                        .sumOf { it.length() }
                    val dbBytes = File(root, "reference.db").length()
                    report(
                        "s5_ts24501_official",
                        "editionId=${document.identity.editionId} release=${document.release} " +
                            "downloadAndInstallMs=$downloadAndInstallMs sliceOnlyMs=$sliceOnlyMs " +
                            "sections=$sectionCount ftsRows=$ftsRows dbBytes=$dbBytes sectionsBytes=$sectionsBytes " +
                            "baselinePssKiB=$baselinePss peakPssKiB=${peakPss.get()} " +
                            "baselineHeapBytes=$baselineHeap peakHeapBytes=${peakHeap.get()} samples=${samples.get()} " +
                            "tableHasColspan=true nvlSatnrPresent=$nvlSatnrPresent offlineNetworkCalls=${calls.get()}"
                    )
                }
            }
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun holdsSecondInstallationOpenForForceStop(): Unit = runBlocking {
        assumeTrue(InstrumentationRegistry.getArguments().getString("s5CrashProbe") == "true")
        check(!crashWork.exists() || crashWork.deleteRecursively())
        val work = crashWork.apply { mkdirs() }
        val body = File(work, "source.txt").apply { writeText("1.  Recoverable chapter\nAn earlier installation stays readable.\n") }
        val doc = fixture(body, "rfc_txt")
        ReferenceDocumentStore(context, File(work, "store")).use { store ->
            store.install(doc, body) {}
            assertNotNull(store.openSection(doc.identity, "1"))
            var installingEvents = 0
            store.install(doc.copy(identity = doc.identity.copy(indexRevision = 2)), body) { phase ->
                if (phase == ReferenceInstallPhase.Installing && ++installingEvents == 2) {
                    File(work, "armed").writeText("active SQLite transaction")
                    report("s5_crash_armed", "activeSQLiteTransaction")
                    check(CountDownLatch(1).await(35, TimeUnit.SECONDS)) { "Force-stop barrier timed out" }
                }
            }
            error("Force-stop did not interrupt the second installation")
        }
    }

    @Test
    fun nextProcessRecoversInterruptedInstallation() = runBlocking {
        assumeTrue(InstrumentationRegistry.getArguments().getString("s5CrashProbe") == "true")
        val work = crashWork
        assertTrue(File(work, "armed").isFile)
        val doc = fixture(File(work, "source.txt"), "rfc_txt")
        val root = File(work, "store")
        try {
            ReferenceDocumentStore(context, root).use { store ->
                store.recover()
                assertNotNull(store.openSection(doc.identity, "1"))
                assertNull(store.installed(doc.identity.copy(indexRevision = 2)))
                assertFalse(File(root, "staging").listFiles().orEmpty().any { it.name.startsWith("job-") })
                assertEquals(1, integerQuery(root, "SELECT COUNT(*) FROM installation_jobs WHERE index_revision = 2 AND state = 'interrupted'"))
                assertEquals(ReferenceOpenMode.Sections, store.install(doc.copy(identity = doc.identity.copy(indexRevision = 2)),
                    File(work, "source.txt")) {})
                assertNotNull(store.openSection(doc.identity, "1"))
            }
            report("s5_crash_recovery", "staging=cleared oldRevision=readable interrupted=recorded retry=ready")
        } finally {
            work.deleteRecursively()
        }
    }

    @Test
    fun liveHostedCatalogFetchesAndVerifiesOnDevice() = runBlocking {
        assumeTrue(InstrumentationRegistry.getArguments().getString("s8LiveCatalog") == "true")
        val catalogDir = File(context.filesDir, "protocol-reference/catalog")
        catalogDir.deleteRecursively()
        try {
            val repository = checkNotNull(packagedReferenceCatalog(context, BuildConfig.VERSION_NAME, null))
            val catalog = checkNotNull(withTimeout(60_000) { repository.catalog(refresh = true) })
            assertTrue(catalog.revision >= 1L)
            val manifest = checkNotNull(InstrumentationRegistry.getArguments().getString("s8ExpectedArtifacts")) {
                "Supply the release manifest as editionId@artifactSha256@indexRevision entries separated by |"
            }.split('|').toSet()
            assertEquals(manifest, catalog.documents.keys.map { "${it.editionId}@${it.artifactSha256}@${it.indexRevision}" }.toSet())
            assertTrue(catalog.documents.keys.containsAll(frozenRfc9293.map { it.identity }))
            val nasDocs = catalog.documents.values.filter { it.identity.editionId.startsWith("3gpp-ts-24.501") }
            assertTrue(nasDocs.map { it.release }.containsAll(listOf(17L, 18L)))
            assertTrue(nasDocs.all { it.skeleton == null && it.downloadAvailable })

            val tcpShard = checkNotNull(withTimeout(60_000) { repository.mapping(catalog, "tcp") })
            val nasShard = checkNotNull(withTimeout(60_000) { repository.mapping(catalog, "nas-5gs") })
            val native = NativeReferenceIdentity.current()
            val resolver = FieldReferenceResolver()

            val tcpField = FieldReferenceContext(
                fieldAbbreviation = "tcp.window_size_value",
                fieldName = "Window",
                fieldType = "FT_UINT16",
                generated = false,
                protocolFamily = "tcp",
                protocolPath = listOf("tcp", "tcp.window_size_value"),
                semanticParentPath = listOf("tcp"),
                parentIeLabels = emptyList(),
                occurrencePath = "0.2.8",
                sourceReference = FieldReferenceSource.Frame(1, 1, 1),
                nativeIdentity = native
            )
            val tcpRes = resolver.resolve(tcpField, catalog, tcpShard) as FieldReferenceResolution.Candidates
            assertEquals("ietf-rfc-9293-en", tcpRes.edition.document.identity.editionId)
            assertTrue(tcpRes.references.any { it.location.sectionId == "3.1" })

            val nasField = FieldReferenceContext(
                fieldAbbreviation = "nas-5gs.mm.nvl_satnr_b1",
                fieldName = "NVL-SATNR",
                fieldType = "FT_BOOLEAN",
                generated = false,
                protocolFamily = "nas-5gs",
                protocolPath = listOf("nas-5gs", "text", "nas-5gs.mm.nvl_satnr_b1"),
                semanticParentPath = listOf("nas-5gs"),
                parentIeLabels = listOf("5GMM capability"),
                occurrencePath = "0.3.4",
                sourceReference = FieldReferenceSource.Cellular(1, 0, 1, 0, 0),
                nativeIdentity = native,
                messageType = "0x41",
                messageTypeField = "nas-5gs.mm.message_type",
                extendedProtocolDiscriminator = "0x7e",
                iei = "0x10",
                release = 18
            )
            val nasR18 = resolver.resolve(nasField, catalog, nasShard) as FieldReferenceResolution.Candidates
            assertEquals("3gpp-ts-24.501-18.8.0-en", nasR18.edition.document.identity.editionId)
            assertTrue(nasR18.references.any { it.location.sectionId == "9.11.3.1" })

            val nasR17 = resolver.resolve(
                nasField.copy(referenceEditionId = "3gpp-ts-24.501-17.12.0-en", release = 17),
                catalog,
                nasShard
            )
            assertTrue(nasR17 is FieldReferenceResolution.VersionUnavailable)

            report(
                "s8_live_catalog",
                "revision=${catalog.revision} documents=${catalog.documents.size} " +
                    "native=${native.version}:${native.buildId} " +
                    "tcpEdition=${tcpRes.edition.document.identity.editionId} " +
                    "nasR18=${nasR18.edition.document.identity.editionId} nasR17=VersionUnavailable"
            )
        } finally {
            catalogDir.deleteRecursively()
        }
    }

    private fun syntheticDocx(file: File, goal: Long, sections: Int): Long {
        val content = "<w:p><w:r><w:t>Fictional protocol field and window documentation. </w:t></w:r></w:p>".repeat(12).toByteArray()
        val copies = (goal / (sections * content.size)).toInt()
        var xmlBytes = 0L
        ZipOutputStream(file.outputStream().buffered()).use { zip ->
            zip.putNextEntry(ZipEntry("word/document.xml").apply { time = 0L })
            fun write(bytes: ByteArray) {
                zip.write(bytes)
                xmlBytes += bytes.size
            }
            write("""<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>""".toByteArray())
            for (id in 1..sections) {
                write("""<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>$id Generated specimen</w:t></w:r></w:p>""".toByteArray())
                repeat(copies) { write(content) }
            }
            write("</w:body></w:document>".toByteArray())
            zip.closeEntry()
        }
        return xmlBytes
    }

    private fun fixture(file: File, format: String): ReferenceDocumentArtifact {
        val sha = hash(file)
        val resource = ReferenceResource("https://www.rfc-editor.org/example", "none", file.length().toInt(), sha, file.length().toInt(), sha)
        return ReferenceDocumentArtifact(ReferenceIndexIdentity("s5-synthetic-$format", sha, 1), "Synthetic specimen", "1", null,
            format, "structure_only", "document_available", resource, resource)
    }

    private fun hash(file: File): String = MessageDigest.getInstance("SHA-256").apply { update(file.readBytes()) }.finishSha256()
    private fun pss(): Int = Debug.MemoryInfo().also(Debug::getMemoryInfo).totalPss
    private fun heap(): Long = Runtime.getRuntime().let { it.totalMemory() - it.freeMemory() }

    private fun integerQuery(root: File, sql: String): Int = SQLiteDatabase.openDatabase(File(root, "reference.db").path, null,
        SQLiteDatabase.OPEN_READONLY).use { db -> db.rawQuery(sql, null).use { check(it.moveToFirst()); it.getInt(0) } }

    private fun report(key: String, value: String) = instrumentation.sendStatus(2, Bundle().apply { putString(key, value) })

    private fun withWork(action: suspend (File) -> Unit) = runBlocking {
        val root = Files.createTempDirectory(context.cacheDir.toPath(), "reference-s5-accept-").toFile()
        try { action(root) } finally { root.deleteRecursively() }
    }
}

internal val frozenRfc9293 = listOf(
    rfc9293("html", 532_829, "0be501b21b790ae4fa1db0cfe3d3ee935a94f69dc8e0ef7e32a04250eaa30f13"),
    rfc9293("txt", 263_696, "6d9ac8be4b0286f8c3d337addf442b2eb6a9b14e1366594ea7fbc273f93dc2d9")
)

private fun rfc9293(extension: String, size: Int, sha: String): ReferenceDocumentArtifact {
    val resource = ReferenceResource("https://www.rfc-editor.org/rfc/rfc9293.$extension", "none", size, sha, size, sha)
    return ReferenceDocumentArtifact(ReferenceIndexIdentity("ietf-rfc-9293-en", sha, 1), "RFC 9293", "9293", null,
        "rfc_$extension", "structure_only", "document_available", resource, resource)
}

internal val frozenTs24501 = listOf(
    ts24501(
        editionId = "3gpp-ts-24.501-17.12.0-en",
        version = "17.12.0",
        release = 17L,
        url = "https://www.3gpp.org/ftp/Specs/archive/24_series/24.501/24501-hc0.zip",
        archiveMember = "24501-hc0.docx",
        downloadBytes = 4_272_416,
        downloadSha = "099cef4a59a703d744096717ca82f1d16b8545eb24a86815521878e85d880e2c",
        contentBytes = 4_387_127,
        contentSha = "f8d5a6719bfb33afe4194a14ea389bba24c58251fbec8e5ec97f04ff2cc7429e"
    ),
    ts24501(
        editionId = "3gpp-ts-24.501-18.8.0-en",
        version = "18.8.0",
        release = 18L,
        url = "https://www.3gpp.org/ftp/Specs/archive/24_series/24.501/24501-i80.zip",
        archiveMember = "24501-i80.docx",
        downloadBytes = 4_784_561,
        downloadSha = "945a0fc32670f5a160c1a9bb3757e3978a145e444d4b5e4a22a331c1248293eb",
        contentBytes = 4_913_656,
        contentSha = "c88c64d386dac219e1d91f872d8d330927c64cf829cb90581e931eab19074832"
    )
)

private fun ts24501(
    editionId: String,
    version: String,
    release: Long,
    url: String,
    archiveMember: String,
    downloadBytes: Int,
    downloadSha: String,
    contentBytes: Int,
    contentSha: String
): ReferenceDocumentArtifact {
    val resource = ReferenceResource(url, "zip", downloadBytes, downloadSha, contentBytes, contentSha)
    return ReferenceDocumentArtifact(
        identity = ReferenceIndexIdentity(editionId, contentSha, 1),
        title = "Non-Access-Stratum (NAS) protocol for 5G System (5GS); Stage 3",
        version = version,
        release = release,
        format = "3gpp_docx_zip",
        availability = "structure_only",
        status = "document_available",
        download = resource,
        skeleton = null,
        archiveMember = archiveMember,
        aiContextAllowed = false
    )
}
