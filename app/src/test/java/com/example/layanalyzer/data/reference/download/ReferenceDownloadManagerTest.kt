package com.example.layanalyzer.data.reference.download

import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ReferenceDownloadManagerTest {
    @get:Rule val server = MockWebServer()
    @get:Rule val directory = TemporaryFolder()
    private val scope = CoroutineScope(SupervisorJob())

    @After
    fun stop() = scope.cancel()

    @Test
    fun twoObserversShareOneInstallAndClosingOneKeepsTheOtherAttached() = runBlocking {
        val text = "sample".repeat(1000)
        val document = document(text)
        val slicing = CompletableDeferred<Unit>()
        val canInstall = CompletableDeferred<Unit>()
        val installing = CompletableDeferred<Unit>()
        val releaseInstall = CompletableDeferred<Unit>()
        val installed = FakeInstaller { _, body, onPhase ->
            onPhase(ReferenceInstallPhase.Slicing)
            assertEquals(text, body.readText())
            slicing.complete(Unit)
            canInstall.await()
            onPhase(ReferenceInstallPhase.Installing)
            installing.complete(Unit)
            releaseInstall.await()
        }
        server.enqueue(MockResponse().setBody(text).setBodyDelay(1, TimeUnit.SECONDS))
        val manager = manager(installed)
        val first = manager.request(document)
        manager.request(document).use { second ->
            assertEquals(ReferenceInstallPhase.Downloading, first.waitFor(ReferenceInstallPhase.Downloading).phase)
            assertEquals(ReferenceInstallPhase.Downloading, manager.activeDownloads.value.getValue(document.identity).value.phase)
            first.close()
            withTimeout(8_000) { slicing.await() }
            assertEquals(ReferenceInstallPhase.Slicing, second.state.value.phase)
            canInstall.complete(Unit)
            withTimeout(8_000) { installing.await() }
            assertEquals(ReferenceInstallPhase.Installing, second.state.value.phase)
            releaseInstall.complete(Unit)
            assertEquals(ReferenceOpenMode.Sections, second.waitFor(ReferenceInstallPhase.Ready).mode)
        }
        assertEquals(1, server.requestCount)
        assertEquals(setOf(document.identity), installed.saved.keys)
        assertTrue(withTimeout(8_000) { manager.activeDownloads.first { it.isEmpty() } }.isEmpty())
    }

    @Test
    fun historicalSourceGoneReportsUnavailableAndCanRetryAnIdenticalBody() = runBlocking {
        val text = "fixed reference"
        val document = document(text)
        val manager = manager(FakeInstaller { _, _, _ -> })
        server.enqueue(MockResponse().setResponseCode(410))
        manager.request(document).use { assertTrue(it.waitFor(ReferenceInstallPhase.Failed).sourceUnavailable) }
        server.enqueue(MockResponse().setBody(text))
        manager.request(document).use { it.waitFor(ReferenceInstallPhase.Ready) }
        assertEquals(2, server.requestCount)
    }

    @Test
    fun concurrentIndexRevisionsShareVerifiedBodyButInstallTheirOwnSnapshots() = runBlocking {
        val text = "reference bytes"
        val firstDoc = document(text)
        val secondDoc = document(text, revision = 2)
        val firstStarted = CompletableDeferred<File>()
        val secondStarted = CompletableDeferred<File>()
        val publish = CompletableDeferred<Unit>()
        val installed = FakeInstaller { doc, body, _ ->
            if (doc.identity.indexRevision == 1L) firstStarted.complete(body) else secondStarted.complete(body)
            publish.await()
            assertEquals(text, body.readText())
        }
        val manager = manager(installed)
        server.enqueue(MockResponse().setBody(text))
        manager.request(firstDoc).use { first ->
            val sharedPath = withTimeout(8_000) { firstStarted.await() }
            manager.request(secondDoc).use { second ->
                assertEquals(sharedPath, withTimeout(8_000) { secondStarted.await() })
                publish.complete(Unit)
                first.waitFor(ReferenceInstallPhase.Ready)
                second.waitFor(ReferenceInstallPhase.Ready)
            }
        }
        assertEquals(1, server.requestCount)
        assertEquals(setOf(firstDoc.identity, secondDoc.identity), installed.saved.keys)
    }

    @Test
    fun failedChecksumAndLastObserverCancellationAllowFreshRetryAndOfflineReuse() = runBlocking {
        val text = "correct bytes"
        val document = document(text)
        val installed = FakeInstaller { _, _, _ -> }
        val manager = manager(installed)
        server.enqueue(MockResponse().setBody("x".repeat(text.length)))
        manager.request(document).use { failed ->
            assertEquals(ReferenceInstallPhase.Verifying, failed.waitFor(ReferenceInstallPhase.Failed).failedPhase)
        }
        assertTrue(installed.saved.isEmpty())
        server.enqueue(MockResponse().setBody(text).setBodyDelay(20, TimeUnit.SECONDS))
        val cancelled = manager.request(document)
        assertEquals("/fixture", server.takeRequest(2, TimeUnit.SECONDS)?.path)
        assertEquals("/fixture", server.takeRequest(2, TimeUnit.SECONDS)?.path)
        cancelled.close()
        assertEquals(ReferenceInstallPhase.Cancelled, withTimeout(8_000) { cancelled.await() }.phase)
        server.enqueue(MockResponse().setBody(text))
        manager.request(document).use { it.waitFor(ReferenceInstallPhase.Ready) }
        manager.request(document.copy(status = "source_unavailable")).use { it.waitFor(ReferenceInstallPhase.Ready) }
        assertEquals(3, server.requestCount)
    }

    @Test
    fun failedTransferIsNeverReusedDuringCleanupWindow() = runBlocking {
        val text = "retryable body"
        val document = document(text)
        val manager = manager(FakeInstaller { _, _, _ -> })
        server.enqueue(MockResponse().setResponseCode(500))
        server.enqueue(MockResponse().setBody(text))
        manager.request(document).use { failed ->
            assertEquals(ReferenceInstallPhase.Failed, failed.await().phase)
        }
        manager.request(document).use { retried ->
            assertEquals(ReferenceInstallPhase.Ready, retried.await().phase)
        }
        assertEquals(2, server.requestCount)
    }

    private suspend fun ReferenceDownloadRequest.waitFor(phase: ReferenceInstallPhase) = withTimeout(8_000) {
        state.first { it.phase == phase || it.terminal }.also { assertEquals(phase, it.phase) }
    }

    private fun manager(installer: ReferenceArtifactInstaller) = ReferenceDownloadManager(scope,
        ReferenceStaging(directory.root), ReferenceBodyDownload(OkHttpClient(), { it.port == server.port }), installer)

    private fun document(text: String, revision: Long = 1): ReferenceDocumentArtifact {
        val hash = MessageDigest.getInstance("SHA-256").apply { update(text.toByteArray()) }.finishSha256()
        val resource = ReferenceResource(server.url("/fixture").toString(), "none", text.length, hash, text.length, hash)
        return ReferenceDocumentArtifact(ReferenceIndexIdentity("synthetic", hash, revision), "Fixture", "1", null,
            "rfc_txt", "structure_only", "document_available", resource, resource)
    }

    private class FakeInstaller(private val parse: suspend (ReferenceDocumentArtifact, File, (ReferenceInstallPhase) -> Unit) -> Unit)
        : ReferenceArtifactInstaller {
        val saved = ConcurrentHashMap<ReferenceIndexIdentity, ReferenceOpenMode>()

        override suspend fun installed(index: ReferenceIndexIdentity) = saved[index]

        override suspend fun install(document: ReferenceDocumentArtifact, body: File, onPhase: (ReferenceInstallPhase) -> Unit): ReferenceOpenMode {
            parse(document, body, onPhase)
            return ReferenceOpenMode.Sections.also { saved[document.identity] = it }
        }
    }
}
