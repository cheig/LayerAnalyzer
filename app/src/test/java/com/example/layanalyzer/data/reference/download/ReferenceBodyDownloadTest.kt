package com.example.layanalyzer.data.reference.download

import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import java.io.File
import java.io.FilterOutputStream
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ReferenceBodyDownloadTest {
    @get:Rule val server = MockWebServer()
    @get:Rule val directory = TemporaryFolder()
    private val destination get() = File(directory.root, "download.tmp")

    @Test
    fun streamsChunkedBodyIntoNewFileAndReportsWrittenBytes() = runBlocking {
        val payload = "x".repeat(40_000)
        server.enqueue(MockResponse().setChunkedBody(payload, 3000))
        val received = mutableListOf<Long>()
        val sha256 = downloader().download(resource(payload.length), destination, received::add)
        assertArrayEquals(payload.toByteArray(), destination.readBytes())
        assertEquals(java.security.MessageDigest.getInstance("SHA-256").digest(payload.toByteArray()).toList(),
            sha256.chunked(2).map { it.toInt(16).toByte() })
        assertEquals(payload.length.toLong(), received.last())
        assertTrue(received.size > 1)
        assertTrue(received.zipWithNext().all { (before, after) -> before < after })
    }

    @Test
    fun rejectsPartialStatusEmptyShortOversizedAndDisconnectedResponses() = runBlocking {
        val responses = listOf(
            MockResponse().setResponseCode(206).setBody("abc"),
            MockResponse().setResponseCode(429).setBody("abc"),
            MockResponse().setBody(""),
            MockResponse().setChunkedBody("ab", 1),
            MockResponse().setChunkedBody("abcd", 1),
            MockResponse().setBody("abc").setSocketPolicy(SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY)
        )
        for (response in responses) {
            server.enqueue(response)
            val result = runCatching { downloader().download(resource(3), destination) }
            assertTrue(result.exceptionOrNull() is IOException)
            assertFalse(destination.exists())
        }
        server.enqueue(MockResponse().setBody("abc"))
        downloader().download(resource(3), destination)
        assertEquals("abc", destination.readText())
    }

    @Test
    fun cancelsAStalledBodyAndClosesAndDeletesItsPartialFile() = runBlocking {
        server.enqueue(MockResponse().setBody("x".repeat(20_000)).throttleBody(1024, 1, TimeUnit.SECONDS))
        val started = CompletableDeferred<Unit>()
        val job = launch { downloader().download(resource(20_000), destination) { started.complete(Unit) } }
        withTimeout(5_000) { started.await() }
        assertTrue(destination.isFile)
        withTimeout(5_000) { job.cancelAndJoin() }
        assertFalse(destination.exists())
    }

    @Test
    fun diskWriteFailureDeletesOnlyTheNewFileAndRetryCanSucceed() = runBlocking {
        server.enqueue(MockResponse().setBody("abc"))
        val failing = ReferenceBodyDownload(OkHttpClient(), ::testUrl) { file ->
            object : FilterOutputStream(file.outputStream()) {
                override fun write(bytes: ByteArray, offset: Int, size: Int) {
                    out.write(bytes, offset, 1)
                    throw IOException("ENOSPC injected at write")
                }
            }
        }
        val failure = runCatching { failing.download(resource(3), destination) }.exceptionOrNull()
        assertEquals("ENOSPC injected at write", failure?.message)
        assertFalse(destination.exists())
        server.enqueue(MockResponse().setBody("abc"))
        downloader().download(resource(3), destination)
        server.enqueue(MockResponse().setBody("xyz"))
        assertTrue(runCatching { downloader().download(resource(3), destination) }.isFailure)
        assertEquals("abc", destination.readText())
    }

    @Test
    fun followsPinnedPublisherRedirectAndRejectsUnknownEndpoint() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "/current"))
        server.enqueue(MockResponse().setBody("abc"))
        downloader().download(resource(3), destination)
        assertEquals("/artifact", server.takeRequest(2, TimeUnit.SECONDS)?.path)
        assertEquals("/current", server.takeRequest(2, TimeUnit.SECONDS)?.path)
        assertTrue(destination.delete())
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "http://invalid.example/file"))
        assertTrue(runCatching { downloader().download(resource(3), destination) }.exceptionOrNull() is IOException)
        assertFalse(destination.exists())
        assertTrue(runCatching { ReferenceBodyDownload(OkHttpClient()).download(resource(3), destination) }
            .exceptionOrNull() is IllegalArgumentException)
    }

    @Test fun resumeValidatesEtagAndFallsBackOnFullResponse() = runBlocking {
        val root = directory.newFolder()
        val item = resource(6).copy(downloadSha256 = "a".repeat(64))
        val client = ReferenceBodyDownload(OkHttpClient(), ::testUrl, root)
        val tag = '"' + "v1" + '"'
        for (resume in listOf(true, false)) {
            server.enqueue(MockResponse().setChunkedBody("abc", 3).setHeader("ETag", tag))
            assertTrue(runCatching { client.download(item, destination) }.isFailure)
            assertFalse(destination.exists())
            server.takeRequest()
            server.enqueue(if (resume) MockResponse().setResponseCode(206).setHeader("ETag", tag)
                .setHeader("Content-Range", "bytes 3-5/6").setBody("def") else MockResponse().setBody("abcdef"))
            client.download(item, destination)
            val request = server.takeRequest()
            assertEquals("bytes=3-", request.getHeader("Range"))
            assertEquals(tag, request.getHeader("If-Range"))
            assertEquals("abcdef", destination.readText())
            assertTrue(destination.delete())
            assertTrue(root.listFiles().orEmpty().isEmpty())
        }
    }

    private fun testUrl(url: okhttp3.HttpUrl) = url.host == server.hostName && url.port == server.port
    private fun downloader() = ReferenceBodyDownload(OkHttpClient(), ::testUrl)

    private fun resource(bytes: Int) = ReferenceResource(
        server.url("/artifact").toString(), "none", bytes, "", bytes, ""
    )
}
