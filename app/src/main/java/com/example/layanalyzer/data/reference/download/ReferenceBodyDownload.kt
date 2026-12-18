package com.example.layanalyzer.data.reference.download

import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response

internal class ReferenceSourceUnavailable : IOException("Reference source unavailable")

/** Downloads a single signed resource into a new file in the caller's staging directory. */
internal class ReferenceBodyDownload(
    client: OkHttpClient,
    private val allowedUrl: (HttpUrl) -> Boolean = ::officialReferenceUrl,
    private val resumeRoot: File? = null,
    private val createOutput: (File) -> OutputStream = {
        Files.newOutputStream(it.toPath(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
    }
) {
    private val client = client.newBuilder().followRedirects(false).followSslRedirects(false)
        .addInterceptor { chain ->
            var request = chain.request()
            repeat(MAX_REDIRECTS + 1) { redirects ->
                val response = chain.proceed(request)
                if (response.code !in REDIRECTS) return@addInterceptor response
                response.use {
                    val target = it.header("Location")?.let(request.url::resolve)
                    if (redirects == MAX_REDIRECTS || target == null || !allowedUrl(target) ||
                        publisherHost(request.url) != publisherHost(target)
                    ) throw IOException("Invalid reference download redirect")
                    request = request.newBuilder().url(target).build()
                }
            }
            error("Unreachable redirect count")
        }.build()

    suspend fun download(resource: ReferenceResource, destination: File, onBytes: (Long) -> Unit = {}): String {
        val url = resource.url.toHttpUrl()
        require(allowedUrl(url))
        require(resource.downloadBytes in 1..MAX_BODY_BYTES)
        val cache = resumeRoot?.takeIf { resource.downloadSha256.matches(Regex("[a-f0-9]{64}")) }
        val part = cache?.let { File(it, resource.downloadSha256 + ".part") }
        val validator = cache?.let { File(it, resource.downloadSha256 + ".etag") }
        val etag = validator?.takeIf { it.isFile && it.length() in 2..512 }?.readText()
            ?.takeIf { it.matches(Regex("\\\"[!#-~]*\\\"")) }
        val offset = part?.length()?.takeIf { etag != null && it in 1 until resource.downloadBytes.toLong() } ?: 0L
        val request = Request.Builder().url(url).header("Accept-Encoding", "identity").apply {
            if (offset > 0) header("Range", "bytes=$offset-").header("If-Range", requireNotNull(etag))
        }.build()
        val call = client.newCall(request)
        val completed = CompletableDeferred<Result<String>>()
        call.enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                completed.complete(Result.failure(e))
            }

            override fun onResponse(call: Call, response: Response) {
                var created = false
                val result = runCatching {
                    response.use {
                        if (it.code == 404 || it.code == 410) throw ReferenceSourceUnavailable()
                        val resumed = it.code == 206 && offset > 0
                        val tag = it.header("ETag")
                        if (resumed && (tag != etag || it.header("Content-Range") !=
                            "bytes " + offset + "-" + (resource.downloadBytes - 1) + "/" + resource.downloadBytes)) {
                            part?.delete()
                            validator?.delete()
                            throw IOException("Invalid range response")
                        }
                        if (!resumed && it.code != 200) {
                            if (it.code == 416) { part?.delete(); validator?.delete() }
                            throw IOException("Reference source returned HTTP " + it.code)
                        }
                        val start = if (resumed) offset else 0L
                        if (!resumed) { part?.delete(); validator?.delete() }
                        val body = it.body ?: throw IOException("Empty reference response")
                        val expected = resource.downloadBytes.toLong()
                        if (body.contentLength() >= 0 && body.contentLength() != expected - start) {
                            throw IOException("Unexpected reference response length")
                        }
                        createOutput(destination).use { output ->
                            created = true
                            val input = body.byteStream()
                            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                            val hash = MessageDigest.getInstance("SHA-256")
                            if (start > 0) {
                                requireNotNull(part).inputStream().use { prefix ->
                                    var left = start
                                    while (left > 0) {
                                        val count = prefix.read(buffer, 0, minOf(left, buffer.size.toLong()).toInt())
                                        if (count <= 0) throw IOException("Short resume prefix")
                                        hash.update(buffer, 0, count)
                                        output.write(buffer, 0, count)
                                        left -= count
                                    }
                                }
                            }
                            var received = start
                            while (true) {
                                if (call.isCanceled()) throw IOException("Reference download cancelled")
                                val count = input.read(buffer)
                                if (count < 0) break
                                received += count
                                if (received > expected) throw IOException("Reference response exceeds its declared size")
                                output.write(buffer, 0, count)
                                hash.update(buffer, 0, count)
                                onBytes(received)
                            }
                            if (received != expected) throw IOException("Incomplete reference response")
                            hash.finishSha256()
                        }
                    }
                }
                val error = result.exceptionOrNull()
                if (error == null) { part?.delete(); validator?.delete() }
                if (created && error != null) {
                    val tag = response.header("ETag")
                    if (part != null && validator != null && tag != null && tag.length in 2..512 &&
                        tag.startsWith('"') && tag.endsWith('"') && !call.isCanceled() &&
                        destination.length() in 1 until resource.downloadBytes.toLong()) {
                        runCatching {
                            cache.mkdirs()
                            cache.listFiles()?.filter { it.extension == "part" && it != part }
                                ?.sortedByDescending { it.lastModified() }?.drop(2)?.forEach { old ->
                                    old.delete()
                                    File(cache, old.nameWithoutExtension + ".etag").delete()
                                }
                            validator.delete()
                            destination.copyTo(part, overwrite = true)
                            validator.writeText(tag)
                        }
                    }
                    removePartial(destination, error)
                }
                completed.complete(result)
            }
        })
        return try {
            completed.await().getOrThrow()
        } catch (cancelled: CancellationException) {
            call.cancel()
            // A caller may remove the entire staging directory once this method returns.
            withContext(NonCancellable + Dispatchers.IO) {
                if (completed.await().isSuccess) removePartial(destination, cancelled)
            }
            throw cancelled
        }
    }

    private fun removePartial(file: File, failure: Throwable) {
        runCatching { Files.deleteIfExists(file.toPath()) }.exceptionOrNull()?.let(failure::addSuppressed)
    }

    private companion object {
        const val MAX_BODY_BYTES = 128 * 1024 * 1024
        const val MAX_REDIRECTS = 3
        val REDIRECTS = setOf(301, 302, 303, 307, 308)

        fun officialReferenceUrl(url: HttpUrl): Boolean = url.isHttps && url.port == 443 &&
            url.username.isEmpty() && url.password.isEmpty() && url.fragment == null &&
            url.host in setOf("www.rfc-editor.org", "www.3gpp.org", "ftp.3gpp.org")

        fun publisherHost(url: HttpUrl): String = when (url.host) {
            "www.3gpp.org", "ftp.3gpp.org" -> "3gpp.org"
            else -> url.host
        }
    }
}
