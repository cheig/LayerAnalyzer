package com.example.layanalyzer.data.reference.runtime

import com.example.layanalyzer.data.reference.ReferenceCatalogVerifier
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.security.PublicKey
import java.util.zip.GZIPInputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response

private const val MAX_CATALOG_BYTES = 16 * 1024 * 1024
private const val MAX_MAPPING_JSON_BYTES = 16 * 1024 * 1024
private const val SHA256_BYTES = 32
private const val CATALOG_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000L
private const val FAILED_CHECK_RETRY_INTERVAL_MS = 60_000L
private const val MAX_CONTENT_REDIRECTS = 5
private val REDIRECT_CODES = setOf(301, 302, 303, 307, 308)
private val ETAG = Regex("(?:W/)?\"[\\x21\\x23-\\x7e]*\"")

internal sealed interface ReferenceCatalogResponse {
    data class Content(val bytes: ByteArray, val etag: String?) : ReferenceCatalogResponse
    data object NotModified : ReferenceCatalogResponse
}

internal fun interface ReferenceContentSource {
    suspend fun read(url: String, maximumBytes: Int): ByteArray

    suspend fun readCatalog(url: String, maximumBytes: Int, etag: String?): ReferenceCatalogResponse =
        ReferenceCatalogResponse.Content(read(url, maximumBytes), null)
}

internal class HttpReferenceContentSource(client: OkHttpClient) : ReferenceContentSource {
    private val client = client.newBuilder().followRedirects(false).followSslRedirects(false)
        .apply {
            interceptors().add(0, Interceptor { chain ->
                var request = chain.request()
                repeat(MAX_CONTENT_REDIRECTS + 1) { redirects ->
                    val response = chain.proceed(request)
                    if (response.code !in REDIRECT_CODES) return@Interceptor response
                    response.use {
                        val target = it.header("Location")?.let(request.url::resolve)
                        if (redirects == MAX_CONTENT_REDIRECTS || target == null || !target.isSafeReferenceContentRedirect()) {
                            throw IOException("Invalid reference content redirect")
                        }
                        request = request.newBuilder().url(target).build()
                    }
                }
                error("Unreachable redirect count")
            })
        }.build()

    override suspend fun read(url: String, maximumBytes: Int): ByteArray =
        execute(Request.Builder().url(url).header("Accept-Encoding", "identity").build()) {
            if (it.code != 200) throw IOException("Reference source returned HTTP ${it.code}")
            it.referenceBytes(maximumBytes)
        }

    override suspend fun readCatalog(url: String, maximumBytes: Int, etag: String?): ReferenceCatalogResponse {
        val request = Request.Builder().url(url).apply { if (etag != null) header("If-None-Match", etag) }.build()
        return execute(request) {
            when (it.code) {
                200 -> ReferenceCatalogResponse.Content(it.referenceBytes(maximumBytes), it.header("ETag"))
                304 -> ReferenceCatalogResponse.NotModified
                else -> throw IOException("Catalog source returned HTTP ${it.code}")
            }
        }
    }

    private suspend fun <T> execute(request: Request, read: (Response) -> T): T = suspendCancellableCoroutine { continuation ->
        val call = client.newCall(request)
        continuation.invokeOnCancellation { call.cancel() }
        call.enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                if (continuation.isActive) continuation.resumeWith(Result.failure(e))
            }

            override fun onResponse(call: Call, response: Response) {
                val result = runCatching { response.use(read) }
                if (continuation.isActive) continuation.resumeWith(result)
            }
        })
    }

    private fun Response.referenceBytes(maximumBytes: Int): ByteArray {
        val content = body ?: throw IOException("Empty reference response")
        if (content.contentLength() > maximumBytes) throw IOException("Reference response exceeds its limit")
        return content.byteStream().readBounded(maximumBytes)
    }
}

internal enum class ReferenceCatalogRefreshStatus { Updated, Unchanged, Throttled, Failed }

internal data class ReferenceCatalogRefresh(
    val catalog: ReferenceCatalog?, val status: ReferenceCatalogRefreshStatus
)

/** Stores one authenticated catalog and the immutable mapping shards it references. */
internal class ReferenceCatalogRepository(
    private val directory: File,
    catalogBaseUrl: HttpUrl,
    pinnedKeys: Map<String, PublicKey>,
    private val appVersion: String,
    private val source: ReferenceContentSource,
    private val allowFixture: Boolean = false,
    private val now: () -> Long = System::currentTimeMillis,
    initialMirror: HttpUrl? = null
) {
    init {
        require(catalogBaseUrl.isReferenceCatalogBase())
        require(initialMirror == null || initialMirror.isReferenceCatalogBase())
        require(pinnedKeys.isNotEmpty())
    }

    private val defaultCatalogUrl = catalogEndpoint(catalogBaseUrl)
    @Volatile private var mirrorBaseUrl: HttpUrl? = initialMirror
    private var catalogUrl = initialMirror?.let(::catalogEndpoint) ?: defaultCatalogUrl
    private val verifier = ReferenceCatalogVerifier(pinnedKeys.toMap())
    private val catalogFile = File(directory, "catalog.active")
    private val receiptFile = File(directory, "catalog.refresh")
    private val catalogMutex = Mutex()
    private val mappingMutex = Mutex()
    @Volatile private var active: CachedCatalog? = null
    private var lastCheck: CheckReceipt? = null
    private var lastMapping: Pair<ReferenceMappingPackage, ReferenceMappingShard>? = null

    suspend fun useMirror(mirror: HttpUrl?, persist: suspend (HttpUrl?) -> Unit = {}) {
        require(mirror == null || mirror.isReferenceCatalogBase())
        catalogMutex.withLock {
            withContext(NonCancellable) {
                persist(mirror)
                mirrorBaseUrl = mirror
                catalogUrl = mirror?.let(::catalogEndpoint) ?: defaultCatalogUrl
            }
        }
    }

    private fun catalogEndpoint(baseUrl: HttpUrl) = resourceEndpoint(baseUrl, "catalog.json")

    private fun resourceEndpoint(baseUrl: HttpUrl, resourceName: String) = baseUrl.newBuilder().apply {
        if (baseUrl.pathSegments.last().isEmpty()) removePathSegment(baseUrl.pathSize - 1)
        addPathSegment(resourceName)
    }.build().toString()

    suspend fun cachedCatalog(): ReferenceCatalog? = active?.catalog ?: withContext(Dispatchers.IO) {
        catalogMutex.withLock { available { localCatalog()?.catalog } }
    }

    suspend fun catalog(refresh: Boolean = false): ReferenceCatalog? =
        if (refresh) checkForUpdates(force = true).catalog else cachedCatalog() ?: checkForUpdates().catalog

    suspend fun checkForUpdates(force: Boolean = false): ReferenceCatalogRefresh = withContext(Dispatchers.IO) {
        catalogMutex.withLock {
            val headerCorrupt = catalogFile.exists() && available { localCatalog() } == null
            val local = when {
                !catalogFile.exists() -> active
                !headerCorrupt -> available { localCatalog() }
                force -> active?.let { CachedCatalog(it.revision, it.digest, null) }
                    ?: CachedCatalog(0L, ByteArray(0), null)
                else -> return@withLock ReferenceCatalogRefresh(null, ReferenceCatalogRefreshStatus.Failed)
            }
            val current = local?.catalog
            val receipt = (lastCheck ?: available { readCheckReceipt() })?.takeIf { it.url == catalogUrl }
            val checkedAt = now()
            val throttleMs = if (receipt?.status == ReferenceCatalogRefreshStatus.Failed) {
                FAILED_CHECK_RETRY_INTERVAL_MS
            } else {
                CATALOG_CHECK_INTERVAL_MS
            }
            if (!force && receipt != null && checkedAt - receipt.checkedAt in 0 until throttleMs) {
                return@withLock ReferenceCatalogRefresh(current, ReferenceCatalogRefreshStatus.Throttled)
            }
            val validator = if (headerCorrupt) null else receipt?.takeIf { current != null && local.digest.contentEquals(it.catalogDigest) }?.etag
            var nextTag = validator
            val result = available {
                when (val response = source.readCatalog(catalogUrl, MAX_CATALOG_BYTES, validator)) {
                    ReferenceCatalogResponse.NotModified -> {
                        require(validator != null && current != null)
                        ReferenceCatalogRefresh(current, ReferenceCatalogRefreshStatus.Unchanged)
                    }
                    is ReferenceCatalogResponse.Content -> {
                        val outcome = acceptCatalog(response.bytes, local, currentCoroutineContext()::ensureActive)
                        nextTag = response.etag?.takeIf { it.length <= 512 && ETAG.matches(it) }
                        outcome
                    }
                }
            } ?: ReferenceCatalogRefresh(current, ReferenceCatalogRefreshStatus.Failed)
            saveCheckReceipt(CheckReceipt(catalogUrl, checkedAt, result.status, nextTag, active?.digest))
            result
        }
    }

    private fun localCatalog(): CachedCatalog? = active ?: if (catalogFile.exists()) readCatalog().also { active = it } else null

    private fun acceptCatalog(bytes: ByteArray, local: CachedCatalog?, checkActive: () -> Unit): ReferenceCatalogRefresh {
        require(bytes.size in 1..MAX_CATALOG_BYTES)
        val digest = sha256(bytes)
        val sameBytes = local?.digest?.contentEquals(digest) == true
        if (sameBytes && local?.catalog != null) return ReferenceCatalogRefresh(local.catalog, ReferenceCatalogRefreshStatus.Unchanged)
        val floor = (local?.revision ?: 0) - if (sameBytes) 1 else 0
        val catalog = verify(bytes, floor)
        if (sameBytes) require(catalog.revision == local?.revision)
        checkActive()
        atomicWrite(catalogFile) { stream ->
            val output = DataOutputStream(stream)
            output.writeLong(catalog.revision)
            output.write(digest)
            output.write(bytes)
        }
        active = CachedCatalog(catalog.revision, digest, catalog)
        return ReferenceCatalogRefresh(catalog, ReferenceCatalogRefreshStatus.Updated)
    }

    private fun readCheckReceipt(): CheckReceipt? {
        if (receiptFile.length() !in 1..4096) return null
        return DataInputStream(receiptFile.inputStream().buffered()).use { input ->
            require(input.readUnsignedByte() == 1)
            val url = input.readUTF()
            val time = input.readLong()
            require(time >= 0)
            val status = ReferenceCatalogRefreshStatus.valueOf(input.readUTF())
            val etag = input.readUTF().takeIf { it.length <= 512 && ETAG.matches(it) }
            val digest = if (input.readBoolean()) ByteArray(SHA256_BYTES).also(input::readFully) else null
            CheckReceipt(url, time, status, etag, digest)
        }
    }

    private fun saveCheckReceipt(receipt: CheckReceipt) {
        lastCheck = receipt
        available {
            atomicWrite(receiptFile) { stream ->
                val output = DataOutputStream(stream)
                output.writeByte(1)
                output.writeUTF(receipt.url)
                output.writeLong(receipt.checkedAt)
                output.writeUTF(receipt.status.name)
                output.writeUTF(receipt.etag.orEmpty())
                output.writeBoolean(receipt.catalogDigest != null)
                receipt.catalogDigest?.let(output::write)
            }
        }
    }

    suspend fun mapping(catalog: ReferenceCatalog, protocol: String): ReferenceMappingShard? = withContext(Dispatchers.IO) {
        val descriptor = catalog.packages[protocol] ?: return@withContext null
        mappingMutex.withLock {
            lastMapping?.takeIf { it.first == descriptor }?.let { return@withLock it.second }
            val resource = descriptor.resource
            if (resource.contentBytes > MAX_MAPPING_JSON_BYTES) return@withLock null
            val path = File(directory, "mapping-${resource.downloadSha256}")
            val stored = if (path.exists()) available {
                path.inputStream().use { input -> decodeMapping(input.readBounded(resource.downloadBytes), descriptor) }
            } else null
            val shard = stored ?: available {
                val mirrorUrl = mirrorBaseUrl?.let { mirror ->
                    val name = resource.url.toHttpUrl().pathSegments.lastOrNull()?.takeIf { it.isNotEmpty() }
                    name?.let { resourceEndpoint(mirror, it) }
                }
                val (bytes, parsed) = if (mirrorUrl != null) {
                    available {
                        val b = source.read(mirrorUrl, resource.downloadBytes)
                        b to decodeMapping(b, descriptor)
                    } ?: run {
                        val b = source.read(resource.url, resource.downloadBytes)
                        b to decodeMapping(b, descriptor)
                    }
                } else {
                    val b = source.read(resource.url, resource.downloadBytes)
                    b to decodeMapping(b, descriptor)
                }
                currentCoroutineContext().ensureActive()
                atomicWrite(path) { it.write(bytes) }
                parsed
            }
            if (shard != null) lastMapping = descriptor to shard
            shard
        }
    }

    private fun verify(bytes: ByteArray, floor: Long): ReferenceCatalog =
        ReferenceCatalog.from(verifier.verify(bytes, floor, appVersion), allowFixture)

    private fun readCatalog(): CachedCatalog = DataInputStream(catalogFile.inputStream().buffered()).use { input ->
        // Persist the replay floor beside the authenticated payload so a damaged payload can be repaired by a newer catalog.
        val revision = input.readLong()
        require(revision in 1..9007199254740991L)
        val digest = ByteArray(SHA256_BYTES).also(input::readFully)
        val catalog = available {
            val bytes = input.readBounded(MAX_CATALOG_BYTES)
            require(sha256(bytes).contentEquals(digest))
            verify(bytes, revision - 1).also { require(it.revision == revision) }
        }
        CachedCatalog(revision, digest, catalog)
    }

    private fun decodeMapping(bytes: ByteArray, descriptor: ReferenceMappingPackage): ReferenceMappingShard {
        val resource = descriptor.resource
        require(bytes.size == resource.downloadBytes && sha256Hex(bytes) == resource.downloadSha256)
        val content = when (resource.compression) {
            "none" -> bytes
            "gzip" -> GZIPInputStream(bytes.inputStream()).use { it.readBounded(resource.contentBytes) }
            else -> error("Unsupported mapping compression")
        }
        require(content.size == resource.contentBytes && sha256Hex(content) == resource.contentSha256)
        return ReferenceMappingShard.from(content, descriptor)
    }

    private data class CachedCatalog(val revision: Long, val digest: ByteArray, val catalog: ReferenceCatalog?)
    private data class CheckReceipt(
        val url: String, val checkedAt: Long, val status: ReferenceCatalogRefreshStatus, val etag: String?, val catalogDigest: ByteArray?
    )
}

private inline fun <T> available(block: () -> T): T? = try {
    block()
} catch (cancellation: CancellationException) {
    throw cancellation
} catch (_: Exception) {
    null
}

private fun atomicWrite(destination: File, write: (FileOutputStream) -> Unit) {
    val parent = checkNotNull(destination.parentFile)
    if (!parent.isDirectory && !parent.mkdirs() && !parent.isDirectory) throw IOException("Reference cache unavailable")
    val temporary = File.createTempFile("reference-", ".tmp", parent)
    try {
        FileOutputStream(temporary).use { output ->
            write(output)
            output.fd.sync()
        }
        Files.move(temporary.toPath(), destination.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    } finally {
        temporary.delete()
    }
}

private fun InputStream.readBounded(maximumBytes: Int): ByteArray {
    val buffer = ByteArray(8192)
    val output = ByteArrayOutputStream(minOf(maximumBytes, buffer.size))
    while (true) {
        val count = read(buffer)
        if (count < 0) return output.toByteArray()
        if (count > maximumBytes - output.size()) throw IOException("Reference content exceeds its limit")
        output.write(buffer, 0, count)
    }
}

private fun HttpUrl.isSafeReferenceContentRedirect() =
    isHttps && port == 443 && username.isEmpty() && password.isEmpty() && fragment == null

private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
private fun sha256Hex(bytes: ByteArray) = sha256(bytes).joinToString("") { "%02x".format(it) }
