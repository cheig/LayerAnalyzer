package com.example.layanalyzer.data.reference.runtime

import com.example.layanalyzer.data.reference.ReferenceJson
import com.example.layanalyzer.data.reference.arrayValue
import com.example.layanalyzer.data.reference.objectValue
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CopyOnWriteArrayList
import java.util.zip.GZIPOutputStream
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ReferenceCatalogRepositoryTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test
    fun firstOfflineLookupHasNoActiveCatalog() = runBlocking {
        val source = TestSource()
        assertNull(repository(source).catalog())
        assertEquals(listOf(CATALOG_URL), source.requests)
        assertTrue(!File(temporary.root, "catalog.active").exists())
        assertEquals(ReferenceCatalogRefreshStatus.Throttled, repository(source).checkForUpdates().status)
        assertEquals(1, source.requests.size)
    }

    @Test
    fun refreshRejectsRollbackAndSameRevisionChangesAcrossRestart() = runBlocking {
        val source = TestSource().apply { responses[CATALOG_URL] = signedCatalog(1) }
        val repo = repository(source)
        assertEquals(1L, repo.catalog()?.revision)
        val second = signedCatalog(2, signer = 1)
        source.responses[CATALOG_URL] = second
        assertEquals(2L, repo.catalog(refresh = true)?.revision)
        val cache = File(temporary.root, "catalog.active")
        val committed = cache.readBytes().toList()

        val reopened = repository(source)
        for (rejected in listOf(signedCatalog(1), signedCatalog(2), second.copyOf().also { it[1] = 0 })) {
            source.responses[CATALOG_URL] = rejected
            assertEquals(2L, reopened.catalog(refresh = true)?.revision)
            assertEquals(committed, cache.readBytes().toList())
        }
        source.responses.clear()
        assertEquals(2L, repository(source).catalog(refresh = true)?.revision)
    }

    @Test
    fun damagedCacheRetainsRevisionFloorAndCanBeRepaired() = runBlocking {
        val good = signedCatalog(2)
        val source = TestSource().apply { responses[CATALOG_URL] = good }
        assertEquals(2L, repository(source).catalog()?.revision)
        val cache = File(temporary.root, "catalog.active")
        cache.writeBytes(cache.readBytes().also { it[it.lastIndex] = 0 })

        val reopened = repository(source)
        source.responses[CATALOG_URL] = signedCatalog(1)
        assertNull(reopened.catalog(refresh = true))
        source.responses[CATALOG_URL] = good
        assertEquals(2L, reopened.catalog(refresh = true)?.revision)
        source.responses.clear()
        assertEquals(2L, repository(source).catalog()?.revision)
    }

    @Test
    fun cancelledRefreshKeepsThePreviousCatalogOnDisk() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val reply = CompletableDeferred<ByteArray>()
        var refresh = false
        val repo = repository(ReferenceContentSource { _, _ ->
            if (refresh) {
                started.complete(Unit)
                reply.await()
            } else signedCatalog(1)
        })
        assertEquals(1L, repo.catalog()?.revision)
        refresh = true
        val job = launch { repo.catalog(refresh = true) }
        withTimeout(2_000) { started.await() }
        assertEquals(1L, withTimeout(2_000) { repo.cachedCatalog()?.revision })
        job.cancelAndJoin()
        assertEquals(1L, repository(TestSource()).catalog()?.revision)
    }

    @Test
    fun mappingChecksCompressedAndDecodedIdentitiesAndSurvivesOfflineRestart() = runBlocking {
        val good = bundleBytes()
        val packed = gzip(good)
        val source = TestSource().apply { responses[CATALOG_URL] = signedCatalog(1, blob = packed, decoded = good) }
        val repo = repository(source)
        val catalog = checkNotNull(repo.catalog())
        source.responses[MAPPING_URL] = packed.copyOf().also { it[it.lastIndex] = it.last().inc() }
        assertNull(repo.mapping(catalog, PROTOCOL))
        assertTrue(temporary.root.list().orEmpty().none { it.startsWith("mapping-") })
        source.responses[MAPPING_URL] = packed
        assertNotNull(repo.mapping(catalog, PROTOCOL))

        val reopened = repository(TestSource())
        assertNotNull(reopened.mapping(checkNotNull(reopened.catalog()), PROTOCOL))
        val wrongContent = good.clone().also { it[0] = 0 }
        source.responses[CATALOG_URL] = signedCatalog(2, blob = packed, decoded = wrongContent)
        val next = checkNotNull(repo.catalog(refresh = true))
        assertEquals(2L, next.revision)
        assertNull(repo.mapping(next, PROTOCOL))
    }

    @Test
    fun rejectsUnreleasedFixturesAndUnboundShards() = runBlocking {
        val source = TestSource().apply { responses[CATALOG_URL] = signedCatalog(1) }
        assertNull(repository(source, allowFixture = false).catalog())

        val other = bundleBytes("another-protocol")
        val packed = gzip(other)
        source.responses[CATALOG_URL] = signedCatalog(1, blob = packed, decoded = other)
        source.responses[MAPPING_URL] = packed
        val repo = repository(source)
        assertNull(repo.mapping(checkNotNull(repo.catalog(refresh = true)), PROTOCOL))
    }

    @Test
    fun persistsEtagAndThrottleAndAcceptsOnlyForwardSignedRollback() = runBlocking {
        var time = 1_700_000_000_000L
        val wire = TestHttp(
            WireReply(200, signedCatalog(1), "\"v1\""),
            WireReply(304),
            WireReply(200, signedCatalog(2, changedAvailability = true), "W/\"v2\""),
            WireReply(200, signedCatalog(1), "\"old\""),
            WireReply(200, signedCatalog(3), "\"v3\"")
        )
        val first = repository(wire.source, now = { time }).checkForUpdates()
        val original = checkNotNull(first.catalog)
        assertEquals(ReferenceCatalogRefreshStatus.Updated, first.status)
        val reopened = repository(wire.source, now = { time })
        assertEquals(ReferenceCatalogRefreshStatus.Throttled, reopened.checkForUpdates().status)
        assertEquals(1, wire.validators.size)
        assertEquals(ReferenceCatalogRefreshStatus.Unchanged, reopened.checkForUpdates(force = true).status)
        time += 24 * 60 * 60 * 1000L
        val second = reopened.checkForUpdates()
        assertEquals(2L, second.catalog?.revision)
        assertTrue(original.documents != second.catalog?.documents)
        val rejected = reopened.checkForUpdates(force = true)
        assertEquals(ReferenceCatalogRefreshStatus.Failed, rejected.status)
        assertEquals(second.catalog, rejected.catalog)
        val next = reopened.checkForUpdates(force = true)
        assertEquals(3L, next.catalog?.revision)
        assertEquals(original.documents, next.catalog?.documents)
        assertEquals(listOf(null, "\"v1\"", "\"v1\"", "W/\"v2\"", "W/\"v2\""), wire.validators)
    }

    @Test
    fun damagedPayloadAndUnsolicited304DoNotReauthenticateACache() = runBlocking {
        val good = signedCatalog(2)
        val wire = TestHttp(WireReply(200, good, "\"verified\""), WireReply(304),
            WireReply(200, good, "invalid-etag"), WireReply(304))
        assertEquals(2L, repository(wire.source).catalog()?.revision)
        val cache = File(temporary.root, "catalog.active")
        cache.writeBytes(cache.readBytes().also { it[it.lastIndex] = 0 })
        val reopened = repository(wire.source)
        assertNull(reopened.checkForUpdates(force = true).catalog)
        assertEquals(2L, reopened.checkForUpdates(force = true).catalog?.revision)
        assertEquals(ReferenceCatalogRefreshStatus.Failed, reopened.checkForUpdates(force = true).status)
        assertEquals(listOf(null, null, null, null), wire.validators)
    }

    @Test
    fun overlappingAutomaticChecksFetchOnce() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val reply = CompletableDeferred<ByteArray>()
        val repo = repository(ReferenceContentSource { _, _ ->
            check(started.complete(Unit))
            reply.await()
        })
        val first = async { repo.checkForUpdates() }
        withTimeout(2_000) { started.await() }
        val second = async { repo.checkForUpdates() }
        reply.complete(signedCatalog(1))
        assertEquals(ReferenceCatalogRefreshStatus.Updated, first.await().status)
        assertEquals(ReferenceCatalogRefreshStatus.Throttled, second.await().status)
    }

    @Test
    fun switchingAndResettingMirrorKeepTheReplayFloorAndScopeValidators() = runBlocking {
        val mirror = "https://mirror.example.invalid/standards".toHttpUrl()
        val endpoint = "$mirror/catalog.json"
        val wire = TestHttp(WireReply(200, signedCatalog(2), "\"default\""),
            WireReply(200, signedCatalog(1), "\"old\""), WireReply(200, signedCatalog(3), "\"mirror\""),
            WireReply(304), WireReply(200, signedCatalog(4), "\"new-default\""))
        val repo = repository(wire.source)
        assertEquals(2L, repo.checkForUpdates().catalog?.revision)
        repo.useMirror(mirror)
        val rollback = repo.checkForUpdates()
        assertEquals(ReferenceCatalogRefreshStatus.Failed, rollback.status)
        assertEquals(2L, rollback.catalog?.revision)
        assertEquals(3L, repo.checkForUpdates(force = true).catalog?.revision)
        val reopened = repository(wire.source, initialMirror = mirror)
        assertEquals(ReferenceCatalogRefreshStatus.Unchanged, reopened.checkForUpdates(force = true).status)
        reopened.useMirror(null)
        assertEquals(4L, reopened.checkForUpdates().catalog?.revision)
        assertEquals(listOf(CATALOG_URL, endpoint, endpoint, endpoint, CATALOG_URL), wire.urls)
        assertEquals(listOf(null, null, null, "\"mirror\"", null), wire.validators)
    }

    @Test
    fun cancelledMirrorChangeKeepsTheActiveEndpointInSyncWithTheSavedPreference() = runBlocking {
        val mirror = "https://mirror.example.invalid/standards/".toHttpUrl()
        val wire = TestHttp(WireReply(200, signedCatalog(2)))
        val repo = repository(wire.source)
        val saving = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        var saved: HttpUrl? = null
        val change = launch {
            repo.useMirror(mirror) { address ->
                saving.complete(Unit)
                finish.await()
                saved = address
            }
        }
        withTimeout(5_000) { saving.await() }
        change.cancel()
        finish.complete(Unit)
        change.join()
        assertEquals(mirror, saved)
        assertEquals(2L, repo.checkForUpdates().catalog?.revision)
        assertEquals(listOf("${mirror}catalog.json"), wire.urls)
    }

    @Test
    fun mirrorServesMappingsFailureBackoffRecoversAndCorruptHeaderRepairsOnForce() = runBlocking {
        val good = bundleBytes()
        val packed = gzip(good)
        val mirror = "https://mirror.example.invalid/standards/".toHttpUrl()
        val mirrorCatalog = signedCatalog(1, blob = packed, decoded = good)
        val source = TestSource().apply {
            responses["${mirror}catalog.json"] = mirrorCatalog
            responses["${mirror}mapping-test.json.gz"] = packed
        }
        var time = 1_700_000_000_000L
        val repo = repository(source, now = { time }, initialMirror = mirror)
        val catalog = checkNotNull(repo.catalog())
        assertNotNull(repo.mapping(catalog, PROTOCOL))
        assertTrue("${mirror}mapping-test.json.gz" in source.requests)

        // 离线失败：立即重试节流，60s 后允许自动恢复
        val offlineRoot = temporary.newFolder("offline-backoff")
        val offlineSource = TestSource()
        val backoffRepo = ReferenceCatalogRepository(
            offlineRoot,
            BASE_URL.toHttpUrl(),
            keys.mapIndexed { index, key -> "local-$index" to key.public }.toMap(),
            "2.0.0",
            offlineSource,
            allowFixture = true,
            now = { time }
        )
        assertEquals(ReferenceCatalogRefreshStatus.Failed, backoffRepo.checkForUpdates().status)
        assertEquals(ReferenceCatalogRefreshStatus.Throttled, backoffRepo.checkForUpdates().status)
        time += 60_000L
        offlineSource.responses[CATALOG_URL] = mirrorCatalog
        assertEquals(ReferenceCatalogRefreshStatus.Updated, backoffRepo.checkForUpdates().status)

        // 头部截断/损坏在重启后：非 force 返回 Failed(null)，force=true 下允许重新拉取签名目录修复
        val cache = File(temporary.root, "catalog.active")
        cache.writeBytes(byteArrayOf(0, 1, 2, 3))
        val reopened = repository(source, now = { time }, initialMirror = mirror)
        assertNull(reopened.checkForUpdates().catalog)
        assertEquals(1L, reopened.checkForUpdates(force = true).catalog?.revision)
    }

    @Test
    fun httpSourceRejectsUnsafeRedirectsAndSendsIdentityAcceptEncoding() = runBlocking {
        val badRedirect = HttpReferenceContentSource(OkHttpClient.Builder().addInterceptor { chain ->
            val req = chain.request()
            Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(302).message("Found")
                .header("Location", "https://127.0.0.1:8443/evil")
                .body(byteArrayOf().toResponseBody()).build()
        }.build())
        val failed = runCatching { badRedirect.read("https://example.invalid/mapping.json.gz", 1024) }
        assertTrue(failed.exceptionOrNull() is IOException)
        assertTrue(failed.exceptionOrNull()?.message?.contains("Invalid reference content redirect") == true)

        var seenEncoding: String? = null
        val okSource = HttpReferenceContentSource(OkHttpClient.Builder().addInterceptor { chain ->
            val req = chain.request()
            if (req.url.host == "example.invalid") {
                Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(302).message("Found")
                    .header("Location", "https://release-assets.githubusercontent.com/catalog.json?sp=r&sig=abc")
                    .body(byteArrayOf().toResponseBody()).build()
            } else {
                seenEncoding = req.header("Accept-Encoding")
                Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                    .body("abc".toByteArray().toResponseBody()).build()
            }
        }.build())
        assertEquals("abc", okSource.read("https://example.invalid/mapping.json.gz", 1024).decodeToString())
        assertEquals("identity", seenEncoding)
    }

    private fun repository(
        source: ReferenceContentSource,
        allowFixture: Boolean = true,
        now: () -> Long = System::currentTimeMillis,
        initialMirror: HttpUrl? = null
    ) = ReferenceCatalogRepository(temporary.root, BASE_URL.toHttpUrl(),
        keys.mapIndexed { index, key -> "local-$index" to key.public }.toMap(), "2.0.0", source, allowFixture, now, initialMirror)

    private val template = ReferenceJson.decode(
        listOf(File("../tools/protocol_reference/fixtures/s3_signing.json"), File("tools/protocol_reference/fixtures/s3_signing.json"))
            .first { it.isFile }.readBytes()
    ).objectValue()["catalogs"].arrayValue(2).first().objectValue()

    private fun signedCatalog(
        revision: Long, signer: Int = 0, blob: ByteArray? = null, decoded: ByteArray? = null, changedAvailability: Boolean = false
    ): ByteArray {
        val draft = template.filterKeys { it != "signature" }.toMutableMap()
        draft["catalogRevision"] = revision
        draft["publicKeys"] = emptyList<Any>()
        if (changedAvailability) draft["documentArtifacts"] = template["documentArtifacts"].arrayValue(4096).mapIndexed { index, doc ->
            if (index == 0) doc.objectValue() + ("status" to "source_unavailable") else doc
        }
        if (blob != null && decoded != null) draft["mappingPackages"] = template["mappingPackages"].arrayValue(4096).map {
            val pkg = it.objectValue()
            if (pkg["protocolFamily"] != PROTOCOL) pkg else pkg + ("resource" to (pkg["resource"].objectValue() + mapOf(
                "resourceId" to "mapping-test.json.gz", "url" to MAPPING_URL, "compression" to "gzip",
                "downloadSha256" to hash(blob), "downloadBytes" to blob.size,
                "contentSha256" to hash(decoded), "contentBytes" to decoded.size
            )))
        }
        val signature = Signature.getInstance("SHA256withRSA").apply {
            initSign(keys[signer].private)
            update(ReferenceJson.encode(draft).toByteArray())
        }.sign()
        draft["signature"] = mapOf("algorithm" to "SHA256withRSA", "keyId" to "local-$signer",
            "value" to Base64.getEncoder().encodeToString(signature))
        return ReferenceJson.encode(draft).toByteArray()
    }

    private fun bundleBytes(protocol: String = PROTOCOL): ByteArray {
        val pkg = template["mappingPackages"].arrayValue(4096).map { it.objectValue() }.single { it["protocolFamily"] == PROTOCOL }
        val targets = pkg["dependencies"].arrayValue(4096).map { mapOf("location" to it.objectValue() - "requiresLocalIndex") }
        return ReferenceJson.encode(mapOf(
            "schemaVersion" to 1, "protocolFamily" to protocol, "bundleRevision" to pkg["mappingRevision"],
            "nativeVersion" to pkg["nativeVersion"], "nativeBuildId" to pkg["nativeBuildId"],
            "sourceLockSha256" to "0".repeat(64), "generatedAt" to "2026-12-11T00:00:00Z",
            "concepts" to emptyList<Any>(), "mappings" to listOf(mapOf("targets" to targets))
        )).toByteArray()
    }

    private class TestSource : ReferenceContentSource {
        val responses = mutableMapOf<String, ByteArray>()
        val requests = mutableListOf<String>()
        override suspend fun read(url: String, maximumBytes: Int): ByteArray {
            requests += url
            return responses[url] ?: throw IOException("offline")
        }
    }

    private data class WireReply(val code: Int, val bytes: ByteArray = byteArrayOf(), val etag: String? = null)

    private class TestHttp(vararg exchanges: WireReply) {
        private val responses = ConcurrentLinkedQueue(exchanges.toList())
        val validators = CopyOnWriteArrayList<String?>()
        val urls = CopyOnWriteArrayList<String>()
        val source = HttpReferenceContentSource(OkHttpClient.Builder().addInterceptor { chain ->
            val request = chain.request()
            val reply = checkNotNull(responses.poll())
            validators.add(request.header("If-None-Match"))
            urls.add(request.url.toString())
            Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(reply.code).message("Fixture")
                .body(reply.bytes.toResponseBody()).apply { reply.etag?.let { header("ETag", it) } }.build()
        }.build())
    }

    companion object {
        private const val BASE_URL = "https://example.invalid/releases/latest/download/"
        private const val CATALOG_URL = BASE_URL + "catalog.json"
        private const val MAPPING_URL = BASE_URL + "mapping-test.json.gz"
        private const val PROTOCOL = "tcp"
        private val keys by lazy { List(2) { KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair() } }
        private fun hash(value: ByteArray) = MessageDigest.getInstance("SHA-256").digest(value).joinToString("") { "%02x".format(it) }
        private fun gzip(value: ByteArray): ByteArray = ByteArrayOutputStream().also { output ->
            GZIPOutputStream(output).use { it.write(value) }
        }.toByteArray()
    }
}
