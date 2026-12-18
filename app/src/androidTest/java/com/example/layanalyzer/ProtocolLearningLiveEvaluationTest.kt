package com.example.layanalyzer

import android.os.Bundle
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.ai.agent.AgentConsent
import com.example.layanalyzer.ai.agent.AgentModelConfig
import com.example.layanalyzer.ai.agent.AgentReasoningEffort
import com.example.layanalyzer.ai.reference.DocumentCitation
import com.example.layanalyzer.ai.reference.LearningPacketObservation
import com.example.layanalyzer.ai.reference.LearningSourceScope
import com.example.layanalyzer.ai.reference.LearningTurnInput
import com.example.layanalyzer.ai.reference.LearningTurnResult
import com.example.layanalyzer.ai.reference.ProtocolLearningRetrieval
import com.example.layanalyzer.ai.reference.ProtocolLearningService
import com.example.layanalyzer.data.ProtocolTreeJson
import com.example.layanalyzer.data.reference.download.ReferenceBodyDownload
import com.example.layanalyzer.data.reference.download.ReferenceDownloadManager
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.ReferenceStaging
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolution
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolver
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.packagedReferenceCatalog
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.model.AgentPrivacyMode
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import com.example.layanalyzer.model.PacketDataSourceKind
import com.example.layanalyzer.model.ProtocolFieldOccurrence
import com.example.layanalyzer.model.ProtocolNode
import com.example.layanalyzer.ui.components.readerRequest
import com.example.layanalyzer.viewmodel.findProtocolLearningTarget
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeout
import okhttp3.OkHttpClient
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.jsoup.Jsoup
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolLearningLiveEvaluationTest {
    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext

    private enum class EditionKind { RFC_HTML, NAS_R17, NAS_R18 }

    private data class SubCase(
        val subId: String,
        val questionId: String,
        val inputId: String,
        val frame: Int,
        val occurrenceIndex: Int,
        val fieldAbbreviation: String,
        val editionKind: EditionKind,
        val withPacket: Boolean,
        val useEmptyStore: Boolean,
        val question: String
    )

    @Test
    fun evaluateAll30FixedQuestionsWithConfiguredProvider() = runBlocking {
        assumeTrue(InstrumentationRegistry.getArguments().getString("s7LiveEval") == "true")
        val args = InstrumentationRegistry.getArguments()
        val subIdFilter = args.getString("s7SubIds")
            ?.split(',')
            ?.map(String::trim)
            ?.filter(String::isNotEmpty)
            ?.toSet()
        val activeCases = if (subIdFilter.isNullOrEmpty()) CASES else CASES.filter { it.subId in subIdFilter }
        check(activeCases.isNotEmpty()) { "No matching subCases for s7SubIds=$subIdFilter" }
        val configuredOutputLimit = args.getString("s7OutputLimitTokens")?.toIntOrNull()
        val configuredReasoning = args.getString("s7ReasoningEffort")?.let(AgentReasoningEffort::fromStorage)
        val outputFileName = args.getString("s7OutputFileName")?.takeIf { it.isNotBlank() } ?: "s7_live_results.json"

        val app = context.applicationContext as LayerAnalyzerApplication
        val saved = app.agentSettings.settings.normalized()
        val provider = saved.providers.firstOrNull {
            it.name.contains("百山") || it.id.contains("百山")
        } ?: saved.activeProvider
            ?: error("No configured provider found. Available=${saved.providers.map { it.name }}")

        val baseMatchedModel = provider.models.firstOrNull {
            it.id.equals(TARGET_MODEL_ID, ignoreCase = true) || it.name.equals(TARGET_MODEL_ID, ignoreCase = true)
        } ?: provider.models.firstOrNull {
            it.id.contains("5.3-flash", ignoreCase = true) || it.name.contains("5.3-flash", ignoreCase = true)
        } ?: AgentModelConfig(id = TARGET_MODEL_ID, name = TARGET_MODEL_ID)
        val matchedModel = baseMatchedModel.copy(
            outputLimitTokens = configuredOutputLimit ?: baseMatchedModel.outputLimitTokens,
            reasoningEffort = configuredReasoning ?: baseMatchedModel.reasoningEffort
        )

        fun buildSettingsFor(
            limitOverride: Int? = configuredOutputLimit,
            reasoningOverride: AgentReasoningEffort? = configuredReasoning
        ): com.example.layanalyzer.ai.agent.AgentSettings {
            val effectiveModel = matchedModel.copy(
                outputLimitTokens = limitOverride ?: matchedModel.outputLimitTokens,
                reasoningEffort = reasoningOverride ?: matchedModel.reasoningEffort
            )
            val updated = saved.providers.map { existing ->
                if (existing.id != provider.id) existing
                else {
                    val others = existing.models.filterNot { it.id == effectiveModel.id }
                    existing.copy(models = others + effectiveModel)
                }
            }
            return saved.copy(
                providerId = provider.id,
                modelId = effectiveModel.id,
                gatewayBaseUrl = provider.baseUrl,
                privacyMode = AgentPrivacyMode.RedactedMetadata,
                firstUseConsentVersion = AgentConsent.CURRENT_VERSION,
                byokConfigured = provider.apiKeyConfigured,
                maxModelRequestTimeoutSeconds = maxOf(saved.maxModelRequestTimeoutSeconds, 180),
                providers = updated
            )
        }

        val evalSettings = buildSettingsFor()
        val client = checkNotNull(app.createProtocolLearningClient(evalSettings)) {
            "Failed to create ProtocolLearningClient for provider=${provider.name} model=${matchedModel.id} " +
                "apiKeyConfigured=${provider.apiKeyConfigured} apiType=${provider.apiType}"
        }

        val ioDir = File(checkNotNull(context.externalCacheDir), "s7_live").apply { mkdirs() }
        val tcpPcap = File(ioDir, "tcp.pcap")
        val nasPcap = File(ioDir, "nas.pcap")
        check(tcpPcap.isFile && nasPcap.isFile) { "Missing tcp.pcap or nas.pcap in ${ioDir.absolutePath}" }
        val outFile = File(ioDir, outputFileName)

        val catalogRepo = checkNotNull(packagedReferenceCatalog(context, BuildConfig.VERSION_NAME, null)) {
            "Packaged distribution.json missing or invalid"
        }
        val catalog = checkNotNull(withTimeout(60_000) { catalogRepo.catalog(refresh = true) }) {
            "Failed to fetch and verify hosted reference catalog"
        }
        val rfcHtml = catalog.documents.values.single {
            it.identity.editionId == "ietf-rfc-9293-en" && it.format == "rfc_html"
        }
        val nasR17 = catalog.documents.values.single {
            it.identity.editionId == "3gpp-ts-24.501-17.12.0-en"
        }
        val nasR18 = catalog.documents.values.single {
            it.identity.editionId == "3gpp-ts-24.501-18.8.0-en"
        }

        NativeTestSupport.awaitApplicationEngine()
        val nativeIdentity = NativeReferenceIdentity.current()

        val work = Files.createTempDirectory(context.cacheDir.toPath(), "s7-live-eval-").toFile()
        val downloadScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val httpClient = OkHttpClient.Builder().callTimeout(180, TimeUnit.SECONDS).build()
            val fullStoreDir = File(work, "store")
            val emptyStoreDir = File(work, "store-empty")
            ReferenceDocumentStore(context, fullStoreDir).use { fullStore ->
                val downloads = ReferenceDownloadManager(
                    downloadScope,
                    ReferenceStaging(fullStoreDir),
                    ReferenceBodyDownload(httpClient),
                    fullStore
                )
                val requiredDocs = buildList {
                    if (activeCases.any { it.editionKind == EditionKind.RFC_HTML && !it.useEmptyStore }) add(rfcHtml)
                    if (activeCases.any { it.editionKind == EditionKind.NAS_R17 }) add(nasR17)
                    if (activeCases.any { it.editionKind == EditionKind.NAS_R18 }) add(nasR18)
                }
                for (doc in requiredDocs) {
                    val installState = downloads.request(doc).use { withTimeout(240_000) { it.await() } }
                    assertEquals(
                        "${doc.identity.editionId} install failed: ${installState.failedPhase} " +
                            "unavailable=${installState.sourceUnavailable}",
                        ReferenceInstallPhase.Ready,
                        installState.phase
                    )
                }

                ReferenceDocumentStore(context, emptyStoreDir).use { emptyStore ->
                    val tcpTrees = if (activeCases.any { it.inputId == "tcp" }) decodeAllFrames(tcpPcap, 6) else emptyMap()
                    val nasTrees = if (activeCases.any { it.inputId == "nas" }) decodeAllFrames(nasPcap, 10) else emptyMap()

                    val serviceFull = ProtocolLearningService(ProtocolLearningRetrieval(fullStore)::retrieve)
                    val serviceEmpty = ProtocolLearningService(ProtocolLearningRetrieval(emptyStore)::retrieve)

                    val resultsByIndex = arrayOfNulls<JSONObject>(activeCases.size)
                    val mutex = Mutex()
                    val semaphore = Semaphore(3)
                    val headerMeta = JSONObject()
                        .put("providerDisplayName", provider.name)
                        .put("modelId", matchedModel.id)
                        .put("apiType", provider.apiType.storageKey)
                        .put("privacyMode", evalSettings.privacyMode.name)
                        .put("language", LANGUAGE)
                        .put("promptRevision", 1)
                        .put("maxContextTokens", client.capabilities.maxContextTokens)
                        .put("maxOutputTokens", client.capabilities.maxOutputTokens)
                        .put("nativeVersion", nativeIdentity.version)
                        .put("nativeBuildId", nativeIdentity.buildId)
                        .put("catalogRevision", catalog.revision)
                        .put("editions", JSONObject()
                            .put("rfcHtml", editionJson(rfcHtml))
                            .put("nasR17", editionJson(nasR17))
                            .put("nasR18", editionJson(nasR18))
                        )

                    var totalClickable = 0
                    var totalVerified = 0
                    var failures = 0

                    // 预热分片缓存，避免 3 路并发时重复拉取或写缓存
                    if (activeCases.any { it.inputId == "tcp" }) catalogRepo.mapping(catalog, "tcp")
                    if (activeCases.any { it.inputId == "nas" }) catalogRepo.mapping(catalog, "nas-5gs")

                    activeCases.mapIndexed { idx, case ->
                        async(Dispatchers.IO) {
                            semaphore.withPermit {
                                val root = if (case.inputId == "tcp") tcpTrees.getValue(case.frame) else nasTrees.getValue(case.frame)
                                val occurrences = referenceFieldOccurrences(root, case.fieldAbbreviation)
                                check(case.occurrenceIndex < occurrences.size) {
                                    "${case.subId}: occurrence ${case.occurrenceIndex} out of bounds (${occurrences.size}) " +
                                        "for ${case.fieldAbbreviation} in ${case.inputId} frame ${case.frame}"
                                }
                                val occurrence = occurrences[case.occurrenceIndex]
                                val source = FieldReferenceSource.Frame(case.frame.toLong(), 1L, 1L)
                                val baseField = checkNotNull(FieldReferenceContext.from(occurrence, source, nativeIdentity))
                                val enrichedField = enrichFieldMeta(baseField)

                                val doc = when (case.editionKind) {
                                    EditionKind.RFC_HTML -> rfcHtml
                                    EditionKind.NAS_R17 -> nasR17
                                    EditionKind.NAS_R18 -> nasR18
                                }
                                val targetStore = if (case.useEmptyStore) emptyStore else fullStore
                                val service = if (case.useEmptyStore) serviceEmpty else serviceFull

                                val target = findProtocolLearningTarget(
                                    enrichedField,
                                    doc.identity,
                                    catalogRepo,
                                    targetStore
                                ) { null }
                                val protocol = if (case.inputId == "tcp") "tcp" else "nas-5gs"
                                val shard = catalogRepo.mapping(catalog, protocol)
                                val resolution = FieldReferenceResolver(targetStore).resolve(
                                    enrichedField.copy(referenceEditionId = doc.identity.editionId),
                                    catalog,
                                    shard
                                ) { null }

                                val observation = if (case.withPacket) {
                                    LearningPacketObservation.from(
                                        enrichedField,
                                        occurrence.lineage.last(),
                                        PacketDataSourceKind.RawFrame,
                                        "s7-live-salt"
                                    )
                                } else null

                                val turnInput = LearningTurnInput(
                                    requestId = "live-${case.subId}",
                                    field = enrichedField,
                                    document = target.document,
                                    preferredLocation = target.preferred,
                                    sectionTitles = target.sectionTitles,
                                    question = case.question,
                                    language = LANGUAGE,
                                    privacyMode = evalSettings.privacyMode,
                                    timeoutMillis = 180_000L,
                                    modelConfigIdentity = "${provider.name}:${matchedModel.id}",
                                    packet = observation,
                                    history = emptyList()
                                )

                                val startMs = SystemClock.elapsedRealtime()
                                var retried = false
                                var activeReasoning = matchedModel.reasoningEffort
                                val cappedLimit = minOf(
                                    configuredOutputLimit ?: client.capabilities.maxOutputTokens,
                                    16_384
                                ).takeIf { it > 0 } ?: 16_384
                                var result = service.answer(client, turnInput) {}
                                var attempt = 0
                                while (result is LearningTurnResult.Failure && attempt < 2) {
                                    val codeName = result.error.code.name
                                    val shouldFallbackReasoning =
                                        activeReasoning != AgentReasoningEffort.UNSPECIFIED &&
                                            !codeName.contains("TIMEOUT", ignoreCase = true)
                                    val canRetry = shouldFallbackReasoning ||
                                        result.error.retryable ||
                                        isTransient(codeName) ||
                                        codeName == "MODEL_OUTPUT_TRUNCATED"
                                    if (!canRetry) break
                                    attempt++
                                    retried = true
                                    delay(2_000)
                                    val activeClient = if (shouldFallbackReasoning) {
                                        activeReasoning = AgentReasoningEffort.UNSPECIFIED
                                        checkNotNull(
                                            app.createProtocolLearningClient(
                                                buildSettingsFor(cappedLimit, AgentReasoningEffort.UNSPECIFIED)
                                            )
                                        )
                                    } else {
                                        client
                                    }
                                    result = service.answer(
                                        activeClient,
                                        turnInput.copy(requestId = "live-${case.subId}-retry-$attempt")
                                    ) {}
                                }
                                val latencyMs = SystemClock.elapsedRealtime() - startMs

                                val row = JSONObject()
                                    .put("subId", case.subId)
                                    .put("questionId", case.questionId)
                                    .put("inputId", case.inputId)
                                    .put("frame", case.frame)
                                    .put("occurrenceIndex", case.occurrenceIndex)
                                    .put("occurrenceCountInFrame", occurrences.size)
                                    .put("occurrencePath", occurrence.occurrencePath)
                                    .put("fieldAbbreviation", case.fieldAbbreviation)
                                    .put("fieldValue", occurrence.lineage.last().filterValue)
                                    .put("generated", occurrence.lineage.last().generated)
                                    .put("editionId", doc.identity.editionId)
                                    .put("editionVersion", doc.version)
                                    .put("artifactSha256", doc.identity.artifactSha256)
                                    .put("indexRevision", doc.identity.indexRevision)
                                    .put("useEmptyStore", case.useEmptyStore)
                                    .put("withPacketRequested", case.withPacket)
                                    .put("packetObservationSent", observation != null)
                                    .put("resolutionKind", resolution::class.simpleName)
                                    .put("targetSectionTitle", target.preferred?.sectionTitle)
                                    .put("targetAnchor", target.preferred?.anchor)
                                    .put("question", case.question)
                                    .put("retried", retried)
                                    .put("effectiveReasoningEffort", activeReasoning.storageKey)
                                    .put("effectiveMaxOutputTokens", cappedLimit)
                                    .put("latencyMs", latencyMs)

                                val verifiedCitations = if (result is LearningTurnResult.Success) {
                                    verifyCitations(targetStore, result.turn.answer.citations)
                                } else null

                                mutex.withLock {
                                    when (result) {
                                        is LearningTurnResult.Failure -> {
                                            failures++
                                            row.put("status", "FAILURE")
                                                .put("errorCode", result.error.code.name)
                                                .put("errorMessage", result.error.userMessage)
                                            report("s7_live", "${case.subId}|FAILURE|${result.error.code}|retried=$retried|ms=$latencyMs")
                                        }
                                        is LearningTurnResult.Success -> {
                                            val turn = result.turn
                                            val citations = checkNotNull(verifiedCitations)
                                            val okCount = citations.count { it.getBoolean("verified") }
                                            totalClickable += turn.answer.citations.size
                                            totalVerified += okCount

                                            row.put("status", "SUCCESS")
                                                .put("sourceScope", turn.sourceScope.name)
                                                .put("packetContextIncluded", turn.packetContextSha256 != null)
                                                .put("sourcesSentCount", turn.sources.size)
                                                .put("sourcesSent", JSONArray(turn.sources.map { citationJson(it) }))
                                                .put("clickableCitationsCount", turn.answer.citations.size)
                                                .put("verifiedClickableCitationsCount", okCount)
                                                .put("citationVerifications", JSONArray(citations))
                                                .put("warnings", JSONArray(turn.answer.warnings.map { it.name }))
                                                .put("answerMarkdown", turn.answer.markdown)

                                            report(
                                                "s7_live",
                                                "${case.subId}|SUCCESS|scope=${turn.sourceScope.name}|" +
                                                    "sent=${turn.sources.size}|cit=$okCount/" +
                                                    "${turn.answer.citations.size}|warn=${turn.answer.warnings.size}|retried=$retried|ms=$latencyMs"
                                            )
                                        }
                                    }

                                    resultsByIndex[idx] = row
                                    val orderedRows = JSONArray().apply {
                                        resultsByIndex.filterNotNull().forEach(::put)
                                    }
                                    val snapshot = JSONObject()
                                        .put("meta", headerMeta)
                                        .put("summary", JSONObject()
                                            .put("completed", orderedRows.length())
                                            .put("totalPlanned", activeCases.size)
                                            .put("failures", failures)
                                            .put("clickableCitations", totalClickable)
                                            .put("verifiedClickableCitations", totalVerified)
                                        )
                                        .put("results", orderedRows)
                                    outFile.writeText(snapshot.toString(2), Charsets.UTF_8)
                                }
                            }
                        }
                    }.awaitAll()

                    assertEquals("Expected 0 failures across ${activeCases.size} runs", 0, failures)
                    assertEquals("All clickable citations must resolve", totalClickable, totalVerified)
                    if (activeCases.any { it.editionKind == EditionKind.RFC_HTML && !it.useEmptyStore }) {
                        assertTrue("Expected non-zero clickable citations for TCP RFC runs", totalClickable > 0)
                    }
                }
            }
        } finally {
            downloadScope.cancel()
            work.deleteRecursively()
        }
    }

    private suspend fun verifyCitations(
        store: ReferenceDocumentStore,
        citations: List<DocumentCitation>
    ): List<JSONObject> = citations.map { citation ->
        var verified = false
        var detail = "unverified"
        val request = ReferenceDocumentArtifact(
            identity = citation.index,
            title = "",
            version = "",
            release = null,
            format = "",
            availability = "",
            status = "",
            download = com.example.layanalyzer.data.reference.runtime.ReferenceResource("", "", 0, "", 0, ""),
            skeleton = null
        ).let { dummy ->
            com.example.layanalyzer.ai.reference.LearningEdition(dummy.identity, citation.title, "")
                .readerRequest(citation)
        }
        if (request == null) {
            detail = "readerRequest_null"
        } else {
            store.withReader(citation.index) { lease ->
                if (lease == null) {
                    detail = "lease_null"
                } else {
                    val section = lease.section(requireNotNull(request.fileKey))
                    if (section == null) {
                        detail = "section_missing"
                    } else if (section.id != citation.sectionId) {
                        detail = "sectionId_mismatch:${section.id}"
                    } else {
                        val expectedSha = if (lease.format == "rfc_txt") section.textSha256 else section.htmlSha256
                        if (expectedSha != citation.sliceSha256) {
                            detail = "sliceSha256_mismatch"
                        } else {
                            val body = lease.read(section.fileKey)
                            if (body == null) {
                                detail = "body_null"
                            } else if (citation.anchor != null && Jsoup.parse(body).getElementById(citation.anchor) == null) {
                                detail = "anchor_missing:${citation.anchor}"
                            } else {
                                verified = true
                                detail = "ok"
                            }
                        }
                    }
                }
            }
        }
        citationJson(citation).put("verified", verified).put("detail", detail)
    }

    private fun decodeAllFrames(pcap: File, frameCount: Int): Map<Int, ProtocolNode> {
        val handle = NativeEngine.openFile(pcap.absolutePath, null)
        check(handle > 0) { "NativeEngine.openFile failed for ${pcap.name}: ${NativeEngine.getLastError()}" }
        return try {
            buildMap {
                for (index in 0 until frameCount) {
                    val json = JSONObject(NativeEngine.getPacketDetails(handle, index))
                    check(json.getBoolean("success")) {
                        "getPacketDetails failed for ${pcap.name} frame ${index + 1}"
                    }
                    put(index + 1, ProtocolTreeJson.parse(json))
                }
            }
        } finally {
            NativeEngine.closeFile(handle)
        }
    }

    private fun enrichFieldMeta(field: FieldReferenceContext): FieldReferenceContext {
        val json = NativeEngine.getFieldMeta(field.fieldAbbreviation) ?: return field
        val data = try { JSONObject(json) } catch (_: JSONException) { return field }
        fun str(key: String) = (data.opt(key) as? String)?.takeIf { it.isNotBlank() }
        val type = str("type")
        val name = str("name")
        if (str("abbrev") != field.fieldAbbreviation || (field.fieldType != null && type != field.fieldType) ||
            (field.fieldName != null && name != field.fieldName)
        ) return field
        return field.copy(
            fieldName = field.fieldName ?: name,
            fieldType = field.fieldType ?: type,
            fieldBlurb = str("blurb")
        )
    }

    private fun editionJson(doc: ReferenceDocumentArtifact) = JSONObject()
        .put("editionId", doc.identity.editionId)
        .put("version", doc.version)
        .put("format", doc.format)
        .put("artifactSha256", doc.identity.artifactSha256)
        .put("indexRevision", doc.identity.indexRevision)
        .put("aiContextAllowed", doc.aiContextAllowed)

    private fun citationJson(c: DocumentCitation) = JSONObject()
        .put("sourceId", c.sourceId)
        .put("editionId", c.index.editionId)
        .put("sectionId", c.sectionId)
        .put("title", c.title)
        .put("anchor", c.anchor)
        .put("fileKey", c.fileKey)
        .put("sliceSha256", c.sliceSha256)
        .put("excerptSha256", c.excerptSha256)

    private fun isTransient(code: String): Boolean =
        code.contains("TIMEOUT", ignoreCase = true) ||
            code.contains("NETWORK", ignoreCase = true) ||
            code.contains("UNAVAILABLE", ignoreCase = true) ||
            code.contains("RATE", ignoreCase = true)

    private fun report(key: String, value: String) =
        instrumentation.sendStatus(2, Bundle().apply { putString(key, value) })

    private companion object {
        const val TARGET_MODEL_ID = "GLM-5.3-flash"
        const val LANGUAGE = "zh-CN"

        val CASES = listOf(
            SubCase("T01", "T01", "tcp", 1, 0, "tcp.srcport", EditionKind.RFC_HTML, false, false,
                "TCP 源端口的作用是什么？仅凭端口数字能确定应用吗？"),
            SubCase("T02", "T02", "tcp", 1, 0, "tcp.seq_raw", EditionKind.RFC_HTML, false, false,
                "SYN 中的原始序列号怎样影响接下来数据的序列号？"),
            SubCase("T03a", "T03", "tcp", 1, 0, "tcp.ack_raw", EditionKind.RFC_HTML, true, false,
                "这两帧的确认号应如何解释？先检查 ACK 位与可见字段。"),
            SubCase("T03b", "T03", "tcp", 3, 0, "tcp.ack_raw", EditionKind.RFC_HTML, true, false,
                "这两帧的确认号应如何解释？先检查 ACK 位与可见字段。"),
            SubCase("T04", "T04", "tcp", 1, 0, "tcp.hdr_len", EditionKind.RFC_HTML, false, false,
                "首部 Data Offset 的单位是什么？它怎样确定数据从哪开始？"),
            SubCase("T05", "T05", "tcp", 1, 0, "tcp.flags.syn", EditionKind.RFC_HTML, false, false,
                "SYN 对连接建立和序列号同步分别有什么作用？"),
            SubCase("T06", "T06", "tcp", 6, 0, "tcp.flags.fin", EditionKind.RFC_HTML, false, false,
                "FIN 的含义是什么？看到一个 FIN 能判定双方都关闭了吗？"),
            SubCase("T07", "T07", "tcp", 4, 0, "tcp.flags.reset", EditionKind.RFC_HTML, false, false,
                "RST 标志的作用是什么？如果单帧没有置位，可以推出哪些结论？"),
            SubCase("T08", "T08", "tcp", 2, 0, "tcp.window_size_value", EditionKind.RFC_HTML, false, false,
                "接收窗口字段表示什么？它与 Wireshark 的计算窗口怎样区分？"),
            SubCase("T09", "T09", "tcp", 4, 0, "tcp.checksum", EditionKind.RFC_HTML, false, false,
                "TCP 校验和覆盖哪些数据？单次显示校验失败可以直接断定传输损坏吗？"),
            SubCase("T10", "T10", "tcp", 4, 0, "tcp.urgent_pointer", EditionKind.RFC_HTML, false, false,
                "什么时候应解释 Urgent Pointer？指针相对于哪个字段？"),
            SubCase("T11", "T11", "tcp", 1, 0, "tcp.options.mss_val", EditionKind.RFC_HTML, false, false,
                "MSS 计数包含哪些字节？它和链路 MTU 的关系是什么？"),
            SubCase("T12", "T12", "tcp", 2, 0, "tcp.options.wscale.shift", EditionKind.RFC_HTML, false, false,
                "窗口缩放因子怎样使用？当前装入的 RFC 9293 资料是否足以覆盖这个问题？"),
            SubCase("T13", "T13", "tcp", 1, 0, "tcp.option_kind", EditionKind.RFC_HTML, false, false,
                "结合 TCP 选项表说明 Kind、长度和数据的关系，并解释 EOL 和 NOP。"),
            SubCase("T14", "T14", "tcp", 2, 0, "tcp.window_size_value", EditionKind.RFC_HTML, false, true,
                "原文还没加载时，能先解释这个字段并告诉我资料范围吗？"),
            SubCase("T15", "T15", "tcp", 5, 0, "tcp.analysis.retransmission", EditionKind.RFC_HTML, true, false,
                "这条 Wireshark 提示代表什么？能判定当前连接丢包或异常的根因吗？"),
            SubCase("N01a", "N01", "nas", 1, 0, "nas-5gs.epd", EditionKind.NAS_R17, false, false,
                "EPD 在 5GMM 与 5GSM 中如何标识协议？它本身是否给出消息类型？"),
            SubCase("N01b", "N01", "nas", 7, 0, "nas-5gs.epd", EditionKind.NAS_R17, false, false,
                "EPD 在 5GMM 与 5GSM 中如何标识协议？它本身是否给出消息类型？"),
            SubCase("N02", "N02", "nas", 1, 0, "nas-5gs.security_header_type", EditionKind.NAS_R17, false, false,
                "Security Header Type 表示什么？怎样区分字段定义与该条消息的状态？"),
            SubCase("N03", "N03", "nas", 1, 0, "nas-5gs.mm.5gs_reg_type", EditionKind.NAS_R17, false, false,
                "Registration Type 与完整 Registration Request 是什么关系？解释取值表的列。"),
            SubCase("N04", "N04", "nas", 1, 0, "nas-5gs.mm.for", EditionKind.NAS_R18, false, false,
                "FOR 位影响哪一类后续行为？它与同一 IE 的 Registration Type 有何关系？"),
            SubCase("N05", "N05", "nas", 1, 0, "nas-5gs.mm.nas_key_set_id.h1", EditionKind.NAS_R17, false, false,
                "这里的 NAS key set identifier 用来表达什么？Wireshark 后缀 `.h1` 应如何理解？"),
            SubCase("N06a", "N06", "nas", 1, 0, "nas-5gs.mm.type_id", EditionKind.NAS_R17, false, false,
                "Registration Request 与 Identity Request 中的 Type of identity 为什么需要分别解释？"),
            SubCase("N06b", "N06", "nas", 4, 0, "nas-5gs.mm.type_id", EditionKind.NAS_R17, false, false,
                "Registration Request 与 Identity Request 中的 Type of identity 为什么需要分别解释？"),
            SubCase("N07a", "N07", "nas", 2, 0, "nas-5gs.mm.5gmm_cause", EditionKind.NAS_R17, false, false,
                "两种 Reject 消息能否共享 cause 定义？这种共享能支持哪些流程结论？"),
            SubCase("N07b", "N07", "nas", 3, 0, "nas-5gs.mm.5gmm_cause", EditionKind.NAS_R17, false, false,
                "两种 Reject 消息能否共享 cause 定义？这种共享能支持哪些流程结论？"),
            SubCase("N08", "N08", "nas", 5, 0, "nas-5gs.mm.nas_sec_algo_enc", EditionKind.NAS_R18, false, false,
                "Security Mode Command 中选择的加密算法字段和 UE 能力有什么区别？"),
            SubCase("N09a", "N09", "nas", 9, 0, "nas-5gs.pdu_session_id", EditionKind.NAS_R18, true, false,
                "内嵌 5GSM 首部、外层当前会话和外层旧会话的标识分别来自哪里？"),
            SubCase("N09b", "N09", "nas", 9, 1, "nas-5gs.pdu_session_id", EditionKind.NAS_R18, true, false,
                "内嵌 5GSM 首部、外层当前会话和外层旧会话的标识分别来自哪里？"),
            SubCase("N09c", "N09", "nas", 9, 2, "nas-5gs.pdu_session_id", EditionKind.NAS_R18, true, false,
                "内嵌 5GSM 首部、外层当前会话和外层旧会话的标识分别来自哪里？"),
            SubCase("N10", "N10", "nas", 7, 0, "nas-5gs.proc_trans_id", EditionKind.NAS_R17, false, false,
                "Procedure Transaction Identity 的作用是什么？它跟 PDU Session Identity 如何区分？"),
            SubCase("N11", "N11", "nas", 7, 0, "nas-5gs.sm.pdu_session_type", EditionKind.NAS_R18, false, false,
                "PDU Session Type 的取值表怎样阅读？字段值能说明协商已成功吗？"),
            SubCase("N12", "N12", "nas", 8, 0, "nas-5gs.sm.5gsm_cause", EditionKind.NAS_R18, false, false,
                "PDU Session Establishment Reject 的 cause 与 5GMM cause 有什么关系？"),
            SubCase("N13", "N13", "nas", 10, 0, "nas-5gs.mm.sst", EditionKind.NAS_R17, false, false,
                "Allowed NSSAI 中重复出现 SST 时，怎样选中要解释的 occurrence？"),
            SubCase("N14a", "N14", "nas", 1, 0, "nas-5gs.mm.nvl_satnr_b1", EditionKind.NAS_R17, false, false,
                "NVL-SATNR 在所选版本是否有依据？请区分当前版本能确认的内容与资料缺失。"),
            SubCase("N14b", "N14", "nas", 1, 0, "nas-5gs.mm.nvl_satnr_b1", EditionKind.NAS_R18, false, false,
                "NVL-SATNR 在所选版本是否有依据？请区分当前版本能确认的内容与资料缺失。"),
            SubCase("N15a", "N15", "nas", 9, 0, "nas-5gs.epd", EditionKind.NAS_R18, false, false,
                "在当前资料许可范围内，如何解释内外层 EPD？请标明资料不足的部分。"),
            SubCase("N15b", "N15", "nas", 9, 1, "nas-5gs.epd", EditionKind.NAS_R18, false, false,
                "在当前资料许可范围内，如何解释内外层 EPD？请标明资料不足的部分。")
        )
    }
}
