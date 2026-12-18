package com.example.layanalyzer.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.layanalyzer.ai.agent.AgentConsent
import com.example.layanalyzer.ai.agent.AgentSettings
import com.example.layanalyzer.ai.agent.MutableAgentSettingsStore
import com.example.layanalyzer.ai.reference.LearningHistory
import com.example.layanalyzer.ai.reference.LearningPacketObservation
import com.example.layanalyzer.ai.reference.LearningProgress
import com.example.layanalyzer.ai.reference.LearningSourceScope
import com.example.layanalyzer.ai.reference.LearningTurnInput
import com.example.layanalyzer.ai.reference.LearningTurnResult
import com.example.layanalyzer.ai.reference.ProtocolLearningClient
import com.example.layanalyzer.ai.reference.ProtocolLearningHistory
import com.example.layanalyzer.ai.reference.ProtocolLearningService
import com.example.layanalyzer.ai.reference.learningSha256
import com.example.layanalyzer.ai.reference.learningTableLocation
import com.example.layanalyzer.data.reference.download.ReferenceDownloadRequest
import com.example.layanalyzer.data.reference.download.ReferenceDownloadState
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.runtime.EditionLocation
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolution
import com.example.layanalyzer.data.reference.runtime.FieldReferenceResolver
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalogRepository
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.model.AgentErrorCode
import com.example.layanalyzer.model.AgentPrivacyMode
import com.example.layanalyzer.model.FieldReferenceContext
import java.io.IOException
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal data class LearningTarget(
    val choices: List<ReferenceDocumentArtifact> = emptyList(),
    val document: ReferenceDocumentArtifact? = null,
    val preferred: EditionLocation? = null,
    val sectionTitles: List<String> = emptyList(),
    val mode: ReferenceOpenMode? = null
)

internal data class LearningQuestion(val text: String, val withPacket: Boolean, val language: String)

internal data class ProtocolLearningState(
    val loading: Boolean = true,
    val history: LearningHistory = LearningHistory(0),
    val target: LearningTarget = LearningTarget(),
    val settings: AgentSettings,
    val questionDraft: String = "",
    val activeQuestion: LearningQuestion? = null,
    val consent: LearningQuestion? = null,
    val canRetry: Boolean = false,
    val progress: LearningProgress? = null,
    val error: LearningScreenError? = null,
    val download: ReferenceDownloadState? = null
)

internal sealed interface LearningScreenError {
    data object History : LearningScreenError
    data object ModelSettings : LearningScreenError
    data object LocalOnly : LearningScreenError
    data object Cancelled : LearningScreenError
    data class Request(val code: AgentErrorCode) : LearningScreenError
}

internal class ProtocolLearningViewModel(
    val field: FieldReferenceContext,
    private val packet: LearningPacketObservation?,
    private val settings: MutableAgentSettingsStore,
    private val service: ProtocolLearningService,
    private val history: ProtocolLearningHistory,
    private val clientFor: (AgentSettings) -> ProtocolLearningClient?,
    private val findTarget: suspend (ReferenceIndexIdentity?) -> LearningTarget,
    private val downloadBody: (ReferenceDocumentArtifact) -> ReferenceDownloadRequest
) : ViewModel() {
    private val mutableState = MutableStateFlow(ProtocolLearningState(settings = settings.settings.normalized()))
    val state = mutableState.asStateFlow()
    val packetAvailable get() = packet != null

    private var work: Job? = null
    private var download: Job? = null
    @Volatile private var generation = 0L
    private var activeCall: Pair<ProtocolLearningClient, String>? = null
    private var previous: LearningQuestion? = null

    init {
        load()
        settings.settingsFlow?.let { updates ->
            viewModelScope.launch {
                updates.collect { updated ->
                    val current = mutableState.value.settings
                    val normalized = updated.normalized()
                    val changed = current.privacyMode != normalized.privacyMode ||
                        modelConfigIdentity(current) != modelConfigIdentity(normalized)
                    if (changed || activeCall != null && AgentConsent.requiresConsent(normalized)) stop()
                    if (changed) previous = null
                    mutableState.update {
                        it.copy(settings = normalized, consent = if (changed) null else it.consent,
                            canRetry = if (changed) false else it.canRetry)
                    }
                }
            }
        }
    }

    fun edit(value: String) {
        mutableState.update { it.copy(questionDraft = value.take(ProtocolLearningService.MAX_QUESTION_CHARS)) }
    }

    fun select(index: ReferenceIndexIdentity) {
        if (index == mutableState.value.target.document?.identity) return
        load(index)
    }

    private fun load(chosen: ReferenceIndexIdentity? = null) {
        invalidate()
        download?.cancel()
        previous = null
        val request = generation
        mutableState.update { it.copy(loading = true, error = null, canRetry = false, download = null) }
        work = viewModelScope.launch {
            try {
                var saved = history.load(field)
                val target = findTarget(chosen ?: saved.selected)
                if (chosen != null && request == generation) {
                    saved = history.rememberEdition(field, saved.generation, chosen) ?: history.load(field)
                }
                if (request == generation) mutableState.update { it.copy(loading = false, history = saved, target = target) }
            } catch (_: IOException) {
                if (request == generation) mutableState.update { it.copy(loading = false, error = LearningScreenError.History) }
            }
        }
    }

    fun ask(question: LearningQuestion) {
        val current = mutableState.value
        if (current.loading || current.activeQuestion != null || question.text.isBlank() ||
            question.withPacket && !packetAvailable
        ) return
        val config = settings.settings.normalized()
        previous = question
        if (config.privacyMode == AgentPrivacyMode.LocalOnly) {
            mutableState.update { it.copy(error = LearningScreenError.LocalOnly, canRetry = true) }
            return
        }
        if (AgentConsent.requiresConsent(config)) {
            mutableState.update { it.copy(consent = question, error = null) }
            return
        }
        val client = clientFor(config)
        if (client == null) {
            mutableState.update { it.copy(error = LearningScreenError.ModelSettings, canRetry = true) }
            return
        }
        invalidate()
        val request = generation
        val requestId = UUID.randomUUID().toString()
        activeCall = client to requestId
        mutableState.update { it.copy(activeQuestion = question, error = null, canRetry = false, consent = null) }
        work = viewModelScope.launch {
            try {
                val result = withContext(Dispatchers.Default) {
                    service.answer(client, LearningTurnInput(requestId, field, current.target.document,
                        current.target.preferred, current.target.sectionTitles, question.text, question.language,
                        config.privacyMode, config.maxModelRequestTimeoutSeconds * 1000L, modelConfigIdentity(config),
                        packet.takeIf { question.withPacket }, current.history.turns.map { it.turn })) { progress ->
                        if (request == generation) mutableState.update {
                            val target = if (progress.sourceScope == LearningSourceScope.BodyMissing) it.target.copy(mode = null)
                                else it.target
                            it.copy(progress = progress, target = target)
                        }
                    }
                }
                if (request != generation) return@launch
                when (result) {
                    is LearningTurnResult.Failure -> finishRequest(request, error = LearningScreenError.Request(result.error.code))
                    is LearningTurnResult.Success -> {
                        val saved = history.append(field, current.history.generation, result.turn) ?: history.load(field)
                        finishRequest(request, saved = saved)
                    }
                }
            } catch (_: IOException) {
                finishRequest(request, error = LearningScreenError.History)
            }
        }
    }

    private fun finishRequest(request: Long, error: LearningScreenError? = null, saved: LearningHistory? = null) {
        if (request != generation) return
        activeCall = null
        mutableState.update { it.copy(activeQuestion = null, progress = null, error = error, canRetry = error != null,
            history = saved ?: it.history, questionDraft = if (saved == null) it.questionDraft else "") }
    }

    fun retry() {
        previous?.let(::ask)
    }

    fun acceptConsent() {
        val question = mutableState.value.consent ?: return
        settings.acceptCurrentConsent()
        dismissConsent()
        ask(question)
    }

    fun dismissConsent() {
        mutableState.update { it.copy(consent = null) }
    }

    fun stop() {
        if (mutableState.value.activeQuestion == null) return
        invalidate()
        mutableState.update { it.copy(error = LearningScreenError.Cancelled, canRetry = true) }
    }

    fun clear() {
        invalidate()
        download?.cancel()
        download = null
        previous = null
        val request = generation
        mutableState.update { it.copy(loading = true, error = null, canRetry = false, questionDraft = "", download = null) }
        work = viewModelScope.launch {
            try {
                val cleared = history.clear(field)
                val target = findTarget(null)
                if (request == generation) mutableState.update { it.copy(loading = false, history = cleared, target = target) }
            } catch (_: IOException) {
                if (request == generation) mutableState.update { it.copy(loading = false, error = LearningScreenError.History) }
            }
        }
    }

    fun download() {
        val current = mutableState.value
        val document = current.target.document ?: return
        if (!document.downloadAvailable || download?.isActive == true) return
        mutableState.update { it.copy(download = ReferenceDownloadState(ReferenceInstallPhase.Queued)) }
        download = viewModelScope.launch {
            val result = downloadBody(document).use { ticket ->
                ticket.state.first { progress ->
                    mutableState.update { it.copy(download = progress) }
                    progress.terminal
                }
            }
            if (result.phase == ReferenceInstallPhase.Ready) {
                try {
                    val ready = findTarget(document.identity)
                    if (mutableState.value.target.document?.identity == document.identity) {
                        mutableState.update { it.copy(target = ready) }
                    }
                } catch (_: IOException) {
                    mutableState.update { it.copy(error = LearningScreenError.History) }
                }
            }
        }
    }

    fun cancelDownload() {
        if (mutableState.value.download?.terminal != false) return
        download?.cancel()
        download = null
        mutableState.update { it.copy(download = ReferenceDownloadState(ReferenceInstallPhase.Cancelled)) }
    }

    private fun invalidate() {
        generation++
        activeCall?.let { (client, id) -> client.cancel(id) }
        activeCall = null
        work?.cancel()
        work = null
        mutableState.update { it.copy(activeQuestion = null, progress = null, consent = null) }
    }

    override fun onCleared() {
        invalidate()
        download?.cancel()
    }

    private fun modelConfigIdentity(config: AgentSettings) = learningSha256(listOf(
        config.providerId, config.modelId, config.gatewayBaseUrl, config.byokConfigured,
        config.activeProvider?.apiType, config.activeModel?.reasoningEffort,
        config.activeModel?.contextLimitTokens, config.activeModel?.outputLimitTokens
    ).joinToString("\n"))
}

internal suspend fun findProtocolLearningTarget(
    field: FieldReferenceContext,
    selected: ReferenceIndexIdentity?,
    repository: ReferenceCatalogRepository,
    store: ReferenceDocumentStore,
    preferredEdition: (String) -> String?
): LearningTarget {
    val catalog = repository.catalog()
    val resolver = FieldReferenceResolver(store)
    val route = catalog?.let { resolver.route(field, it) }
    val choices = catalog?.documents?.values.orEmpty().filter { it.identity.editionId in route?.editionIds.orEmpty() }
        .sortedWith(compareByDescending<ReferenceDocumentArtifact> { it.release ?: 0 }
            .thenComparator { left, right -> compareReferenceVersions(right.version, left.version) }
            .thenBy { it.format }.thenByDescending { it.identity.indexRevision })
    val resolution = if (catalog != null && route != null) {
        resolver.resolve(field.copy(referenceEditionId = selected?.editionId ?: field.referenceEditionId),
            catalog, repository.mapping(catalog, route.protocol), preferredEdition)
    } else null
    val reference = (resolution as? FieldReferenceResolution.Exact)?.reference
    val default = when (resolution) {
        is FieldReferenceResolution.Exact -> resolution.reference.document
        is FieldReferenceResolution.Candidates -> resolution.references.firstOrNull { it.document.downloadAvailable }?.document
            ?: resolution.edition.document
        is FieldReferenceResolution.SearchRequired -> resolution.edition.document
        else -> null
    }
    val active = if (selected == null) default else choices.firstOrNull { it.identity == selected }
        ?: store.historicalDocument(selected)?.copy(aiContextAllowed = false)
    val headings = when (resolution) {
        is FieldReferenceResolution.Exact -> listOfNotNull(reference?.location?.takeIf { it.index == active?.identity }?.sectionTitle)
        is FieldReferenceResolution.Candidates -> resolution.references.filter { it.document.identity == active?.identity }
            .map { it.location.sectionTitle }.distinct()
        else -> emptyList()
    }
    val exact = reference?.location?.takeIf { it.index == active?.identity }
    val candidates = (resolution as? FieldReferenceResolution.Candidates)?.references.orEmpty()
    val table = if (exact == null && active?.aiContextAllowed == true) {
        store.learningTableLocation(candidates.map { it.location }.filter { it.index == active.identity })
    } else null
    return LearningTarget(choices, active, exact ?: table, headings,
        active?.let { store.readerMode(it.identity) })
}

internal fun compareReferenceVersions(left: String, right: String): Int {
    fun parts(value: String): List<Int>? {
        val tokens = value.split('.')
        if (tokens.size !in 1..4) return null
        val numbers = tokens.map { it.toIntOrNull()?.takeIf { n -> n >= 0 } ?: return null }
        return numbers + List(4 - numbers.size) { 0 }
    }
    val a = parts(left)
    val b = parts(right)
    if ((a != null) != (b != null)) return (a != null).compareTo(b != null)
    if (a != null && b != null) {
        for (i in 0..3) {
            if (a[i] != b[i]) return a[i].compareTo(b[i])
        }
        return 0
    }
    return left.compareTo(right)
}
