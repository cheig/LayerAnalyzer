package com.example.layanalyzer.ai.reference

import android.util.AtomicFile
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.storage.REFERENCE_READER_KEY
import com.example.layanalyzer.model.AgentPrivacyMode
import com.example.layanalyzer.model.FieldReferenceContext
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

internal data class SavedLearningTurn(val field: FieldReferenceContext, val turn: ProtocolLearningTurn)

internal data class LearningHistory(
    val generation: Long,
    val selected: ReferenceIndexIdentity? = null,
    val turns: List<SavedLearningTurn> = emptyList()
)

/** Writes completed turns atomically. A cleared conversation cannot accept an earlier request. */
internal class ProtocolLearningHistory(private val directory: File) {
    private val mutex = Mutex()
    private val generations = mutableMapOf<String, Long>()

    suspend fun load(field: FieldReferenceContext): LearningHistory = access(field) { _, history -> history }

    suspend fun rememberEdition(
        field: FieldReferenceContext, generation: Long, selected: ReferenceIndexIdentity
    ): LearningHistory? = access(field) { file, history ->
        if (history.generation != generation) null else save(file, history.copy(selected = selected))
    }

    suspend fun append(
        field: FieldReferenceContext, generation: Long, turn: ProtocolLearningTurn
    ): LearningHistory? = access(field) { file, history ->
        if (history.generation != generation) return@access null
        if (history.turns.any { it.turn.id == turn.id }) return@access history
        save(file, history.copy(selected = history.selected ?: turn.edition?.index,
            turns = (history.turns + SavedLearningTurn(field, turn)).takeLast(MAX_TURNS)))
    }

    suspend fun clear(field: FieldReferenceContext): LearningHistory = withContext(Dispatchers.IO) {
        val key = field.learningSemanticKey()
        mutex.withLock {
            val file = file(key)
            file.delete()
            if (file.baseFile.exists() || File("${file.baseFile.path}.bak").exists() ||
                File("${file.baseFile.path}.new").exists()
            ) throw IOException("Could not clear learning history")
            val generation = (generations[key] ?: 0L) + 1
            generations[key] = generation
            LearningHistory(generation)
        }
    }

    private suspend fun <T> access(
        field: FieldReferenceContext, operation: (AtomicFile, LearningHistory) -> T
    ): T = withContext(Dispatchers.IO) {
        val key = field.learningSemanticKey()
        mutex.withLock {
            val file = file(key)
            val history = read(file, key, generations[key] ?: 0L)
            currentCoroutineContext().ensureActive()
            operation(file, history)
        }
    }

    private fun file(key: String) = AtomicFile(File(directory, "$key.json"))

    private fun read(file: AtomicFile, key: String, generation: Long): LearningHistory {
        if (!file.baseFile.exists() && !File("${file.baseFile.path}.bak").exists()) return LearningHistory(generation)
        return try {
            file.openRead().use { stream ->
                require(stream.channel.size() in 1L..MAX_FILE_BYTES.toLong())
                val json = JSONObject(stream.readBytes().toString(Charsets.UTF_8))
                require(json.getInt("schemaVersion") == 1)
                val rows = json.getJSONArray("turns")
                require(rows.length() <= MAX_TURNS)
                val turns = List(rows.length()) { index ->
                    val row = rows.getJSONObject(index)
                    val field = row.getJSONObject("field").learningField()
                    require(field.learningSemanticKey() == key)
                    SavedLearningTurn(field, row.getJSONObject("turn").learningTurn())
                }
                LearningHistory(generation, json.optJSONObject("selected")?.learningIndex(), turns)
            }
        } catch (failure: Exception) {
            throw IOException("Could not read learning history", failure)
        }
    }

    private fun save(file: AtomicFile, history: LearningHistory): LearningHistory {
        for (entry in history.turns) {
            val cited = entry.turn.answer.citations.map { it.sourceId }
            val markers = LEARNING_REFERENCE_MARKER.findAll(entry.turn.answer.markdown).map { it.groupValues[1] }.toSet()
            require(cited.size == cited.toSet().size && cited.toSet() == markers) {
                "Learning turn citations do not match markdown markers"
            }
        }
        var retained = history
        var bytes = retained.bytes()
        while (bytes.size > MAX_FILE_BYTES && retained.turns.size > 1) {
            retained = retained.copy(turns = retained.turns.drop(1))
            bytes = retained.bytes()
        }
        if (bytes.size > MAX_FILE_BYTES) throw IOException("Learning history is too large")
        val output = file.startWrite()
        try {
            output.write(bytes)
            file.finishWrite(output)
        } catch (failure: Exception) {
            file.failWrite(output)
            throw failure
        }
        return retained
    }

    private fun LearningHistory.bytes(): ByteArray = JSONObject().put("schemaVersion", 1)
        .put("selected", selected?.learningRecord())
        .put("turns", JSONArray(turns.map { JSONObject().put("field", it.field.learningRecord()).put("turn", it.turn.record()) }))
        .toString().toByteArray(Charsets.UTF_8)

    private companion object {
        const val MAX_TURNS = 20
        const val MAX_FILE_BYTES = 1024 * 1024
    }
}

private val SHA256 = Regex("[a-f0-9]{64}")
private val SOURCE = Regex("S[1-9][0-9]{0,2}")

private fun ReferenceIndexIdentity.learningRecord() = JSONObject()
    .put("editionId", editionId).put("artifactSha256", artifactSha256).put("indexRevision", indexRevision)

private fun JSONObject.learningIndex() = ReferenceIndexIdentity(
    getString("editionId").also { require(it.isNotBlank()) }, getString("artifactSha256").checkedSha256(),
    getLong("indexRevision").also { require(it > 0L) }
)

private fun String.checkedSha256() = also { require(SHA256.matches(it)) }

private fun DocumentCitation.record() = JSONObject()
    .put("id", sourceId).put("index", index.learningRecord()).put("fileKey", fileKey)
    .put("section", sectionId).put("title", title).put("anchor", anchor)
    .put("slice", sliceSha256).put("excerpt", excerptSha256)

private fun JSONObject.learningCitation() = DocumentCitation(
    getString("id").also { require(SOURCE.matches(it)) }, getJSONObject("index").learningIndex(),
    getString("fileKey").also { require(REFERENCE_READER_KEY.matches(it)) },
    getString("section"), getString("title"),
    learningString("anchor"), getString("slice").checkedSha256(), getString("excerpt").checkedSha256()
)

private fun ProtocolLearningTurn.record() = JSONObject()
    .put("id", id).put("cacheKey", cacheKey).put("question", question)
    .put("edition", edition?.let { JSONObject().put("index", it.index.learningRecord()).put("title", it.title).put("version", it.version) })
    .put("model", modelId).put("language", language).put("privacy", privacyMode.name)
    .put("promptRevision", promptRevision).put("packetContextHash", packetContextSha256)
    .put("scope", sourceScope.name).put("sources", JSONArray(sources.map { it.record() }))
    .put("markdown", answer.markdown).put("citations", JSONArray(answer.citations.map { it.sourceId }))
    .put("warnings", JSONArray(answer.warnings.map { it.name }))

private fun JSONObject.learningTurn(): ProtocolLearningTurn {
    val edition = optJSONObject("edition")?.let {
        LearningEdition(it.getJSONObject("index").learningIndex(), it.getString("title"), it.getString("version"))
    }
    val markdown = getString("markdown")
    val sourceRecords = getJSONArray("sources")
    require(sourceRecords.length() <= 6)
    val sources = List(sourceRecords.length()) { sourceRecords.getJSONObject(it).learningCitation() }
    val byId = sources.associateBy { it.sourceId }
    require(byId.size == sources.size && sources.all { it.index == edition?.index })
    val citations = getJSONArray("citations").learningStrings()
    val markers = LEARNING_REFERENCE_MARKER.findAll(markdown).map { it.groupValues[1] }.toSet()
    require(citations.size == citations.toSet().size && citations.toSet() == markers)
    val answer = ValidatedLearningAnswer(markdown, citations.map(byId::getValue),
        getJSONArray("warnings").learningStrings().map(LearningCitationWarning::valueOf).toSet())
    return ProtocolLearningTurn(getString("id"), getString("cacheKey").checkedSha256(), getString("question"), edition,
        getString("model"), getString("language"), AgentPrivacyMode.valueOf(getString("privacy")), getInt("promptRevision"),
        learningString("packetContextHash")?.checkedSha256(), LearningSourceScope.valueOf(getString("scope")), sources, answer)
}
