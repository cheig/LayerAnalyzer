package com.example.layanalyzer.data.recipe

import android.content.Context
import android.util.AtomicFile
import com.example.layanalyzer.data.AgentAnalysisResult
import com.example.layanalyzer.data.CaptureSessionCoordinator
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.model.FileSessionInfo
import com.example.layanalyzer.model.ScenarioTemplate
import java.io.File
import java.io.FileNotFoundException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal enum class Side { A, B }

/** Two small no-backup reports, not two sessions. File locations are hints held only in memory. */
internal class LocalRecipeComparison(
    private val context: Context,
    private val repository: PacketRepository,
    private val sessions: CaptureSessionCoordinator,
    private val templates: List<ScenarioTemplate>
) {
    private val lock = Mutex()
    private val locations = mutableMapOf<Side, Pair<String, FileSessionInfo>>()
    private val diffLocations = mutableMapOf<Pair<DiffRecipeKind, Side>, Pair<String, FileSessionInfo>>()
    fun location(side: Side, fingerprint: String) = locations[side]?.takeIf { it.first == fingerprint }?.second
    fun location(kind: DiffRecipeKind, side: Side, fingerprint: String): FileSessionInfo? =
        diffLocations[kind to side]?.takeIf { it.first == fingerprint }?.second
            ?: if (kind == DiffRecipeKind.Voip) location(side, fingerprint) else null
    private fun file(side: Side) = AtomicFile(File(context.noBackupFilesDir, "recipe-v1-${side.name}.json"))
    private fun diffFile(kind: DiffRecipeKind, side: Side) = if (kind == DiffRecipeKind.Voip) {
        file(side)
    } else {
        AtomicFile(File(context.noBackupFilesDir, "recipe-${kind.id}-${side.name}.json"))
    }

    suspend fun load(): Map<Side, RecipeReport> = lock.withLock { withContext(Dispatchers.IO) {
        buildMap { for (side in Side.entries) {
            val stream = try { file(side).openRead() } catch (_: FileNotFoundException) { continue }
            val report = stream.use {
                require(it.channel.size() <= 8192)
                RecipeReport.fromJson(JSONObject(it.bufferedReader(Charsets.UTF_8).readText()))
            }
            put(side, report)
        } }
    } }

    suspend fun record(side: Side, expected: FileSessionInfo): RecipeReport = lock.withLock {
        val state = sessions.state.value
        require(!expected.cellularTimeline && expected === repository.currentFile() && sha256.matches(state.fingerprint))
        val rev = repository.currentAnalysisRevision()
        fun checkSource() {
            check(expected === repository.currentFile() && repository.isAnalysisCurrent(rev) && sessions.isCurrent(state.token) &&
                state.sessionHandle == rev.sessionHandle && sessions.state.value.fingerprint == state.fingerprint)
        }
        val filter = withContext(Dispatchers.IO) {
            val json = context.assets.open("recipes/voip-v1.json").bufferedReader().use { JSONObject(it.readText()) }
            recipeFilter(json, templates)
        }
        checkSource()
        val result = sessions.withTemporaryFilter(filter) { lease ->
            check(lease.sessionHandle == state.sessionHandle && lease.sessionGeneration == state.sessionGeneration)
            checkSource()
            measureVoip(repository.buildCommunicationAnalysis(), state.fingerprint, expected.frameCount)
        }
        checkSource()
        check(result is AgentAnalysisResult.Success)
        val report = result.value
        withContext(Dispatchers.IO) {
            val target = file(side)
            val out = target.startWrite()
            try {
                out.write(report.toJson().toString().toByteArray(Charsets.UTF_8))
                target.finishWrite(out)
            } catch (e: Throwable) {
                target.failWrite(out); throw e
            }
        }
        locations[side] = report.fingerprint to expected
        report
    }

    fun current(report: RecipeReport, frame: Long): Boolean {
        val state = sessions.state.value
        return state.hasSession && state.sessionHandle == repository.currentSessionHandle() && report.canOpen(state.fingerprint, frame)
    }

    suspend fun loadDiff(kind: DiffRecipeKind): Map<Side, DiffRecipeReport> {
        if (kind == DiffRecipeKind.Voip) {
            return load().mapValues { (_, report) -> DiffRecipeReport.fromVoipReport(report) }
        }
        return lock.withLock {
            withContext(Dispatchers.IO) {
                buildMap {
                    for (side in Side.entries) {
                        val stream = try {
                            diffFile(kind, side).openRead()
                        } catch (_: FileNotFoundException) {
                            continue
                        }
                        val report = stream.use {
                            require(it.channel.size() <= 32768)
                            DiffRecipeReport.fromJson(JSONObject(it.bufferedReader(Charsets.UTF_8).readText()))
                        }
                        if (report.recipeId == kind.id) {
                            put(side, report)
                        }
                    }
                }
            }
        }
    }

    suspend fun recordDiff(kind: DiffRecipeKind, side: Side, expected: FileSessionInfo): DiffRecipeReport {
        if (kind == DiffRecipeKind.Voip) {
            return DiffRecipeReport.fromVoipReport(record(side, expected))
        }
        return lock.withLock {
            val state = sessions.state.value
            require(!expected.cellularTimeline && expected === repository.currentFile() && sha256.matches(state.fingerprint))
            val rev = repository.currentAnalysisRevision()
            fun checkSource() {
                check(
                    expected === repository.currentFile() &&
                        repository.isAnalysisCurrent(rev) &&
                        sessions.isCurrent(state.token) &&
                        state.sessionHandle == rev.sessionHandle &&
                        sessions.state.value.fingerprint == state.fingerprint
                )
            }
            val definition = withContext(Dispatchers.IO) {
                val raw = context.assets.open(kind.assetPath).bufferedReader().use { it.readText() }
                DiffRecipeDefinition.fromJson(JSONObject(raw))
            }
            checkSource()
            val nativeJson = withContext(Dispatchers.IO) {
                repository.buildRecipeMetrics(kind.id)
            }
            checkSource()
            val report = DiffRecipeReport.fromNativeMetricsJson(nativeJson, definition, state.fingerprint)
            withContext(Dispatchers.IO) {
                val target = diffFile(kind, side)
                val out = target.startWrite()
                try {
                    out.write(report.toJson().toString().toByteArray(Charsets.UTF_8))
                    target.finishWrite(out)
                } catch (e: Throwable) {
                    target.failWrite(out)
                    throw e
                }
            }
            diffLocations[kind to side] = report.fingerprint to expected
            report
        }
    }

    fun currentDiff(report: DiffRecipeReport, frame: Long): Boolean {
        val state = sessions.state.value
        return state.hasSession &&
            state.sessionHandle == repository.currentSessionHandle() &&
            report.canOpen(state.fingerprint, frame)
    }
}
