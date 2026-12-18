// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.data

import android.content.Context
import android.net.Uri
import android.os.StatFs
import android.provider.OpenableColumns
import com.example.layanalyzer.NativeEngine
import com.example.layanalyzer.model.RecentCapture
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

internal enum class MergeOrderMode {
    Chronological,
    Append
}

internal enum class MergeOutputFormat(val extension: String) {
    Pcap("pcap"),
    PcapNg("pcapng")
}

internal data class CaptureMergeInspection(
    val valid: Boolean,
    val mixedEncapsulations: Boolean = false,
    val hasSecrets: Boolean = false,
    val recommendedExtension: String = "pcapng",
    val totalBytes: Long = 0L,
    val encapsulations: List<String> = emptyList(),
    val error: String = ""
)

internal data class CaptureMergePlan(
    val valid: Boolean,
    val outputFormat: MergeOutputFormat = MergeOutputFormat.PcapNg,
    val forcedPcapNg: Boolean = false,
    val stripSecrets: Boolean = true,
    val appendMode: Boolean = false,
    val error: String = ""
)

internal data class CaptureMergeResult(
    val success: Boolean,
    val outputPath: String = "",
    val displayName: String = "",
    val packetCount: Int = 0,
    val mixedEncapsulations: Boolean = false,
    val strippedSecrets: Boolean = false,
    val format: String = "",
    val cancelled: Boolean = false,
    val error: String = "",
    val recentCapture: RecentCapture? = null
)

internal data class MergeSourceItem(
    val id: String,
    val displayName: String,
    val localPath: String? = null,
    val uri: Uri? = null,
    val sizeBytes: Long = 0L,
    val hasLocalSecrets: Boolean = false
)

internal class CaptureMergeService(
    private val context: Context,
    private val captureArtifactRepository: CaptureArtifactRepository,
    private val captureLifecycle: CaptureArtifactLifecycle,
    private val capturesRoot: File = CaptureFiles.child(context.filesDir, "captures"),
    private val stagingRoot: File = File(context.cacheDir, "merge-staging")
) {
    suspend fun resolveUriItems(uris: List<Uri>): List<MergeSourceItem> = withContext(Dispatchers.IO) {
        uris.map { uri ->
            var displayName = uri.lastPathSegment ?: "capture.pcap"
            var size = 0L
            runCatching {
                context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (nameIdx >= 0) displayName = cursor.getString(nameIdx) ?: displayName
                        val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                        if (sizeIdx >= 0) {
                            size = OrdinaryCaptureImport.sizeHint(cursor.getString(sizeIdx)).coerceAtLeast(0L)
                        }
                    }
                }
            }
            MergeSourceItem(
                id = "uri:${UUID.randomUUID()}:$uri",
                displayName = sanitizeFileName(displayName),
                uri = uri,
                sizeBytes = size
            )
        }
    }

    suspend fun inspect(items: List<MergeSourceItem>): CaptureMergeInspection = withContext(Dispatchers.IO) {
        if (items.size < 2) {
            return@withContext CaptureMergeInspection(
                valid = false,
                error = "Select at least two capture files to merge."
            )
        }
        val sessionStaging = File(stagingRoot, "inspect-${UUID.randomUUID()}")
        try {
            val resolvedPaths = resolvePathsForMerge(items, sessionStaging)
            val localSecrets = items.any { it.hasLocalSecrets || hasArtifactSecrets(it.localPath) }
            val raw = NativeEngine.inspectCapturesForMerge(resolvedPaths.toTypedArray())
            val parsed = parseInspectionJson(raw)
            if (localSecrets && !parsed.hasSecrets) {
                parsed.copy(hasSecrets = true)
            } else {
                parsed
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            CaptureMergeInspection(
                valid = false,
                error = e.message ?: "Unable to inspect capture files for merge."
            )
        } finally {
            sessionStaging.deleteRecursively()
        }
    }

    suspend fun merge(
        items: List<MergeSourceItem>,
        outputBaseName: String,
        requestedFormat: MergeOutputFormat?,
        orderMode: MergeOrderMode,
        includeTlsSecrets: Boolean,
        onProgress: (packetsMerged: Int, totalFiles: Int) -> Unit
    ): CaptureMergeResult = withContext(Dispatchers.IO) {
        val job = currentCoroutineContext()
        val sessionStaging = File(stagingRoot, "run-${UUID.randomUUID()}")
        var reservedOutput: File? = null
        var writingLease: AutoCloseable? = null
        var published = false
        try {
            val resolvedPaths = resolvePathsForMerge(items, sessionStaging)
            val localSecrets = items.any { it.hasLocalSecrets || hasArtifactSecrets(it.localPath) }
            val rawInspection = NativeEngine.inspectCapturesForMerge(resolvedPaths.toTypedArray())
            val rawParsed = parseInspectionJson(rawInspection)
            val inspection = if (localSecrets && !rawParsed.hasSecrets) {
                rawParsed.copy(hasSecrets = true)
            } else {
                rawParsed
            }
            val plan = determineMergePlan(
                inputPaths = resolvedPaths,
                inspection = inspection,
                requestedFormat = requestedFormat,
                orderMode = orderMode,
                includeTlsSecrets = includeTlsSecrets
            )
            if (!plan.valid) {
                return@withContext CaptureMergeResult(success = false, error = plan.error)
            }

            Files.createDirectories(capturesRoot.toPath())
            val remainingQuota = captureLifecycle.remainingCaptureBytes(CAPTURE_QUOTA_BYTES)
            val neededEstimate = inspection.totalBytes.coerceAtLeast(1024L)
            if (remainingQuota < 0 || remainingQuota < neededEstimate) {
                return@withContext CaptureMergeResult(
                    success = false,
                    error = "Not enough capture storage quota for merged output."
                )
            }
            val freeBytes = StatFs(context.filesDir.absolutePath).availableBytes
            if (freeBytes < MIN_FREE_SPACE_BYTES + neededEstimate) {
                return@withContext CaptureMergeResult(
                    success = false,
                    error = "Not enough device storage space for merged output."
                )
            }

            val desiredName = buildMergedFileName(outputBaseName, plan.outputFormat)
            val target = reserveOutputFile(desiredName)
            reservedOutput = target.first
            writingLease = target.second
            val outFile = target.first

            val rawMerge = NativeEngine.mergeCaptures(
                inputPaths = resolvedPaths.toTypedArray(),
                outputPath = outFile.absolutePath,
                appendMode = plan.appendMode,
                stripSecrets = plan.stripSecrets,
                progressCallback = NativeEngine.MergeProgressCallback { packetsMerged, totalFiles ->
                    onProgress(packetsMerged, totalFiles)
                    job.ensureActive()
                    true
                }
            )
            val parsedResult = parseMergeResultJson(rawMerge, outFile.name)
            if (!parsedResult.success || !outFile.isFile || outFile.length() <= 0L) {
                return@withContext parsedResult.copy(success = false)
            }
            published = true
            val recent = RecentCapture(
                displayName = outFile.name,
                sizeBytes = outFile.length(),
                localPath = outFile.absolutePath,
                openedAtMillis = System.currentTimeMillis(),
                frameCount = parsedResult.packetCount
            )
            parsedResult.copy(recentCapture = recent)
        } catch (cancel: CancellationException) {
            NativeEngine.cancelLongRunningOperations()
            throw cancel
        } catch (e: Exception) {
            CaptureMergeResult(
                success = false,
                error = e.message ?: "Failed to merge capture files."
            )
        } finally {
            withContext(NonCancellable + Dispatchers.IO) {
                try {
                    if (!published) {
                        reservedOutput?.let { out ->
                            runCatching { Files.deleteIfExists(out.toPath()) }
                            runCatching { Files.deleteIfExists(File("${out.absolutePath}.tmp").toPath()) }
                            runCatching { Files.deleteIfExists(File("${out.absolutePath}.strip.tmp").toPath()) }
                        }
                    }
                } finally {
                    writingLease?.close()
                    sessionStaging.deleteRecursively()
                }
            }
        }
    }

    private suspend fun resolvePathsForMerge(
        items: List<MergeSourceItem>,
        stagingDir: File
    ): List<String> {
        Files.createDirectories(stagingDir.toPath())
        val job = currentCoroutineContext()
        val paths = ArrayList<String>(items.size)
        items.forEachIndexed { index, item ->
            job.ensureActive()
            val localPath = item.localPath
            if (!localPath.isNullOrBlank()) {
                val file = File(localPath)
                val artifactId = captureArtifactRepository.captureIdForAnalysisFile(file)
                if (artifactId != null) {
                    val resolved = when (
                        val source = captureArtifactRepository.openForAnalysis(
                            captureId = artifactId,
                            isCancelled = { false }
                        )
                    ) {
                        is CaptureAnalysisSource.Merged -> source.analysisFile.absolutePath
                        is CaptureAnalysisSource.Legacy -> source.captureFile.absolutePath
                        else -> throw IOException("Unable to prepare capture ${item.displayName}")
                    }
                    paths.add(resolved)
                } else {
                    if (!file.isFile) throw IOException("Capture file not found: ${item.displayName}")
                    paths.add(file.absolutePath)
                }
            } else if (item.uri != null) {
                val ext = item.displayName.substringAfterLast('.', "").lowercase()
                val safeExt = if (ext in setOf("pcap", "pcapng", "cap")) ".$ext" else ".pcapng"
                val staged = File(stagingDir, "input-$index$safeExt")
                context.contentResolver.openInputStream(item.uri)?.use { input ->
                    staged.outputStream().use { output ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            job.ensureActive()
                            val n = input.read(buffer)
                            if (n == -1) break
                            output.write(buffer, 0, n)
                        }
                    }
                } ?: throw IOException("Unable to read selected file: ${item.displayName}")
                paths.add(staged.absolutePath)
            } else {
                throw IOException("Missing file source for ${item.displayName}")
            }
        }
        return paths
    }

    private fun hasArtifactSecrets(localPath: String?): Boolean {
        if (localPath.isNullOrBlank()) return false
        val id = captureArtifactRepository.captureIdForAnalysisFile(File(localPath)) ?: return false
        return when (val state = captureArtifactRepository.read(id)) {
            is CaptureArtifactState.Present -> state.manifest.tls.enabled
            else -> false
        }
    }

    private fun reserveOutputFile(baseFileName: String): Pair<File, AutoCloseable> {
        var index = 0
        while (true) {
            val candidate = CaptureFiles.child(capturesRoot, numberedName(baseFileName, index++))
            if (candidate.exists() || candidate.canonicalFile in CaptureFileAccess.writingPaths.value) {
                continue
            }
            val lease = CaptureFileAccess.retainWriting(candidate)
            try {
                Files.createFile(candidate.toPath())
                return candidate to lease
            } catch (_: Exception) {
                lease.close()
                if (index > 1000) throw IOException("Unable to reserve merged capture output path.")
            }
        }
    }

    private fun numberedName(name: String, index: Int): String {
        if (index == 0) return name
        val base = name.substringBeforeLast('.', name)
        val ext = name.substringAfterLast('.', "")
        return if (ext.isEmpty()) "$base-$index" else "$base-$index.$ext"
    }

    companion object {
        private const val MIN_FREE_SPACE_BYTES = 16L * 1024L * 1024L

        internal fun validateInputPaths(paths: List<String>): String? {
            if (paths.size < 2) return "At least two capture files are required."
            val seen = HashSet<String>(paths.size)
            for (path in paths) {
                val trimmed = path.trim()
                if (trimmed.isEmpty()) return "Empty capture path is not allowed."
                if (!seen.add(trimmed)) return "Duplicate capture path in merge list."
            }
            return null
        }

        internal fun determineMergePlan(
            inputPaths: List<String>,
            inspection: CaptureMergeInspection,
            requestedFormat: MergeOutputFormat?,
            orderMode: MergeOrderMode,
            includeTlsSecrets: Boolean
        ): CaptureMergePlan {
            val inputError = validateInputPaths(inputPaths)
            if (inputError != null) {
                return CaptureMergePlan(valid = false, error = inputError)
            }
            if (!inspection.valid) {
                return CaptureMergePlan(
                    valid = false,
                    error = inspection.error.ifBlank { "Selected captures cannot be merged." }
                )
            }
            val forcedPcapNg = inspection.mixedEncapsulations
            val format = if (forcedPcapNg) {
                MergeOutputFormat.PcapNg
            } else {
                requestedFormat
                    ?: if (inspection.recommendedExtension.equals("pcap", ignoreCase = true)) {
                        MergeOutputFormat.Pcap
                    } else {
                        MergeOutputFormat.PcapNg
                    }
            }
            return CaptureMergePlan(
                valid = true,
                outputFormat = format,
                forcedPcapNg = forcedPcapNg,
                stripSecrets = !includeTlsSecrets,
                appendMode = orderMode == MergeOrderMode.Append
            )
        }

        internal fun buildMergedFileName(baseName: String, format: MergeOutputFormat): String {
            val sanitized = sanitizeFileName(baseName)
            val stem = when {
                sanitized.endsWith(".pcapng", ignoreCase = true) -> sanitized.dropLast(7)
                sanitized.endsWith(".pcap", ignoreCase = true) -> sanitized.dropLast(5)
                sanitized.endsWith(".cap", ignoreCase = true) -> sanitized.dropLast(4)
                else -> sanitized
            }.ifBlank { "merged-capture" }
            return "$stem.${format.extension}"
        }

        internal fun sanitizeFileName(name: String): String {
            val cleaned = name.replace(Regex("[\\\\/:*?\"<>|]"), "_").trim()
            return cleaned.ifBlank { "merged-capture" }
        }

        internal fun parseInspectionJson(raw: String): CaptureMergeInspection {
            return runCatching {
                val obj = JSONObject(raw)
                val encapsArray = obj.optJSONArray("encapsulations") ?: JSONArray()
                val encaps = buildList {
                    for (i in 0 until encapsArray.length()) {
                        encapsArray.optString(i).takeIf { it.isNotBlank() }?.let(::add)
                    }
                }
                CaptureMergeInspection(
                    valid = obj.optBoolean("valid", false),
                    mixedEncapsulations = obj.optBoolean("mixedEncapsulations", false),
                    hasSecrets = obj.optBoolean("hasSecrets", false),
                    recommendedExtension = obj.optString("recommendedExtension", "pcapng"),
                    totalBytes = obj.optLong("totalBytes", 0L),
                    encapsulations = encaps,
                    error = obj.optString("error", "")
                )
            }.getOrElse {
                CaptureMergeInspection(valid = false, error = "Invalid merge inspection response.")
            }
        }

        internal fun parseMergeResultJson(raw: String, displayName: String = ""): CaptureMergeResult {
            return runCatching {
                val obj = JSONObject(raw)
                val error = obj.optString("error", "")
                val cancelled = error.contains("cancel", ignoreCase = true)
                CaptureMergeResult(
                    success = obj.optBoolean("success", false),
                    outputPath = obj.optString("outputPath", ""),
                    displayName = displayName,
                    packetCount = obj.optInt("packetCount", 0),
                    mixedEncapsulations = obj.optBoolean("mixedEncapsulations", false),
                    strippedSecrets = obj.optBoolean("strippedSecrets", false),
                    format = obj.optString("format", ""),
                    cancelled = cancelled,
                    error = error
                )
            }.getOrElse {
                CaptureMergeResult(success = false, error = "Invalid merge result response.")
            }
        }
    }
}
