// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.data

import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Ordinary URI imports only. SIZE is deliberately not an admission or publication input. */
internal class OrdinaryCaptureImport(
    private val directory: File,
    private val remainingQuota: () -> Long,
    private val availableBytes: () -> Long,
    private val reserve: Long,
    private val quotaError: String,
    private val spaceError: String,
    private val formatError: String,
    private val publishError: String
) {
    init { require(reserve >= 0) }

    suspend fun copyAndOpen(
        name: String,
        source: () -> InputStream,
        progress: suspend (Long) -> Unit,
        open: suspend (file: File, actualBytes: Long, adopted: () -> Unit) -> Unit
    ) = imports.withLock {
        // Keep ownership OUTSIDE withContext: prompt cancellation may discard its return value.
        var published: File? = null
        var writing: AutoCloseable? = null
        try {
            val size = withContext(Dispatchers.IO) {
                Files.createDirectories(directory.toPath())
                val budget = remainingQuota() // before creating staging; subtract each write once
                check(budget >= 0) { quotaError }
                val temp = File.createTempFile(".import-", ".partial", directory)
                try {
                    var copied = 0L
                    source().use { input -> temp.outputStream().use { output ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            ensureActive()
                            val n = input.read(buffer)
                            ensureActive() // also check a blocked provider returning late, including EOF
                            if (n == -1) break
                            if (n !in 1..buffer.size) throw IOException("Invalid stream read count")
                            check(n <= budget - copied) { quotaError }
                            val free = availableBytes()
                            check(free >= reserve && n <= free - reserve) { spaceError }
                            output.write(buffer, 0, n)
                            copied += n
                            progress(copied)
                        }
                    } }
                    val magic = ByteArray(4)
                    require(temp.inputStream().use { it.read(magic) } == magic.size &&
                        CaptureFileValidator.isSupportedMagic(magic)) { formatError }
                    // Recheck for unrelated volume/capture writers. Now temp is already counted.
                    check(remainingQuota() >= 0) { quotaError }
                    check(availableBytes() >= reserve) { spaceError }
                    ensureActive()
                    // VPN files (including future rotated segments) use the live- namespace.
                    // A provider-supplied name must not claim one before the writer reserves it.
                    val storageName = if (name.startsWith("live-", ignoreCase = true)) "import-$name" else name
                    var index = 0
                    while (true) {
                        ensureActive()
                        val candidate = CaptureFiles.child(directory, numberedName(storageName, index++))
                        // A live writer can reserve its output path before creating the first file.
                        if (candidate.exists() || candidate.canonicalFile in CaptureFileAccess.writingPaths.value) continue
                        val lease = CaptureFileAccess.retainWriting(candidate)
                        try {
                            ensureActive()
                            val destination = candidate.toPath()
                            try {
                                Files.createFile(destination)
                            } catch (_: FileAlreadyExistsException) {
                                continue
                            }
                            // Android restricts hard links. Replace only our own reserved file.
                            published = candidate
                            writing = lease
                            Files.move(temp.toPath(), destination, ATOMIC_MOVE, REPLACE_EXISTING)
                            break
                        } catch (e: IOException) {
                            throw IOException(publishError, e)
                        } finally {
                            if (writing == null) lease.close()
                        }
                    }
                    copied
                } finally { Files.deleteIfExists(temp.toPath()) }
            }
            currentCoroutineContext().ensureActive()
            // Native open can adopt the file on IO before its success resumes the caller.
            // Record that transfer there, not by looking up a mutable current session later.
            open(checkNotNull(published), size) { published = null }
            published = null
        } finally {
            withContext(NonCancellable + Dispatchers.IO) {
                try {
                    published?.let { Files.deleteIfExists(it.toPath()) }
                } finally { writing?.close() }
            }
        }
    }

    private fun numberedName(name: String, index: Int): String {
        if (index == 0) return name
        val base = name.substringBeforeLast('.', name)
        val extension = name.substringAfterLast('.', "")
        return if (extension.isBlank()) "$base-$index" else "$base-$index.$extension"
    }

    companion object {
        fun sizeHint(value: String?): Long = value?.toLongOrNull()?.takeIf { it >= 0 } ?: -1L

        // One APK process, including overlapping ViewModels. Hold through handoff/rollback.
        private val imports = Mutex()
    }
}
