package com.example.layanalyzer.data.reference.download

import java.io.Closeable
import java.io.File
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.channels.OverlappingFileLockException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.BasicFileAttributes

/** A workspace is private until released. Process death releases its file lock for startup recovery. */
internal class ReferenceStaging(referenceRoot: File) {
    private val root = File(referenceRoot, "staging").toPath().toAbsolutePath().normalize()
    private var recovered = false

    fun recover() = locked { recoverLocked(it) }

    fun open(): Workspace = locked { realRoot ->
        recoverLocked(realRoot)
        val directory = Files.createTempDirectory(realRoot, JOB_PREFIX).toRealPath(NOFOLLOW_LINKS)
        try {
            val channel = FileChannel.open(directory.resolve(LEASE), CREATE_NEW, WRITE)
            try {
                channel.lock()
                liveDirectories.add(directory)
                Workspace(directory, channel)
            } catch (failure: Exception) {
                channel.close()
                throw failure
            }
        } catch (failure: Exception) {
            runCatching { deleteReferenceTree(directory) }.exceptionOrNull()?.let(failure::addSuppressed)
            throw failure
        }
    }

    private fun recoverLocked(realRoot: Path) {
        if (recovered) return
        Files.newDirectoryStream(realRoot, "$JOB_PREFIX*").use { directories ->
            for (raw in directories) {
                val directory = runCatching { raw.toRealPath(NOFOLLOW_LINKS) }.getOrDefault(raw)
                if (directory !in liveDirectories &&
                    (!Files.isDirectory(directory, NOFOLLOW_LINKS) || unlocked(directory.resolve(LEASE)))
                ) {
                    deleteReferenceTree(directory)
                }
            }
        }
        recovered = true
    }

    private fun unlocked(lease: Path): Boolean {
        if (!Files.isRegularFile(lease, NOFOLLOW_LINKS)) return true
        return FileChannel.open(lease, WRITE).use { channel ->
            try {
                channel.tryLock()?.use { true } ?: false
            } catch (_: OverlappingFileLockException) {
                false
            }
        }
    }

    private fun <T> locked(block: (Path) -> T): T = synchronized(processLock) {
        Files.createDirectories(root)
        if (!Files.isDirectory(root, NOFOLLOW_LINKS)) throw IOException("Invalid reference staging directory")
        val realRoot = root.toRealPath()
        FileChannel.open(realRoot.resolve(".lock"), CREATE, WRITE).use { channel -> channel.lock().use { block(realRoot) } }
    }

    internal inner class Workspace(private val path: Path, private val lease: FileChannel) : Closeable {
        val directory: File get() = path.toFile()

        override fun close() = locked {
            if (lease.isOpen) {
                lease.close()
                liveDirectories.remove(path)
                deleteReferenceTree(path)
            }
        }
    }

    private companion object {
        const val JOB_PREFIX = "job-"
        const val LEASE = ".lease"
        val processLock = Any()
        val liveDirectories = HashSet<Path>()
    }
}

internal fun deleteReferenceTree(path: Path) {
    if (!Files.exists(path, NOFOLLOW_LINKS)) return
    Files.walkFileTree(path, object : SimpleFileVisitor<Path>() {
        override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
            Files.delete(file)
            return FileVisitResult.CONTINUE
        }

        override fun postVisitDirectory(directory: Path, failure: IOException?): FileVisitResult {
            if (failure != null) throw failure
            Files.delete(directory)
            return FileVisitResult.CONTINUE
        }
    })
}
