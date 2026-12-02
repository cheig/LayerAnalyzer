// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.data

import java.io.File
import java.io.OutputStream
import java.nio.channels.Channels
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE

// These stores write from the app process. Stripes share exclusion across store
// instances without retaining a lock (or a path) for every conversation ever saved.
private val writerLocks = Array(32) { Any() }

/**
 * Publish UTF-8 JSON only after the sibling temporary file has been synced and closed.
 * The move is the sole commit point. If the provider cannot atomically replace an
 * existing file, propagate its failure; never delete the target or retry non-atomically.
 * Readers ignore the caller's temp suffix. After process death, discard that uncommitted
 * file on the next write, even if it looks like valid JSON.
 */
internal fun writeJsonAtomically(
    target: File,
    encoded: String,
    tempSuffix: String = ".tmp",
    write: (OutputStream, String) -> Unit = { stream, text -> stream.write(text.toByteArray(Charsets.UTF_8)) },
    sync: (FileChannel) -> Unit = { it.force(true) },
    replace: (Path, Path) -> Unit = { from, to -> Files.move(from, to, ATOMIC_MOVE, REPLACE_EXISTING) }
) {
    require(tempSuffix.isNotEmpty() && '/' !in tempSuffix && '\\' !in tempSuffix)
    val destination = requireNotNull(target.absoluteFile.parentFile).canonicalFile.toPath().resolve(target.name)
    val temporary = destination.resolveSibling(target.name + tempSuffix)
    synchronized(writerLocks[(destination.hashCode() and Int.MAX_VALUE) % writerLocks.size]) {
        // Unlink a stale regular temp instead of truncating through a possible hard link.
        // CREATE_NEW refuses directories, symlinks and any unexpected occupant.
        if (Files.isRegularFile(temporary, NOFOLLOW_LINKS)) Files.delete(temporary)
        val channel = FileChannel.open(temporary, CREATE_NEW, WRITE)
        try {
            channel.use {
                write(Channels.newOutputStream(it), encoded)
                sync(it)
            }
            replace(temporary, destination)
        } catch (failure: Throwable) {
            try {
                Files.deleteIfExists(temporary)
            } catch (cleanup: Exception) {
                failure.addSuppressed(cleanup)
            }
            throw failure
        }
    }
}
