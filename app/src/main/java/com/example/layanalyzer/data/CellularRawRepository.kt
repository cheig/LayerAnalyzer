package com.example.layanalyzer.data

import android.content.Context
import android.system.Os
import android.system.OsConstants
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.model.CellularRawHistoryInfo
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStreamReader
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal open class CellularRawIo {
    open fun structuredReader(file: File, budget: CellularStructuredBudget, cancelled: () -> Boolean) =
        file.cellularStructuredReader(budget, cancelled)
    open fun sync(file: RandomAccessFile) = file.fd.sync()
    open fun syncManifest(file: FileOutputStream) = file.fd.sync()
    open fun close(file: RandomAccessFile) = file.close()
    open fun fileKey(file: File, attributes: BasicFileAttributes): Any? = attributes.fileKey()
    open fun move(from: File, to: File) { Files.move(from.toPath(), to.toPath(), ATOMIC_MOVE, REPLACE_EXISTING) }
    open fun syncDirectory(directory: File) {
        rawRequire(directory.isDirectory, RawFailure.Io)
        val fd = Os.open(directory.path, OsConstants.O_RDONLY, 0)
        try { Os.fsync(fd) } finally { Os.close(fd) }
    }
}

internal data class CellularRawPageData(
    val manifest: CellularRawManifest,
    val name: String,
    val records: List<FullLogRecord>,
    val statuses: Map<Long, Pair<RawRecordStatus, List<Long>>>,
    val partialRecordIds: Set<Long>
)

internal data class CellularRawLocation(val segment: String, val offset: Long, val previousId: Long, val previousTime: Long)

internal class CellularRawRepository(
    noBackup: File, private val legacyCaptures: File, internal val io: CellularRawIo = CellularRawIo(),
    internal val acquireConversionWakeLock: () -> Closeable = { Closeable {} }
) {
    constructor(context: Context) : this(context.applicationContext.noBackupFilesDir,
        File(context.applicationContext.filesDir, "captures"),
        acquireConversionWakeLock = AndroidCellularWakeLock.conversionFactory(context))
    val root: File = CaptureFiles.child(noBackup, "cellular-sessions")
    internal var pageIndexValidationCount = 0
        private set

    private data class PageCheckpoint(val ordinal: Int, val recordId: Long, val location: CellularRawLocation, val indexOffset: Long?)
    // Finalized sessions are immutable under their lease; stamps detect replacements between reads.
    private data class ArchiveStamp(val fileKey: Any, val size: Long, val modified: FileTime, val created: FileTime)
    private data class ValidatedPageIndex(
        val manifest: CellularRawManifest,
        val stamps: List<ArchiveStamp>,
        val checkpoints: List<PageCheckpoint>,
        val recordCount: Int,
        val estimatedBytes: Long
    )
    private class PageIndexBuilder {
        val checkpoints = mutableListOf<PageCheckpoint>()
        var count = 0
        var estimatedBytes = 0L
        var retaining = true
        fun add(record: FullLogRecord, location: CellularRawLocation, indexOffset: Long?) {
            if (count % PAGE_CHECKPOINT_INTERVAL == 0 && retaining) {
                estimatedBytes += 160
                if (estimatedBytes > PAGE_INDEX_MAX_BYTES) {
                    checkpoints.clear()
                    retaining = false
                } else checkpoints += PageCheckpoint(count, record.recordId, location, indexOffset)
            }
            count++
        }
    }
    private data class PageRead(
        val records: List<FullLogRecord>,
        val statuses: Map<Long, Pair<RawRecordStatus, List<Long>>>,
        val partialRecordIds: Set<Long> = emptySet()
    )

    fun directory(id: String): File {
        rawRequire(RAW_CAPTURE_ID.matches(id))
        return CaptureFiles.child(root, id)
    }
    fun asset(id: String, name: String): File {
        rawRequire(name == "manifest.json" || name == "manifest.json.tmp" || readableCacheFileName.matches(name) ||
            name.matches(Regex("raw-[0-9]{4}\\.lacd(?:\\.partial)?|decoded-[0-9]{4}-[0-9]{4}\\.pcap|record-frame-index-[0-9]{4}\\.jsonl|structured-[0-9]{4}\\.jsonl(?:\\.gz)?")))
        return CaptureFiles.child(directory(id), name)
    }
    fun create(manifest: CellularRawManifest, segmentLimit: Long = CellularRawLimits.SEGMENT): CellularRawWriter = rawIo {
        val dir = directory(manifest.captureId)
        rawRequire(!dir.exists())
        ensure(root); checkBudget(null, 0); ensure(dir)
        val lease = CaptureFileAccess.retain(dir)
        try {
            store(manifest)
            CellularRawWriter(this, manifest, lease, segmentLimit)
        } catch (e: Exception) { lease.close(); throw e }
    }
    private fun ensure(dir: File) {
        if (!dir.exists()) { rawRequire(dir.mkdir(), RawFailure.Io); io.syncDirectory(dir.parentFile!!) }
        rawRequire(dir.isDirectory, RawFailure.Io)
    }
    fun read(id: String): CellularRawManifest = rawIo {
        val file = asset(id, "manifest.json")
        rawRequire(file.isFile && file.length() in 1..CellularRawLimits.MANIFEST.toLong())
        val bytes = file.inputStream().use { input ->
            val buffer = ByteArray(CellularRawLimits.MANIFEST + 1)
            var used = 0
            while (used < buffer.size) {
                val n = input.read(buffer, used, buffer.size - used)
                if (n < 0) break
                rawRequire(n > 0, RawFailure.Io); used += n
            }
            rawRequire(used in 1..CellularRawLimits.MANIFEST); buffer.copyOf(used)
        }
        val text = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
        CellularRawManifestCodec.decode(id, text)
    }
    internal fun store(m: CellularRawManifest) = rawIo {
        val bytes = CellularRawManifestCodec.encode(m).toByteArray(Charsets.UTF_8)
        val temp = asset(m.captureId, "manifest.json.tmp")
        FileOutputStream(temp).use { output -> output.write(bytes); io.syncManifest(output) }
        io.move(temp, asset(m.captureId, "manifest.json"))
        io.syncDirectory(directory(m.captureId))
        invalidatePageIndex(m.captureId)
        changed()
    }

    /** Publish fresh, generation-named assets staged as <name>.partial. Existing assets are never replaced. */
    internal fun commitV2Conversion(candidate: CellularRawManifest, cancelled: () -> Boolean = { false }) = rawIo {
        CaptureFileAccess.idle(listOf(directory(candidate.captureId))) { commitV2ConversionWhileIdle(candidate, cancelled) }
    }

    /** Converter already holds the exclusive session lease from before it started writing. */
    internal fun commitV2ConversionWhileIdle(candidate: CellularRawManifest, cancelled: () -> Boolean) {
        val id = candidate.captureId
        val dir = directory(id)
        run {
            val original = read(id)
            val index = candidate.conversionIndex
            rawRequire(index?.format == RAW_INDEX_V2 && candidate.conversionComplete && candidate.copy(
                conversion = original.conversion, conversionIndex = original.conversionIndex,
                decodedArtifacts = original.decodedArtifacts, structuredArtifacts = original.structuredArtifacts,
                parserVersions = original.parserVersions, reassemblyPolicy = original.reassemblyPolicy,
                undecodedRecords = original.undecodedRecords
            ) == original, RawFailure.Binding)
            CellularRawManifestCodec.encode(candidate)
            val refs = listOf(Triple(index!!.file, index.lengthBytes, index.sha256)) +
                candidate.decodedArtifacts.flatMap { a -> a.segments.map { Triple(it.file, it.lengthBytes, it.sha256) } } +
                candidate.structuredArtifacts.map { Triple(it.file, it.lengthBytes, it.sha256) }
            val previous = derivativeNames(original)
            rawRequire(refs.none { it.first in previous }, RawFailure.Binding)
            checkBudget(id, 0, replacing = original)
            val published = mutableListOf<File>()
            try {
                for ((name, length, sha) in refs) {
                    rawRequire(!cancelled(), RawFailure.Cancelled)
                    val temp = CaptureFiles.child(dir, "$name.partial")
                    val target = asset(id, name)
                    rawRequire(!target.exists(), RawFailure.Binding)
                    rawRequire(temp.isFile && temp.length() == length && LacdArchive.sha256(temp) == sha, RawFailure.Corrupt)
                    RandomAccessFile(temp, "rw").use(io::sync)
                    io.move(temp, target)
                    published += target
                }
                io.syncDirectory(dir)
                withRecordIndex(candidate, cancelled = cancelled) { next ->
                    scanRecords(candidate, cancelled = cancelled) { record ->
                        rawRequire(!cancelled(), RawFailure.Cancelled)
                        rawRequire(next(record, false) != null, RawFailure.Corrupt)
                    }
                    rawRequire(next(null, false) == null, RawFailure.Corrupt)
                }
                rawRequire(!cancelled(), RawFailure.Cancelled)
                store(candidate)
                // Reclaim only after the validated manifest is durable. Cleanup failure can
                // be retried on open, reconversion or startup without failing the new result.
                runCatching { cleanupOrphanDerivativesWhileIdle(candidate) }
            } catch (error: Exception) {
                // A directory-sync error can follow a successful manifest rename.
                val current = runCatching { read(id) }.getOrNull()
                if (current != null && current.conversionIndex == original.conversionIndex) {
                    published.forEach { runCatching { Files.deleteIfExists(it.toPath()) } }
                }
                throw error
            }
        }
    }
    private fun readableCacheName(artifact: RawDecodedArtifact) = "readable-${artifact.id}.pcap"

    // A merged cache belongs to the artifact generation, although it is not a manifest
    // reference or an exported asset. Keep current caches and account for them on replacement.
    private fun derivativeNames(m: CellularRawManifest): List<String> =
        m.decodedArtifacts.flatMap { a -> a.segments.map { it.file } } +
            m.structuredArtifacts.map { it.file } + listOfNotNull(m.conversionIndex?.file) +
            m.decodedArtifacts.map(::readableCacheName)

    /** Caller holds the exclusive session lease and has read the current manifest under that lease. */
    internal fun cleanupOrphanDerivativesWhileIdle(m: CellularRawManifest) {
        rawRequire(m.finalized)
        val dir = directory(m.captureId)
        val referenced = (derivativeNames(m) + m.rawSegments.map { it.file }).toSet()
        val orphans = CaptureFiles.children(dir).filter {
            it.isFile && it.name !in referenced &&
                (derivativeFileName.matches(it.name) || readableCacheFileName.matches(it.name))
        }
        if (orphans.isEmpty()) return
        // A previous store may have renamed the manifest and then failed its directory sync.
        // Make the current manifest durable before removing anything it no longer references.
        RandomAccessFile(asset(m.captureId, "manifest.json"), "rw").use(io::sync)
        io.syncDirectory(dir)
        try {
            orphans.forEach { Files.deleteIfExists(it.toPath()) }
            io.syncDirectory(dir)
        } finally { changed() }
    }

    internal fun checkBudget(id: String?, additional: Long, replacing: CellularRawManifest? = null) {
        fun usage(dir: File): Long {
            var total = 0L
            for (file in CaptureFiles.children(dir)) {
                total = Math.addExact(total, if (file.isDirectory) usage(file) else file.length())
            }
            return total
        }
        rawRequire(additional >= 0)
        val required = additional + CellularRawLimits.RESERVE
        rawRequire(required <= CellularRawLimits.SESSION, RawFailure.Quota)
        // Keep both generations until commit. Count only the candidate toward committed
        // quotas, but require real disk space for staging while the old generation still exists.
        val replaced = replacing?.takeIf { it.captureId == id }?.let(::derivativeNames).orEmpty()
            .sumOf { asset(checkNotNull(id), it).length() }
        if (id != null) rawRequire(usage(directory(id)) - replaced <= CellularRawLimits.SESSION - required, RawFailure.Quota)
        rawRequire(usage(root) + usage(legacyCaptures) - replaced <= CellularRawLimits.HISTORY - required, RawFailure.Quota)
        val volume = if (root.exists()) root else root.parentFile!!
        rawRequire(volume.usableSpace >= required, RawFailure.Quota)
    }

    /** Publish a fully validated staging directory on the same volume without rewriting its identity. */
    internal fun installImported(m: CellularRawManifest, staged: File, cancelled: () -> Boolean) {
        val target = directory(m.captureId)
        CaptureFileAccess.idle(listOf(target)) {
            rawRequire(!target.exists(), RawFailure.Binding)
            val bytes = CaptureFiles.children(staged).sumOf { it.length() }
            checkBudget(null, bytes)
            ensure(root)
            io.syncDirectory(staged)
            checkTransferCancelled(cancelled)
            io.move(staged, target)
            invalidatePageIndex(m.captureId)
            try { io.syncDirectory(root) } finally { changed() }
        }
    }

    internal fun validateTransfer(
        m: CellularRawManifest, structuredExpandedLimit: Long = CELLULAR_STRUCTURED_MAX_BYTES,
        cancelled: () -> Boolean
    ) {
        rawRequire(m.finalized && m.conversion.state != "running")
        fun check() = checkTransferCancelled(cancelled)
        for (artifact in m.decodedArtifacts) for (segment in artifact.segments) {
            check()
            val file = asset(m.captureId, segment.file)
            rawRequire(file.isFile && file.length() == segment.lengthBytes && LacdArchive.sha256(file) == segment.sha256,
                RawFailure.Corrupt)
            try { CellularTimeline.validateModemExport(file, segment.frameCount, artifact.linkType, artifact.snaplen, ::check) }
            catch (e: RawArchiveException) { throw e }
            catch (_: IOException) { throw RawArchiveException(RawFailure.Corrupt) }
        }
        if (m.conversionIndex == null) {
            rawRequire(m.structuredArtifacts.isEmpty(), RawFailure.Binding)
            scanRecords(m) { check() }
        } else CellularStructuredBindings(this, m, structuredExpandedLimit, cancelled).use { structured ->
            withRecordIndex(m, structured::accept, cancelled) { next ->
                scanRecords(m, cancelled = cancelled) { record ->
                    check()
                    rawRequire(next(record, false) != null, RawFailure.Corrupt)
                }
                rawRequire(next(null, false) == null, RawFailure.Corrupt)
            }
            structured.finish()
        }
    }
    fun ids(): List<String> = CaptureFiles.children(root).filter { it.isDirectory && RAW_CAPTURE_ID.matches(it.name) }.map { it.name }

    fun history(): List<RecentCapture> = ids().mapNotNull { id ->
        try { historyEntry(id) } catch (_: IOException) { null }
    }

    /** Metadata-only I/O: count every owned file, including retained generations and caches. */
    fun historyEntry(id: String): RecentCapture? {
        val m = read(id)
        if (!m.finalized && !m.interrupted) return null
        return RecentCapture(displayName(m), CaptureFiles.logicalSizeBytes(directory(id)),
            asset(id, "manifest.json").path, m.clock.wallStartMillis, m.conversion.frameCount.toInt(),
            cellularRaw = CellularRawHistoryInfo(id, m.selectedSourceIds, m.archived, m.rawComplete,
                m.complete, m.interrupted, m.rawSegments.map { it.file }, m.conversion.state, m.undecodedRecords,
                m.clock.wallStartMillis, m.finalized, rawSizeBytes = m.rawSegments.sumOf { it.lengthBytes }))
    }

    fun displayName(manifest: CellularRawManifest): String {
        val customName = try {
            rawIo {
                val file = CaptureFiles.child(directory(manifest.captureId), "display-name.txt")
                if (file.isFile && file.length() in 1..(CAPTURE_NAME_LIMIT * 4L))
                    normalizedCaptureName(file.readText()) else null
            }
        } catch (_: IOException) { null }
        return customName ?: cellularCaptureStartName(manifest.clock.wallStartMillis)
    }

    /** Keep the local name out of the manifest, whose identity binds the raw and derived assets. */
    fun rename(id: String, name: String): String = rawIo {
        val normalized = normalizedCaptureName(name) ?: throw RawArchiveException(RawFailure.InvalidFormat)
        val dir = directory(id)
        CaptureFileAccess.idle(listOf(dir)) {
            val m = read(id)
            rawRequire(m.finalized || m.interrupted)
            rawRequire(m.conversion.state != "running")
            val target = CaptureFiles.child(dir, "display-name.txt")
            val temp = CaptureFiles.child(dir, "display-name.txt.tmp")
            FileOutputStream(temp).use { output ->
                output.write(normalized.toByteArray(Charsets.UTF_8))
                io.syncManifest(output)
            }
            io.move(temp, target)
            try { io.syncDirectory(dir) } finally { changed() }
        }
        normalized
    }

    fun purge(id: String) = rawIo {
        val dir = directory(id)
        CaptureFileAccess.idle(listOf(dir)) { CaptureFiles.deleteTree(dir); io.syncDirectory(root) }
        invalidatePageIndex(id)
        changed()
    }

    fun recoverAtStartup(): List<Pair<String, RawFailure?>> = ids().map { id ->
        val failure = try {
            val current = read(id)
            if (!current.finalized) recover(id)
            else rawIo {
                CaptureFileAccess.idle(listOf(directory(id))) {
                    var m = read(id)
                    if (m.conversion.state == "running") {
                        m = m.copy(conversion = m.conversion.copy(state = "failed"))
                        store(m)
                    }
                    cleanupOrphanDerivativesWhileIdle(m)
                }
            }
            null
        }
            catch (e: RawArchiveException) { e.reason }
            catch (_: IOException) { RawFailure.Io }
        id to failure
    }

    fun recover(id: String): CellularRawManifest = rawIo {
        CaptureFileAccess.idle(listOf(directory(id))) {
            val original = read(id)
            if (original.finalized) return@idle original
            // A failed writer may already have persisted the local stop cause. Recovering
            // the prefix does not turn quota or storage failure into a process death.
            val reason = original.stopReason.takeIf {
                original.interrupted && (it == "quota" || it == "storage_error")
            } ?: "process_death"
            var m = original.copy(interrupted = true, helperFinal = null, app = null, rawComplete = false.takeIf { original.rawComplete == false || original.missingRanges.rangeCount > 0 },
                cleanup = RawCleanup(), stopReason = reason, missingRanges = original.missingRanges.copy(tailKnown = false))
            store(m)
            val segments = mutableListOf<RawSegment>()
            val gaps = RawGapTracker()
            var lastTime = m.clock.boottimeStartNanos
            var damage = m.rawComplete == false
            for (s in original.rawSegments) {
                var file = asset(id, s.file)
                val closedName = s.file.removeSuffix(".partial")
                if (!file.exists() && s.state == "writing") file = asset(id, closedName)
                val scan = try {
                    rawRequire(file.isFile, RawFailure.Corrupt)
                    LacdArchive.scan(file, LacdHeader(m.uuid, s.segmentIndex, m.backend, m.clock), m.activeCodes,
                        gaps.lastId, lastTime, m.sourceIdsByCode) { gaps.record(it.recordId) }
                } catch (e: RawArchiveException) {
                    store(m.copy(rawComplete = false))
                    throw e
                }
                lastTime = scan.lastTime
                val changedClosed = s.state != "writing" && (s.lengthBytes != file.length() || s.lengthBytes != scan.validLength || s.recordCount != scan.recordCount || s.sha256 != LacdArchive.sha256(file))
                val lostCommitted = scan.validLength < s.committedLengthBytes || scan.recordCount < s.recordCount
                if (scan.issue != null || changedClosed || lostCommitted) {
                    damage = true
                    m = m.copy(rawComplete = false); store(m)
                }
                RandomAccessFile(file, "rw").use { f ->
                    if (f.length() != scan.validLength) f.setLength(scan.validLength)
                    io.sync(f)
                }
                if (file.name != closedName) {
                    rawRequire(!asset(id, closedName).exists(), RawFailure.Binding)
                    io.move(file, asset(id, closedName)); io.syncDirectory(directory(id)); file = asset(id, closedName)
                }
                segments += RawSegment(closedName, s.segmentIndex, scan.firstId, scan.lastId, scan.recordCount,
                    scan.validLength, scan.validLength, LacdArchive.sha256(file), if (s.state == "closed" && !changedClosed) "closed" else "recovered")
            }
            m = m.copy(rawSegments = segments, finalized = true, finalizedAtMillis = System.currentTimeMillis().coerceAtLeast(1),
                conversion = m.conversion.copy(inputRecordCount = segments.sumOf { it.recordCount }), missingRanges = gaps.snapshot())
            m = m.copy(rawComplete = m.completeness(damage))
            store(m)
            m
        }
    }

    fun forEachRecord(id: String, onRecord: (FullLogRecord) -> Unit) = rawIo {
        CaptureFileAccess.retain(directory(id)).use {
            scanRecords(read(id), onRecord = onRecord)
        }
    }

    internal fun scanRecords(
        m: CellularRawManifest, onDamage: () -> Unit = {}, cancelled: () -> Boolean = { false },
        onRecordOffset: ((CellularRawLocation) -> Unit)? = null, onRecord: (FullLogRecord) -> Unit
    ) {
        rawRequire(m.finalized && m.rawSegments.all { it.state != "writing" })
        var last = 0L; var time = m.clock.boottimeStartNanos
        for (s in m.rawSegments) {
            var consumerFailed = false
            try {
                val file = asset(m.captureId, s.file)
                rawRequire(file.isFile && file.length() == s.lengthBytes && LacdArchive.sha256(file, cancelled) == s.sha256, RawFailure.Corrupt)
                val scan = LacdArchive.scan(file, LacdHeader(m.uuid, s.segmentIndex, m.backend, m.clock), m.activeCodes,
                    last, time, m.sourceIdsByCode, cancelled = cancelled,
                    onRecordOffset = { _, offset -> onRecordOffset?.invoke(CellularRawLocation(s.file, offset, last, time)) },
                    onRecord = { record ->
                        try { onRecord(record) } catch (e: Exception) { consumerFailed = true; throw e }
                        last = record.recordId; time = record.receivedBoottimeNanos
                    })
                rawRequire(scan.issue == null && scan.recordCount == s.recordCount && scan.firstId == s.firstRecordId && scan.lastId == s.lastRecordId, RawFailure.Corrupt)
            } catch (e: RawArchiveException) {
                if (!consumerFailed && e.reason != RawFailure.Cancelled) onDamage()
                throw e
            }
        }
    }

    private fun archiveAssets(m: CellularRawManifest): List<File> = listOf(asset(m.captureId, "manifest.json")) +
        m.rawSegments.map { asset(m.captureId, it.file) } +
        m.decodedArtifacts.flatMap { artifact -> artifact.segments.map { asset(m.captureId, it.file) } } +
        listOfNotNull(m.conversionIndex?.let { asset(m.captureId, it.file) }) +
        m.structuredArtifacts.map { asset(m.captureId, it.file) }

    private fun archiveStamps(m: CellularRawManifest, cancelled: () -> Boolean): List<ArchiveStamp>? {
        val result = mutableListOf<ArchiveStamp>()
        for (file in archiveAssets(m)) {
            rawRequire(!cancelled(), RawFailure.Cancelled)
            try {
                val attributes = Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, NOFOLLOW_LINKS)
                if (!attributes.isRegularFile || !file.isFile) return null
                val fileKey = io.fileKey(file, attributes) ?: return null
                result += ArchiveStamp(fileKey, attributes.size(), attributes.lastModifiedTime(),
                    attributes.creationTime())
            } catch (_: IOException) { return null }
        }
        return result
    }

    private fun cacheKey(m: CellularRawManifest) = directory(m.captureId).canonicalPath

    private fun cachedPageIndex(m: CellularRawManifest, stamps: List<ArchiveStamp>?): ValidatedPageIndex? {
        val key = cacheKey(m)
        synchronized(pageIndexCacheLock) {
            val cached = pageIndexCache[key] ?: return null
            if (stamps != null && cached.manifest == m && cached.stamps == stamps) return cached
            pageIndexCacheBytes -= cached.estimatedBytes
            pageIndexCache.remove(key)
            return null
        }
    }

    private fun publishPageIndex(key: String, index: ValidatedPageIndex) {
        if (index.estimatedBytes > PAGE_INDEX_MAX_BYTES || index.stamps.isEmpty()) return
        synchronized(pageIndexCacheLock) {
            pageIndexCache.remove(key)?.let { pageIndexCacheBytes -= it.estimatedBytes }
            pageIndexCache[key] = index
            pageIndexCacheBytes += index.estimatedBytes
            val iterator = pageIndexCache.entries.iterator()
            while (pageIndexCacheBytes > PAGE_INDEX_CACHE_BYTES && iterator.hasNext()) {
                val old = iterator.next().value
                pageIndexCacheBytes -= old.estimatedBytes
                iterator.remove()
            }
        }
    }

    private fun validatedPageIndex(m: CellularRawManifest, cancelled: () -> Boolean): ValidatedPageIndex? {
        val before = archiveStamps(m, cancelled)
        cachedPageIndex(m, before)?.let { return it }
        pageIndexValidationCount++
        val key = cacheKey(m)
        for (artifact in m.decodedArtifacts) for (segment in artifact.segments) {
            val file = asset(m.captureId, segment.file)
            rawRequire(file.isFile && file.length() == segment.lengthBytes &&
                LacdArchive.sha256(file, cancelled) == segment.sha256, RawFailure.Corrupt)
        }
        val builder = PageIndexBuilder()
        if (m.conversionIndex == null) {
            var location: CellularRawLocation? = null
            scanRecords(m, cancelled = cancelled, onRecordOffset = { location = it }) { record ->
                rawRequire(!cancelled(), RawFailure.Cancelled)
                builder.add(record, checkNotNull(location), null)
            }
        } else {
            val structured = CellularStructuredBindings(this, m, cancelled = cancelled)
            try {
                var location: CellularRawLocation? = null
                withRecordIndex(m, structured::accept, cancelled,
                    onEntry = { record, _, indexOffset ->
                        builder.add(record, checkNotNull(location), indexOffset)
                    }) { next ->
                    scanRecords(m, cancelled = cancelled, onRecordOffset = { location = it }) { record ->
                        rawRequire(!cancelled(), RawFailure.Cancelled)
                        next(record, false) ?: throw RawArchiveException(RawFailure.Corrupt)
                    }
                    rawRequire(next(null, false) == null, RawFailure.Corrupt)
                }
                structured.finish()
            } finally { structured.close() }
        }
        rawRequire(!cancelled(), RawFailure.Cancelled)
        val after = archiveStamps(m, cancelled)
        rawRequire(read(m.captureId) == m && (before == null || after == before), RawFailure.Binding)
        rawRequire(!cancelled(), RawFailure.Cancelled)
        if (before == null || after == null) return null
        if (!builder.retaining) return null
        val index = ValidatedPageIndex(m, after, builder.checkpoints.toList(), builder.count, builder.estimatedBytes)
        publishPageIndex(key, index)
        return index
    }

    private fun checkpointFor(index: ValidatedPageIndex, id: Long): PageCheckpoint {
        var low = 0
        var high = index.checkpoints.size
        while (low < high) {
            val mid = (low + high) ushr 1
            if (index.checkpoints[mid].recordId <= id) low = mid + 1 else high = mid
        }
        return index.checkpoints[(low - 1).coerceAtLeast(0)]
    }

    private class IndexRowParser(
        m: CellularRawManifest,
        private val cancelled: () -> Boolean,
        private val onStructured: ((String, Long, Long, Int, String) -> Unit)? = null,
        private val onFrame: ((String, Long) -> Unit)? = null
    ) {
        private val v2 = m.conversionIndex!!.format == RAW_INDEX_V2
        private val frameLimits = m.decodedArtifacts.associate { it.id to it.segments.sumOf { segment -> segment.frameCount } }
        private val structuredLimits = m.structuredArtifacts.associate { it.file to it.entryCount }
        private val byCode = m.subscriptionSnapshot.associateBy { it.code }
        private val recordRanges = m.rawSegments.mapNotNull { it.firstRecordId?.let { first -> first..it.lastRecordId!! } }
        private val missingRanges = m.missingRanges.ranges

        private fun shape(value: org.json.JSONObject, keys: String) {
            rawRequire(value.keys().asSequence().toSet() == keys.split(' ').toSet(), RawFailure.Corrupt)
        }
        private fun string(value: org.json.JSONObject, key: String) = value.get(key) as? String
            ?: throw RawArchiveException(RawFailure.Corrupt)
        private fun number(value: org.json.JSONObject, key: String) = value.get(key) as? Long
            ?: throw RawArchiveException(RawFailure.Corrupt)
        private fun status(value: org.json.JSONObject): RawRecordStatus {
            val wire = string(value, "status")
            return RawRecordStatus.entries.singleOrNull { it.wire == wire && it.indexWire == wire }
                ?: throw RawArchiveException(RawFailure.Corrupt)
        }

        private fun frames(value: org.json.JSONArray, keep: Boolean): List<Long> {
            rawRequire(value.length() <= 256, RawFailure.Corrupt)
            val found = mutableListOf<Long>()
            for (i in 0 until value.length()) {
                rawRequire(!cancelled(), RawFailure.Cancelled)
                val link = value.getJSONObject(i)
                shape(link, "artifactId frame")
                val artifact = string(link, "artifactId")
                val frame = number(link, "frame")
                rawRequire(frame in 1..(frameLimits[artifact] ?: 0L), RawFailure.Corrupt)
                onFrame?.invoke(artifact, frame)
                if (keep) found += frame
            }
            return found
        }

        private fun checkRefs(refs: org.json.JSONArray, owner: Long) {
            rawRequire(refs.length() in 1..256, RawFailure.Corrupt)
            var previous = 0L
            var containsOwner = false
            for (i in 0 until refs.length()) {
                rawRequire(!cancelled(), RawFailure.Cancelled)
                val id = refs.get(i) as? Long ?: throw RawArchiveException(RawFailure.Corrupt)
                rawRequire(id > previous && recordRanges.any { id in it } &&
                    missingRanges.none { id in it[0]..it[1] }, RawFailure.Corrupt)
                previous = id
                containsOwner = containsOwner || id == owner
            }
            rawRequire(containsOwner, RawFailure.Corrupt)
        }

        fun parse(record: FullLogRecord, entry: org.json.JSONObject, keep: Boolean): IndexEntry {
            rawRequire(!cancelled(), RawFailure.Cancelled)
            val recordId = number(entry, "recordId")
            rawRequire(recordId == record.recordId, RawFailure.Corrupt)
            val wireStatus = string(entry, "status")
            val partial = v2 && wireStatus == "partially_parsed"
            var resultStatus = if (partial) RawRecordStatus.MalformedRecord else status(entry)
            val linkedFrames = mutableListOf<Long>()
            val contentStatuses = mutableListOf<Pair<String, RawRecordStatus>>()
            var indexedFrameCount = 0L
            var subrecordCount = 0L
            var pduCount = 0L
            var structured = false
            if (!v2) {
                shape(entry, "recordId status pdus")
                val pdus = entry.getJSONArray("pdus")
                rawRequire(pdus.length() in (if (resultStatus == RawRecordStatus.Converted) 1..256 else 0..0), RawFailure.Corrupt)
                for (p in 0 until pdus.length()) {
                    val pdu = pdus.getJSONObject(p)
                    shape(pdu, "pduId frames")
                    val pduFrames = pdu.getJSONArray("frames")
                    linkedFrames += frames(pduFrames, keep)
                    indexedFrameCount += pduFrames.length()
                    rawRequire(pduFrames.length() in 1..256, RawFailure.Corrupt)
                }
            } else {
                shape(entry, "recordId numericSourceId code status subrecords")
                val id = number(entry, "numericSourceId").also { rawRequire(it in 1..65535, RawFailure.Corrupt) }.toInt()
                val logCode = number(entry, "code").also { rawRequire(it in 1..65535, RawFailure.Corrupt) }.toInt()
                rawRequire(record.numericSourceId == id && record.code == logCode, RawFailure.Corrupt)
                val rawSize = record.callbackBytes.size.toLong()
                val subrecords = entry.getJSONArray("subrecords")
                rawRequire(subrecords.length() <= 256, RawFailure.Corrupt)
                subrecordCount = subrecords.length().toLong()
                val source = byCode.getValue(logCode)
                val subStatuses = mutableSetOf<RawRecordStatus>()
                for (i in 0 until subrecords.length()) {
                    rawRequire(!cancelled(), RawFailure.Cancelled)
                    val subrecord = subrecords.getJSONObject(i)
                    shape(subrecord, "subrecordIndex contentKind byteOffset declaredLength capturedLength directionBasis configurationGeneration reassemblyId recordRefs status pdus structuredRef")
                    val kind = string(subrecord, "contentKind")
                    rawRequire(number(subrecord, "subrecordIndex") == i.toLong() &&
                        (kind in source.contentKinds || kind == CellularRecordParser.RAW_ONLY) &&
                        string(subrecord, "directionBasis").matches(Regex("[a-z0-9_-]{1,32}")))
                    val offset = number(subrecord, "byteOffset")
                    val declared = number(subrecord, "declaredLength")
                    val captured = number(subrecord, "capturedLength")
                    rawRequire(offset in 0..rawSize && declared >= 0 && captured in 0..minOf(declared, rawSize - offset), RawFailure.Corrupt)
                    val generation = subrecord.get("configurationGeneration")
                    rawRequire(generation == org.json.JSONObject.NULL || generation is Long && generation >= 0)
                    val reassemblyId = subrecord.get("reassemblyId")
                    rawRequire(reassemblyId == org.json.JSONObject.NULL || reassemblyId is String &&
                        reassemblyId.matches(Regex("[A-Za-z0-9_.:-]{1,128}")))
                    val subStatus = status(subrecord)
                    subStatuses += subStatus
                    contentStatuses += kind to subStatus
                    checkRefs(subrecord.getJSONArray("recordRefs"), recordId)
                    if (!subrecord.isNull("structuredRef")) {
                        val structuredRef = subrecord.getJSONObject("structuredRef")
                        shape(structuredRef, "file row")
                        val name = string(structuredRef, "file")
                        val row = number(structuredRef, "row")
                        rawRequire(row in 1..(structuredLimits[name] ?: 0L), RawFailure.Corrupt)
                        onStructured?.invoke(name, row, recordId, i, kind)
                        structured = true
                    }
                    val pdus = subrecord.getJSONArray("pdus")
                    rawRequire(pdus.length() <= 256)
                    if (kind == CellularRecordParser.RAW_ONLY) rawRequire(subStatus != RawRecordStatus.Converted &&
                        pdus.length() == 0 && subrecord.isNull("structuredRef"), RawFailure.Corrupt)
                    pduCount += pdus.length()
                    for (p in 0 until pdus.length()) {
                        rawRequire(!cancelled(), RawFailure.Cancelled)
                        val pdu = pdus.getJSONObject(p)
                        shape(pdu, "pduId byteOffset declaredLength capturedLength completeness recordRefs frames")
                        rawRequire(string(pdu, "pduId") == "$recordId:$i:$p", RawFailure.Corrupt)
                        val pduOffset = number(pdu, "byteOffset")
                        val pduDeclared = number(pdu, "declaredLength")
                        val pduCaptured = number(pdu, "capturedLength")
                        rawRequire(pduOffset in offset..(offset + captured) && pduDeclared >= 0 &&
                            pduCaptured in 0..minOf(pduDeclared, offset + captured - pduOffset) &&
                            string(pdu, "completeness") in setOf("complete", "partial", "header_only", "protected", "unknown"), RawFailure.Corrupt)
                        checkRefs(pdu.getJSONArray("recordRefs"), recordId)
                        val frameLinks = pdu.getJSONArray("frames")
                        linkedFrames += frames(frameLinks, keep)
                        rawRequire(frameLinks.length() <= 256)
                        indexedFrameCount += frameLinks.length()
                    }
                }
                val mixed = RawRecordStatus.Converted in subStatuses && subStatuses.size > 1
                rawRequire(partial == mixed && (resultStatus != RawRecordStatus.Converted ||
                    subStatuses == setOf(RawRecordStatus.Converted)), RawFailure.Corrupt)
                if (partial) resultStatus = subStatuses.first { it != RawRecordStatus.Converted }
                else if (resultStatus == RawRecordStatus.UnsupportedVersion &&
                    contentStatuses.singleOrNull() == (CellularRecordParser.RAW_ONLY to RawRecordStatus.UnsupportedVersion) &&
                    source.parserId !in CellularUpperPdu.adapters) {
                    resultStatus = RawRecordStatus.NoParser
                    contentStatuses[0] = CellularRecordParser.RAW_ONLY to resultStatus
                }
            }
            return IndexEntry(recordId, resultStatus, linkedFrames, if (partial) wireStatus else resultStatus.wire,
                contentStatuses, indexedFrameCount,
                subrecordCount, pduCount, if (structured) 1 else 0)
        }
    }

    private fun scanFromCheckpoint(
        m: CellularRawManifest, checkpoint: PageCheckpoint, cancelled: () -> Boolean,
        stopAfter: (Int, Long) -> Boolean,
        onRecord: (FullLogRecord, IndexEntry?) -> Unit
    ): Int {
        val ref = m.conversionIndex
        val indexReader = ref?.let {
            val file = asset(m.captureId, it.file)
            rawRequire(file.isFile && file.length() == it.lengthBytes, RawFailure.Corrupt)
            val stream = file.inputStream()
            stream.channel.position(checkNotNull(checkpoint.indexOffset))
            InputStreamReader(stream, Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)).buffered()
        }
        val lines = indexReader?.let { BoundedCellularLines(it, if (ref.format == RAW_INDEX_V2) CELLULAR_INDEX_V2_MAX_ROW else 65536) }
        val rowParser = ref?.let { IndexRowParser(m, cancelled) }
        try {
            var scanned = 0
            var previousId = checkpoint.location.previousId
            var previousTime = checkpoint.location.previousTime
            val firstSegment = m.rawSegments.indexOfFirst { it.file == checkpoint.location.segment }
            rawRequire(firstSegment >= 0, RawFailure.Binding)
            var stopped = false
            for (segmentIndex in firstSegment until m.rawSegments.size) {
                val segment = m.rawSegments[segmentIndex]
                val file = asset(m.captureId, segment.file)
                rawRequire(file.isFile && file.length() == segment.lengthBytes, RawFailure.Corrupt)
                val startOffset = if (segmentIndex == firstSegment) checkpoint.location.offset else LacdArchive.HEADER.toLong()
                val scan = LacdArchive.scan(file, LacdHeader(m.uuid, segment.segmentIndex, m.backend, m.clock), m.activeCodes,
                    previousId, previousTime, m.sourceIdsByCode, startOffset = startOffset, cancelled = cancelled,
                    stop = { stopped }, onRecord = { record ->
                        rawRequire(!cancelled(), RawFailure.Cancelled)
                        val entry = if (lines == null) null else {
                            val text = try { lines.next() } catch (_: java.nio.charset.CharacterCodingException) {
                                throw RawArchiveException(RawFailure.Corrupt)
                            } ?: throw RawArchiveException(RawFailure.Corrupt)
                            val row = StrictRawJson(text).read() as? org.json.JSONObject
                                ?: throw RawArchiveException(RawFailure.Corrupt)
                            checkNotNull(rowParser).parse(record, row, true)
                        }
                        scanned++
                        onRecord(record, entry)
                        stopped = stopAfter(scanned, record.recordId)
                    })
                rawRequire(scan.issue == null && (stopped || scan.validLength == file.length()), RawFailure.Corrupt)
                previousId = scan.lastId ?: previousId
                previousTime = scan.lastTime
                if (stopped) break
            }
            return scanned
        } finally { indexReader?.close() }
    }

    private fun pageFromIndex(m: CellularRawManifest, index: ValidatedPageIndex, afterId: Long, limit: Int,
                              cancelled: () -> Boolean): PageRead {
        if (index.checkpoints.isEmpty()) return PageRead(emptyList(), emptyMap())
        val checkpoint = checkpointFor(index, afterId)
        val records = mutableListOf<FullLogRecord>()
        val statuses = mutableMapOf<Long, Pair<RawRecordStatus, List<Long>>>()
        val partial = mutableSetOf<Long>()
        scanFromCheckpoint(m, checkpoint, cancelled, { _, _ -> records.size >= limit }) { record, entry ->
            if (record.recordId > afterId) {
                records += record
                if (entry != null) {
                    statuses[record.recordId] = entry.status to entry.frames
                    if (entry.wireStatus == "partially_parsed") partial += record.recordId
                }
            }
        }
        return PageRead(records, statuses, partial)
    }

    private fun statusesFromIndex(m: CellularRawManifest, index: ValidatedPageIndex, recordIds: Set<Long>,
                                  cancelled: () -> Boolean): Map<Long, Pair<RawRecordStatus, List<Long>>> {
        if (recordIds.isEmpty()) return emptyMap()
        if (index.checkpoints.isEmpty()) throw RawArchiveException(RawFailure.Corrupt)
        val checkpoints = index.checkpoints.associateBy { it.ordinal }
        val groups = recordIds.groupBy { checkpointFor(index, it).ordinal }
        val result = mutableMapOf<Long, Pair<RawRecordStatus, List<Long>>>()
        for ((ordinal, ids) in groups) {
            val checkpoint = checkpoints.getValue(ordinal)
            val nextOrdinal = index.checkpoints.firstOrNull { it.ordinal > ordinal }?.ordinal ?: index.recordCount
            val count = nextOrdinal - ordinal
            scanFromCheckpoint(m, checkpoint, cancelled,
                { scanned, _ -> scanned >= count || ids.all { it in result } }) { record, entry ->
                if (record.recordId in ids) {
                    val found = entry ?: throw RawArchiveException(RawFailure.Corrupt)
                    result[record.recordId] = found.status to found.frames
                }
            }
        }
        rawRequire(result.keys == recordIds, RawFailure.Corrupt)
        return result
    }

    fun pageWithStatuses(id: String, afterId: Long = 0, limit: Int = 50,
                         cancelled: () -> Boolean = { false }): CellularRawPageData = rawIo {
        rawRequire(afterId >= 0 && limit in 1..100)
        rawRequire(!cancelled(), RawFailure.Cancelled)
        CaptureFileAccess.retain(directory(id)).use {
            val manifest = read(id)
            val index = validatedPageIndex(manifest, cancelled)
            val page = if (index == null) {
                val records = legacyPage(manifest, afterId, limit, cancelled)
                val partial = mutableSetOf<Long>()
                val statuses = legacyStatuses(manifest, records.map { it.recordId }.toSet(), cancelled, partial)
                PageRead(records, statuses, partial)
            } else pageFromIndex(manifest, index, afterId, limit, cancelled)
            if (index != null && index.stamps.isNotEmpty())
                rawRequire(archiveStamps(manifest, cancelled) == index.stamps && read(id) == manifest, RawFailure.Binding)
            CellularRawPageData(manifest, displayName(manifest), page.records, page.statuses, page.partialRecordIds)
        }
    }

    fun page(id: String, afterId: Long = 0, limit: Int = 50, cancelled: () -> Boolean = { false }): List<FullLogRecord> =
        pageWithStatuses(id, afterId, limit, cancelled).records

    private fun legacyPage(m: CellularRawManifest, afterId: Long, limit: Int, cancelled: () -> Boolean): List<FullLogRecord> {
        val result = mutableListOf<FullLogRecord>()
        scanRecords(m, cancelled = cancelled) { record -> if (record.recordId > afterId && result.size < limit) result += record }
        return result
    }

    private fun legacyStatuses(m: CellularRawManifest, recordIds: Set<Long>, cancelled: () -> Boolean,
                               partial: MutableSet<Long>? = null): Map<Long, Pair<RawRecordStatus, List<Long>>> {
        if (m.conversionIndex == null) return emptyMap()
        return withRecordIndex(m, cancelled = cancelled) { next ->
            val result = mutableMapOf<Long, Pair<RawRecordStatus, List<Long>>>()
            scanRecords(m, cancelled = cancelled) { record ->
                rawRequire(!cancelled(), RawFailure.Cancelled)
                val entry = next(record, record.recordId in recordIds) ?: throw RawArchiveException(RawFailure.Corrupt)
                if (record.recordId in recordIds) {
                    result[record.recordId] = entry.status to entry.frames
                    if (entry.wireStatus == "partially_parsed") partial?.add(record.recordId)
                }
            }
            rawRequire(next(null, false) == null && result.keys == recordIds, RawFailure.Corrupt)
            result
        }
    }

    fun recordStatuses(id: String, recordIds: Set<Long>, cancelled: () -> Boolean = { false }): Map<Long, Pair<RawRecordStatus, List<Long>>> = rawIo {
        rawRequire(recordIds.size <= 100)
        rawRequire(!cancelled(), RawFailure.Cancelled)
        CaptureFileAccess.retain(directory(id)).use {
            val m = read(id)
            if (m.conversionIndex == null) return@use emptyMap()
            val index = validatedPageIndex(m, cancelled)
            val result = if (index == null) legacyStatuses(m, recordIds, cancelled)
                else statusesFromIndex(m, index, recordIds, cancelled)
            if (index != null && index.stamps.isNotEmpty())
                rawRequire(archiveStamps(m, cancelled) == index.stamps && read(id) == m, RawFailure.Binding)
            result
        }
    }

    fun readable(id: String, cancelled: () -> Boolean = { false }): File = rawIo {
        CaptureFileAccess.idle(listOf(directory(id))) {
            val m = read(id)
            rawRequire(m.finalized && m.conversionComplete && m.decodedArtifacts.size == 1)
            val artifact = m.decodedArtifacts.single()
            val refs = artifact.segments.map { s ->
                val file = asset(id, s.file)
                rawRequire(file.length() == s.lengthBytes && LacdArchive.sha256(file) == s.sha256, RawFailure.Corrupt)
                file.inputStream().use { input ->
                    val bytes = ByteArray(24)
                    rawRequire(input.read(bytes) == bytes.size, RawFailure.Corrupt)
                    val header = PcapGlobalHeader.parse(bytes)
                    rawRequire(header.linkType == artifact.linkType.toLong() && header.snaplen == artifact.snaplen.toLong(), RawFailure.Corrupt)
                }
                com.example.layanalyzer.model.CaptureSegmentRef(s.file, s.firstGlobalFrame, s.frameCount,
                    s.lengthBytes, s.sha256, true)
            }
            checkBudget(id, 24 + refs.sumOf { it.lengthBytes - 24 })
            val target = asset(id, readableCacheName(artifact))
            val source = try {
                CaptureSegmentAssembler().merge(CaptureArtifactRepository(root), id, refs, target, isCancelled = cancelled)
            } finally { changed() }
            if (source is CaptureAnalysisSource.Cancelled) throw RawArchiveException(RawFailure.Cancelled)
            rawRequire(source is CaptureAnalysisSource.Merged && source.captureIsComplete &&
                source.totalFrames == m.conversion.frameCount, RawFailure.Corrupt)
            // Also recover caches left by older app versions or a failed post-commit cleanup.
            // A failed/cancelled merge never reaches cleanup and preserves existing results.
            runCatching { cleanupOrphanDerivativesWhileIdle(m) }
            target
        }
    }

    /** On-demand projection; never rewrites a manifest or exposes callback bytes. */
    fun coverage(id: String, cancelled: () -> Boolean = { false }): CellularArchiveCoverage = rawIo {
        CaptureFileAccess.retain(directory(id)).use {
            val m = read(id)
            rawRequire(m.finalized)
            val archived = mutableMapOf<Int, Long>()
            val byStatus = mutableMapOf<Int, MutableMap<RawRecordStatus, Long>>()
            val byWireStatus = mutableMapOf<Int, MutableMap<String, Long>>()
            val byConvertedRecord = mutableMapOf<Int, Long>()
            val byFrame = mutableMapOf<Int, Long>()
            val byContent = mutableMapOf<Int, MutableMap<String, MutableMap<RawRecordStatus, Long>>>()
            fun scan(next: ((FullLogRecord?, Boolean) -> IndexEntry?)?) {
                scanRecords(m, cancelled = cancelled) { record ->
                    rawRequire(!cancelled(), RawFailure.Cancelled)
                    archived.merge(record.code, 1L, Long::plus)
                    if (next != null) {
                        val entry = next(record, false) ?: throw RawArchiveException(RawFailure.Corrupt)
                        byStatus.getOrPut(record.code) { mutableMapOf() }.merge(entry.status, 1L, Long::plus)
                        byWireStatus.getOrPut(record.code) { mutableMapOf() }.merge(entry.wireStatus, 1L, Long::plus)
                        if (entry.wireStatus == "converted") byConvertedRecord.merge(record.code, 1L, Long::plus)
                        byFrame.merge(record.code, entry.frameCount, Long::plus)
                        entry.contentStatuses.forEach { (kind, status) ->
                            byContent.getOrPut(record.code) { mutableMapOf() }.getOrPut(kind) { mutableMapOf() }
                                .merge(status, 1L, Long::plus)
                        }
                    }
                }
                rawRequire(next?.invoke(null, false) == null, RawFailure.Corrupt)
            }
            rawRequire(!cancelled(), RawFailure.Cancelled)
            if (m.conversionIndex == null) scan(null)
            else withRecordIndex(m, cancelled = cancelled) { next -> scan(next) }
            val subscriptions = m.sourceResults.orEmpty().associateBy { it.numericSourceId }
            val counters = m.helperFinal?.byCode.orEmpty().associateBy { it.code }
            val sources = m.subscriptionSnapshot.map { source ->
                RawSourceCoverage(source, subscriptions[source.numericSourceId], counters[source.code]?.targetReceived,
                    archived[source.code] ?: 0, byWireStatus[source.code].orEmpty().takeIf { m.conversionIndex != null },
                    byContent[source.code].orEmpty().takeIf { m.conversionIndex?.format == RAW_INDEX_V2 },
                    if (m.conversionIndex != null) byConvertedRecord[source.code] ?: 0L else null,
                    if (m.conversionIndex != null) byFrame[source.code] ?: 0L else null)
            }
            CellularArchiveCoverage(m.backend, cellularCoverageRows(m.selectedItems, m.subscriptionResults, m.helperFinal,
                archived, byStatus.takeIf { m.conversionIndex != null }), m.conversion.state, m.conversion.parserVersion,
                m.decodedArtifacts.singleOrNull()?.linkType, sources, m.schemaVersion, m.archived, m.undecodedRecords)
        }
    }

    private data class IndexEntry(
        val recordId: Long, val status: RawRecordStatus, val frames: List<Long>, val wireStatus: String,
        val contentStatuses: List<Pair<String, RawRecordStatus>>, val frameCount: Long,
        val subrecordCount: Long, val pduCount: Long, val structuredRecordCount: Long
    )

    private fun <T> withRecordIndex(
        m: CellularRawManifest,
        onStructured: ((String, Long, Long, Int, String) -> Unit)? = null,
        cancelled: () -> Boolean = { false },
        onEntry: ((FullLogRecord, IndexEntry, Long) -> Unit)? = null,
        consume: ((FullLogRecord?, Boolean) -> IndexEntry?) -> T
    ): T {
        val ref = requireNotNull(m.conversionIndex)
        val v2 = ref.format == RAW_INDEX_V2
        val file = asset(m.captureId, ref.file)
        rawRequire(file.length() == ref.lengthBytes && LacdArchive.sha256(file, cancelled) == ref.sha256, RawFailure.Corrupt)
        val frameLimits = m.decodedArtifacts.associate { artifact -> artifact.id to artifact.segments.sumOf { it.frameCount } }
        val framePositions = mutableMapOf<String, Long>()
        for (artifact in m.structuredArtifacts) {
            val data = asset(m.captureId, artifact.file)
            rawRequire(data.isFile && data.length() == artifact.lengthBytes && LacdArchive.sha256(data, cancelled) == artifact.sha256, RawFailure.Corrupt)
        }
        val reader = InputStreamReader(file.inputStream(), Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)).buffered()
        return reader.use { input ->
            val lines = BoundedCellularLines(input, if (v2) CELLULAR_INDEX_V2_MAX_ROW else 65536)
            var indexByteOffset = 0L
            var currentIndexRowOffset = 0L
            fun row(): org.json.JSONObject? {
                rawRequire(!cancelled(), RawFailure.Cancelled)
                val text = try { lines.next() } catch (_: java.nio.charset.CharacterCodingException) {
                    throw RawArchiveException(RawFailure.Corrupt)
                } ?: return null
                currentIndexRowOffset = indexByteOffset
                indexByteOffset = Math.addExact(indexByteOffset, text.toByteArray(Charsets.UTF_8).size.toLong() + 1)
                return StrictRawJson(text).read() as? org.json.JSONObject ?: throw RawArchiveException(RawFailure.Corrupt)
            }
            fun shape(value: org.json.JSONObject, keys: String) {
                rawRequire(value.keys().asSequence().toSet() == keys.split(' ').toSet(), RawFailure.Corrupt)
            }
            fun string(value: org.json.JSONObject, key: String): String = value.get(key) as? String
                ?: throw RawArchiveException(RawFailure.Corrupt)
            fun number(value: org.json.JSONObject, key: String): Long = value.get(key) as? Long
                ?: throw RawArchiveException(RawFailure.Corrupt)
            val header = row() ?: throw RawArchiveException(RawFailure.Corrupt)
            if (!v2) {
                shape(header, "schemaVersion captureId parserVersion inputRecordCount")
                rawRequire(header.get("schemaVersion") == 1L && string(header, "captureId") == m.captureId &&
                    string(header, "parserVersion") == m.conversion.parserVersion && number(header, "inputRecordCount") == m.archived,
                    RawFailure.Corrupt)
            } else {
                shape(header, "schemaVersion captureId parserVersion inputRecordCount subrecordCount pduCount structuredRecordCount frameCount")
                rawRequire(m.schemaVersion == 4 && header.get("schemaVersion") == 2L && string(header, "captureId") == m.captureId &&
                    string(header, "parserVersion") == m.conversion.parserVersion && number(header, "inputRecordCount") == m.archived &&
                    number(header, "subrecordCount") == m.conversion.subrecordCount &&
                    number(header, "pduCount") == m.conversion.pduCount &&
                    number(header, "structuredRecordCount") == m.conversion.structuredRecordCount &&
                    number(header, "frameCount") == m.conversion.frameCount, RawFailure.Corrupt)
            }
            var last = 0L
            var count = 0L
            var converted = 0L
            var subrecordCount = 0L
            var pduCount = 0L
            var structuredRecordCount = 0L
            var frameCount = 0L
            val validateLinks = onStructured != null
            val rowParser = IndexRowParser(m, cancelled, onStructured,
                if (!validateLinks) null else { artifact, frame ->
                    rawRequire(frame == (framePositions[artifact] ?: 0) + 1, RawFailure.Binding)
                    framePositions[artifact] = frame
                })
            fun next(record: FullLogRecord?, keep: Boolean): IndexEntry? {
                rawRequire(!cancelled(), RawFailure.Cancelled)
                val entry = row() ?: return null
                val indexRowOffset = currentIndexRowOffset
                val recordId = number(entry, "recordId")
                rawRequire(recordId == record?.recordId && recordId > last && ++count <= m.conversion.processedRecords, RawFailure.Corrupt)
                last = recordId
                val parsed = rowParser.parse(checkNotNull(record), entry, keep)
                if (parsed.status == RawRecordStatus.Converted) converted++
                subrecordCount += parsed.subrecordCount
                pduCount += parsed.pduCount
                structuredRecordCount += parsed.structuredRecordCount
                frameCount += parsed.frameCount
                onEntry?.invoke(record, parsed, indexRowOffset)
                return parsed
            }
            val result = consume(::next)
            if (onStructured != null) rawRequire(framePositions == frameLimits, RawFailure.Binding)
            rawRequire(count == m.conversion.processedRecords && converted == m.conversion.convertedRecords, RawFailure.Corrupt)
            if (v2) rawRequire(subrecordCount == m.conversion.subrecordCount && pduCount == m.conversion.pduCount &&
                structuredRecordCount == m.conversion.structuredRecordCount && frameCount == m.conversion.frameCount, RawFailure.Corrupt)
            result
        }
    }

    private fun invalidatePageIndex(id: String) {
        val key = runCatching { directory(id).canonicalPath }.getOrNull() ?: return
        synchronized(pageIndexCacheLock) {
            pageIndexCache.remove(key)?.let { pageIndexCacheBytes -= it.estimatedBytes }
        }
    }

    companion object {
        private const val PAGE_CHECKPOINT_INTERVAL = 50
        private const val PAGE_INDEX_MAX_BYTES = 32L * 1024 * 1024
        private const val PAGE_INDEX_CACHE_BYTES = 64L * 1024 * 1024
        private val pageIndexCacheLock = Any()
        private val pageIndexCache = LinkedHashMap<String, ValidatedPageIndex>(8, 0.75f, true)
        private var pageIndexCacheBytes = 0L
        // Only this exact final cache name is produced by readable(); unknown suffixes stay.
        private val readableCacheFileName = Regex("readable-decoded-[0-9]{4}\\.pcap")
        private val derivativeFileName = Regex(
            "(?:decoded-[0-9]{4}-[0-9]{4}\\.pcap|record-frame-index-[0-9]{4}\\.jsonl|structured-[0-9]{4}\\.jsonl(?:\\.gz)?)(?:\\.partial)?"
        )

        fun captureIdForFile(file: File): String? {
            val parent = file.absoluteFile.parentFile ?: return null
            return parent.name.takeIf { RAW_CAPTURE_ID.matches(it) && parent.parentFile?.name == "cellular-sessions" }
        }
        private val changes = MutableStateFlow(0L)
        val revision = changes.asStateFlow()
        internal fun changed() { synchronized(changes) { changes.value++ } }
    }
}

private val cellularCaptureNameFormat = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT)
internal fun cellularCaptureStartName(wallStartMillis: Long): String =
    cellularCaptureNameFormat.withZone(ZoneId.systemDefault()).format(Instant.ofEpochMilli(wallStartMillis))

internal inline fun <T> rawIo(block: () -> T): T = try { block() }
    catch (e: RawArchiveException) { throw e }
    catch (e: com.example.layanalyzer.capture.tls.TlsAssetException) {
        throw RawArchiveException(if (e.code == com.example.layanalyzer.capture.tls.TlsAssetErrorCode.IN_USE) RawFailure.InUse else RawFailure.Io)
    }
    catch (_: Exception) { throw RawArchiveException(RawFailure.Io) }

/** Line-oriented archives require a terminator and a hard cap even for untrusted input. */
internal class BoundedCellularLines(private val input: java.io.Reader, private val limit: Int) {
    private val buffer = CharArray(8192)
    private var cursor = 0
    private var end = 0

    fun next(): String? {
        var pending: StringBuilder? = null
        while (true) {
            if (cursor == end) {
                end = input.read(buffer)
                cursor = 0
                if (end < 0) {
                    end = 0
                    rawRequire(pending == null, RawFailure.Corrupt)
                    return null
                }
            }
            val first = cursor
            while (cursor < end && buffer[cursor] != '\n') cursor++
            val length = cursor - first
            rawRequire(length + (pending?.length ?: 0) <= limit, RawFailure.Corrupt)
            if (cursor < end) {
                cursor++
                return pending?.append(buffer, first, length)?.toString() ?: String(buffer, first, length)
            }
            pending = (pending ?: StringBuilder(length)).append(buffer, first, length)
        }
    }
}
