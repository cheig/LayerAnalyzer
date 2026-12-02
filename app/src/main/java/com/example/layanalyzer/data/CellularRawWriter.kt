package com.example.layanalyzer.data

import com.example.layanalyzer.capture.cellular.*
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal class CellularRawWriter internal constructor(
    private val repository: CellularRawRepository,
    initial: CellularRawManifest,
    private val lease: AutoCloseable,
    private val segmentLimit: Long = CellularRawLimits.SEGMENT
) : AutoCloseable {
    var manifest = initial; private set
    private var file: RandomAccessFile? = null
    private var current: RawSegment? = null
    private var segmentDigest: MessageDigest? = null
    private var lastTime = initial.clock.boottimeStartNanos
    private val gaps = RawGapTracker()
    private var appended = 0L
    private var checkpointCount = 0L
    private val sourceIdsByCode = initial.sourceIdsByCode
    private var activeCodes = initial.activeCodes
    private var closed = false
    private var failure: RawFailure? = null
    private val timer = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "cellular-raw-checkpoint").apply { isDaemon = true } }

    init {
        rawRequire(segmentLimit in 104..CellularRawLimits.SEGMENT)
        timer.scheduleAtFixedRate({ synchronized(this) {
            if (!closed && failure == null) try { checkpoint() } catch (e: RawArchiveException) { failure = e.reason }
        } }, 1, 1, TimeUnit.SECONDS)
    }

    val stopReason: FullStopReason? @Synchronized get() = failure?.let { if (it == RawFailure.Quota) FullStopReason.Quota else FullStopReason.StorageError }

    @Synchronized fun capability(value: FullCapability) = rawIo {
        rawRequire(!closed && manifest.schemaVersion == 3 && manifest.subscriptionResults == null && appended == 0L)
        val next = manifest.copy(subscriptionResults = value.subscriptions.toList())
        repository.store(next); manifest = next; activeCodes = next.activeCodes
    }

    @Synchronized fun capability(value: CellularV5Capability) = rawIo {
        rawRequire(!closed && manifest.schemaVersion == 4 && manifest.sourceResults == null && appended == 0L)
        rawRequire(value.subscriptions.size == manifest.subscriptionSnapshot.size)
        val results = value.subscriptions.zip(manifest.subscriptionSnapshot).map { (result, source) ->
            rawRequire(result.numericSourceId == source.numericSourceId && result.code == source.code)
            RawSourceSubscriptionResult(result.numericSourceId, source.subscriptionId, result.code, result.status, result.result)
        }
        val next = manifest.copy(sourceResults = results,
            subscriptionResults = results.map { FullSubscription(it.code, it.status, it.result) })
        repository.store(next); manifest = next; activeCodes = next.activeCodes
    }

    @Synchronized fun append(record: CellularV5LogRecord) {
        rawRequire(manifest.schemaVersion == 4)
        append(FullLogRecord(record.recordId, record.receivedBoottimeNanos, record.code, record.flags,
            record.backend, record.radioSource, record.callbackBytes, record.numericSourceId))
    }

    @Synchronized fun append(record: FullLogRecord) {
        rawRequire(!closed)
        failure?.let { throw RawArchiveException(it) }
        try {
            rawIo {
                rawRequire(record.numericSourceId == sourceIdsByCode[record.code] &&
                    (manifest.schemaVersion == 4 || record.source == 0))
                rawRequire(record.backend == manifest.backend &&
                    record.recordId > gaps.lastId && record.receivedBoottimeNanos >= lastTime)
                LacdArchive.validateMembership(record, activeCodes)
                val bytes = LacdArchive.record(record)
                rawRequire(bytes.size + 64 <= segmentLimit, RawFailure.Quota)
                if (current != null && current!!.lengthBytes + bytes.size > segmentLimit) seal()
                if (file == null) openSegment()
                file!!.write(bytes)
                segmentDigest!!.update(bytes)
                val s = current!!
                current = s.copy(firstRecordId = s.firstRecordId ?: record.recordId, lastRecordId = record.recordId,
                    recordCount = s.recordCount + 1, lengthBytes = s.lengthBytes + bytes.size)
                gaps.record(record.recordId); lastTime = record.receivedBoottimeNanos; appended++
                if (appended == 1L || appended - checkpointCount >= 256) checkpoint()
            }
        } catch (e: RawArchiveException) { failure = e.reason; throw e }
    }

    private fun openSegment() {
        val index = manifest.rawSegments.size + 1
        rawRequire(index <= CellularRawLimits.REFERENCES, RawFailure.Quota)
        repository.checkBudget(manifest.captureId, segmentLimit)
        val name = "raw-${index.toString().padStart(4, '0')}.lacd.partial"
        val target = repository.asset(manifest.captureId, name)
        rawRequire(target.createNewFile(), RawFailure.Binding)
        val output = RandomAccessFile(target, "rw")
        file = output
        val header = LacdArchive.header(LacdHeader(manifest.uuid, index, manifest.backend, manifest.clock))
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(header)
        output.write(header)
        repository.io.sync(output)
        segmentDigest = digest
        val segment = RawSegment(name, index, null, null, 0, 64, 64, null, "writing")
        val next = manifest.copy(rawSegments = manifest.rawSegments + segment)
        repository.store(next); manifest = next; current = segment
    }

    @Synchronized fun checkpoint() = rawIo {
        rawRequire(!closed)
        failure?.let { throw RawArchiveException(it) }
        val s = current ?: return@rawIo
        if (appended == checkpointCount) return@rawIo
        repository.io.sync(file!!)
        val committed = s.copy(committedLengthBytes = s.lengthBytes)
        val next = manifest.copy(rawSegments = manifest.rawSegments.dropLast(1) + committed,
            app = RawAppCounters(appended, appended, 0, 0),
            conversion = RawConversion(inputRecordCount = appended), missingRanges = gaps.snapshot(),
            rawComplete = false.takeIf { gaps.snapshot().rangeCount > 0 })
        repository.store(next)
        manifest = next; current = committed; checkpointCount = appended
    }

    private fun seal() {
        if (file == null) return
        val syncedInCheckpoint = appended > checkpointCount
        if (syncedInCheckpoint) checkpoint()
        val s = current!!
        val output = file!!
        if (!syncedInCheckpoint) repository.io.sync(output)
        repository.io.close(output); file = null
        val segmentHash = segmentDigest!!.digest().joinToString("") { "%02x".format(it) }
        segmentDigest = null
        val target = repository.asset(manifest.captureId, s.file.removeSuffix(".partial"))
        rawRequire(!target.exists(), RawFailure.Binding)
        repository.io.move(repository.asset(manifest.captureId, s.file), target)
        repository.io.syncDirectory(repository.directory(manifest.captureId))
        val closedSegment = s.copy(file = target.name, state = "closed", sha256 = segmentHash)
        val next = manifest.copy(rawSegments = manifest.rawSegments.dropLast(1) + closedSegment)
        repository.store(next); manifest = next; current = null
    }

    @Synchronized fun finish(result: CellularFullResult): CellularRawManifest {
        rawRequire(!closed)
        try {
            return rawIo {
                if (failure != null) throw RawArchiveException(failure!!)
                seal()
                val trustedEnd = result.end.takeIf { result.transportComplete && result.helperExited }
                val helper = result.helperFinal.takeIf { trustedEnd?.countersValid == true }
                val received = result.received
                rawRequire(received >= appended && result.deliveryFailed <= received - appended)
                val cleanup = trustedEnd?.let { RawCleanup(it.unsubscribe, it.release, it.deinit, result.helperExited) }
                    ?: RawCleanup(helperExited = result.helperExited)
                val reason = trustedEnd?.let { RAW_STOP_REASONS[it.reason.ordinal] } ?: "transport_lost"
                var next = manifest.copy(finalized = true, finalizedAtMillis = System.currentTimeMillis().coerceAtLeast(1),
                    interrupted = result.unsafe || helper == null || reason !in setOf("user_stop", "time_limit"),
                    helperFinal = helper, app = RawAppCounters(received, appended, result.deliveryFailed, received - appended - result.deliveryFailed),
                    cleanup = cleanup, stopReason = reason, missingRanges = gaps.snapshot(helper?.lastAssignedRecordId))
                next = next.copy(rawComplete = next.completeness())
                repository.store(next); manifest = next
                next
            }
        } catch (e: RawArchiveException) {
            failure = e.reason
            val next = manifest.copy(interrupted = true, rawComplete = false, stopReason = if (e.reason == RawFailure.Quota) "quota" else "storage_error",
                app = RawAppCounters(result.received, manifest.archived,
                    minOf(result.deliveryFailed, result.received - manifest.archived),
                    result.received - manifest.archived - minOf(result.deliveryFailed, result.received - manifest.archived)))
            runCatching { repository.store(next); manifest = next }
            throw e
        } finally { close() }
    }

    @Synchronized fun finishV5(
        received: Long, deliveryFailed: Long, counters: CellularV5Counters?, end: CellularV5End?,
        transportComplete: Boolean, helperExited: Boolean
    ): CellularRawManifest {
        rawRequire(manifest.schemaVersion == 4)
        val sources = manifest.sourceResults.orEmpty()
        val trusted = transportComplete && helperExited && end?.countersValid == true
        val normalized = counters?.takeIf { trusted }?.let { value ->
            rawRequire(value.bySource.map { it.numericSourceId } == sources.map { it.numericSourceId } &&
                value.lastAssignedRecordId == end!!.lastAssignedRecordId && value.lastEmittedRecordId == end.lastEmittedRecordId)
            FullCounters(value.callbacks, value.unassignable, value.excluded, value.lastAssignedRecordId, value.lastEmittedRecordId,
                value.queuePeakRecords, value.queuePeakBytes, value.bySource.zip(sources).map { (row, source) ->
                    FullCodeCounters(source.code, row.targetReceived, row.oversize, row.contentionDropped, row.queueRecordDropped,
                        row.queueByteDropped, row.enqueued, row.emitted, row.writeFailed, row.cancelledQueued)
                })
        }
        val normalizedEnd = end?.let {
            rawRequire(it.reason in 1..FullEndReason.entries.size && listOf(it.unsubscribe, it.release, it.deinit).all { n -> n in 0..3 })
            FullEnd(FullEndReason.entries[it.reason - 1], FullCleanup.entries[it.unsubscribe], FullCleanup.entries[it.release],
                FullCleanup.entries[it.deinit], it.countersValid, it.lastAssignedRecordId, it.lastEmittedRecordId)
        }
        return finish(CellularFullResult(received, deliveryFailed, null, normalized, normalizedEnd, transportComplete, helperExited))
    }

    @Synchronized override fun close() {
        if (closed) return
        closed = true; timer.shutdownNow()
        segmentDigest = null
        rawIo { try { file?.close() } finally { file = null; lease.close() } }
    }
}
