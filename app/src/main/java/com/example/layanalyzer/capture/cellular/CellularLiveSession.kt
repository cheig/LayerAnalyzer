package com.example.layanalyzer.capture.cellular

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.time.TimeSource

internal class CellularLiveSession(
    captureId: String,
    clock: RawClock,
    private val decoderFactory: suspend () -> CellularLiveDecoder,
    private val publish: (CellularLiveState) -> Unit,
    buffer: CellularLiveBuffer? = null,
    snapshots: List<RawSubscriptionSnapshot>? = null,
    private val parser: CellularRecordParser = CellularRecordParser(snapshots),
    private val windowRecords: Int = 4096,
    private val windowBytes: Int = 16 * 1024 * 1024,
    private val requestTimeoutMillis: Long = CellularLiveWire.REQUEST_TIMEOUT_MS,
    private val reconnectDelayMillis: Long = 1_000
) {
    private val liveBuffer = buffer ?: CellularLiveBuffer(captureId, clock, snapshots = snapshots)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val wake = Channel<Unit>(Channel.CONFLATED)
    private val completion = CompletableDeferred<Unit>()
    private val preview = CellularLivePreviewQueue()
    private val previewWake = Channel<Unit>(Channel.CONFLATED)

    init {
        require(windowRecords > 0 && windowBytes >= CellularLiveWire.MAX_FRAME_BYTES)
        publish(liveBuffer.snapshot())
        val ticker = scope.launch {
            while (true) { delay(300); publish(liveBuffer.snapshot()) }
        }
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                coroutineScope {
                    launch { parseRecords() }
                    decodePreviews()
                }
            } finally {
                ticker.cancel()
                liveBuffer.drained()
                publish(liveBuffer.snapshot())
                completion.complete(Unit)
                scope.cancel()
            }
        }
    }

    // Keep DIAG state in receive order, even when the native decoder is busy or disconnected.
    private suspend fun parseRecords() {
        var generation = 1L
        var lastId = 0L
        var count = 0
        var bytes = 0
        var frameId = 0L
        try {
            while (true) {
                currentCoroutineContext().ensureActive()
                val batch = liveBuffer.takeBatch()
                if (batch.isEmpty()) {
                    if (!liveBuffer.isAccepting()) break
                    wake.receive()
                    continue
                }
                for (message in batch) {
                    val size = message.record.callbackBytes.size
                    val boundary = when {
                        message.recordId - lastId > 1 -> CellularLiveBoundary.RecordGap
                        count == windowRecords || size > windowBytes - bytes -> CellularLiveBoundary.WindowLimit
                        else -> null
                    }
                    if (boundary != null) {
                        liveBuffer.endAssemblies(generation, parser.rotateWindow(boundary.reason))
                        liveBuffer.contextBreak()
                        generation++
                        count = 0
                        bytes = 0
                    }
                    val parsed = parser.parse(message.record)
                    lastId = message.recordId
                    count++
                    bytes += size
                    val high = parsed.source.isHighVolume()
                    val rows = parsed.entries.mapIndexed { index, entry ->
                        val state = when {
                            entry.pdus.none { it.encapsulation != null } -> CellularLiveDecodeState.Decoded
                            high -> CellularLiveDecodeState.OnDemand
                            else -> CellularLiveDecodeState.Pending
                        }
                        liveRow(message.record, message.timestampMicros, parsed.source, index, state, entry)
                            .copy(windowGeneration = generation, boundary = boundary)
                    }
                    liveBuffer.updateRecord(message.recordId, rows)
                    liveBuffer.endAssemblies(generation, parsed.unfinishedAssemblies)
                    for (row in rows) {
                        if (row.state == CellularLiveDecodeState.OnDemand) {
                            liveBuffer.deferPreview(row.entry!!.pdus.count { it.encapsulation != null })
                        }
                        if (row.state != CellularLiveDecodeState.Pending) continue
                        val frames = row.entry!!.pdus.asSequence().mapNotNull { liveFrame(row, it) }.iterator()
                        if (!frames.hasNext()) {
                            liveBuffer.update(withoutLiveFrame(row))
                            continue
                        }
                        var primary = true
                        while (frames.hasNext()) {
                            val pdu = frames.next().copy(recordId = ++frameId)
                            val ref = if (primary) CellularLiveRowRef(row.recordId, row.subrecordIndex, generation) else null
                            if (preview.offer(CellularLivePreview(pdu, ref))) {
                                previewWake.trySend(Unit)
                            } else {
                                liveBuffer.deferPreview()
                                if (primary) liveBuffer.update(row.copy(state = CellularLiveDecodeState.OnDemand))
                            }
                            primary = false
                        }
                    }
                }
            }
        } finally {
            liveBuffer.endAssemblies(generation, parser.finish())
            previewWake.close()
        }
    }

    private suspend fun decodePreviews() {
        var decoder: CellularLiveDecoder? = null
        var failure: CellularLiveError? = null
        var failedAt: TimeSource.Monotonic.ValueTimeMark? = null
        try {
            while (true) {
                val batch = preview.takeBatch()
                if (batch.isEmpty()) {
                    if (previewWake.receiveCatching().isClosed) break
                    continue
                }
                if ((failedAt?.elapsedNow()?.inWholeMilliseconds ?: Long.MAX_VALUE) >= reconnectDelayMillis) {
                    try {
                        val pdus = batch.map { it.pdu }
                        val summaries = withTimeout(requestTimeoutMillis) {
                            val engine = decoder ?: decoderFactory().also { decoder = it }
                            engine.summaries(pdus)
                        }
                        check(summaries.map { it.recordId } == pdus.map { it.recordId })
                        for ((work, summary) in batch.zip(summaries)) work.row?.let { ref ->
                            liveBuffer.update(ref) { it.copy(state = CellularLiveDecodeState.Decoded,
                                protocol = summary.protocol, info = summary.info) }
                        }
                        continue
                    } catch (cause: Exception) {
                        currentCoroutineContext().ensureActive()
                        failure = when (cause) {
                            is TimeoutCancellationException -> CellularLiveError.DecoderTimeout
                            is CellularLiveDecoderException -> cause.reason
                            else -> CellularLiveError.DecoderUnavailable
                        }
                        withContext(NonCancellable) { runCatching { decoder?.close() } }
                        decoder = null
                        failedAt = TimeSource.Monotonic.markNow()
                    }
                }
                for (work in batch) {
                    liveBuffer.deferPreview()
                    work.row?.let { ref -> liveBuffer.update(ref) { it.copy(state = CellularLiveDecodeState.OnDemand, error = failure) } }
                }
            }
        } finally {
            withContext(NonCancellable) { runCatching { decoder?.close() } }
        }
    }

    fun offer(record: FullLogRecord) { liveBuffer.offer(record); wake.trySend(Unit) }
    fun finish() { liveBuffer.finish(); wake.trySend(Unit) }
    fun cancel() { liveBuffer.finish(); scope.cancel() }
    suspend fun awaitDrained() = completion.await()
    fun snapshot() = liveBuffer.snapshot()
}

internal fun prepareCellularLiveMessage(message: CellularLiveMessage, pduIndex: Int? = null): Pair<CellularLiveMessage, CellularLivePdu?> {
    val parsed = message.entry?.let { message.source to it } ?: run {
        val result = CellularRecordParser().parse(message.record)
        result.source to (result.entries.getOrNull(message.subrecordIndex) ?: result.entries.first())
    }
    val (source, entry) = parsed
    val prepared = message.copy(source = source, entry = entry, direction = entry.direction, channel = entry.channel,
        status = entry.status, protocol = message.protocol.ifBlank { source?.layer.orEmpty() },
        info = message.info.ifBlank { entry.messageKey ?: entry.contentKind })
    if (entry.pdus.isEmpty()) return prepared to null
    val frame = if (pduIndex == null) entry.pdus.firstNotNullOfOrNull { liveFrame(prepared, it) }
        else entry.pdus.getOrNull(pduIndex)?.let { liveFrame(prepared, it) }
    return if (frame != null) prepared to frame else withoutLiveFrame(prepared) to null
}

private fun liveFrame(row: CellularLiveMessage, pdu: CellularParsedPdu): CellularLivePdu? {
    val timestamp = row.timestampMicros ?: return null
    val frame = pdu.frame(row.record)?.takeIf { it.size in 1..CellularLiveWire.MAX_FRAME_BYTES } ?: return null
    return CellularLivePdu(row.recordId, timestamp, frame, row.windowGeneration)
}

private fun withoutLiveFrame(row: CellularLiveMessage): CellularLiveMessage {
    if (row.entry?.pdus?.none { it.encapsulation != null } != false) return row
    return if (row.timestampMicros == null)
        row.copy(state = CellularLiveDecodeState.Unavailable, error = CellularLiveError.InvalidTime)
    else row.copy(state = CellularLiveDecodeState.Unavailable, status = RawRecordStatus.ResourceLimit)
}
