package com.example.layanalyzer.capture.cellular

/** Live display is a bounded view of records already saved by CellularRawWriter. */
internal enum class CellularLiveDecodeState { Pending, Decoded, Unavailable, OnDemand }

internal enum class CellularLiveError { DecoderUnavailable, DecoderTimeout, InvalidTime, DetailLimit }

internal enum class CellularLiveBoundary(val reason: String) { RecordGap("record_gap"), WindowLimit("window_limit") }

internal data class CellularLiveMessage(
    val record: FullLogRecord,
    val timestampMicros: Long?,
    val state: CellularLiveDecodeState = CellularLiveDecodeState.Pending,
    val protocol: String = "",
    val info: String = "",
    val direction: CellularUpperPdu.Direction? = null,
    val channel: String? = null,
    val status: RawRecordStatus? = null,
    val error: CellularLiveError? = null,
    val subrecordIndex: Int = 0,
    val source: RawSubscriptionSnapshot? = null,
    val entry: CellularParsedEntry? = null,
    val windowGeneration: Long = 0,
    val boundary: CellularLiveBoundary? = null,
    val assemblyEnd: String? = null
) {
    val recordId get() = record.recordId
    val item get() = CellularFullItem.entries.firstOrNull { record.code in it.codes }
}

internal data class CellularLiveState(
    val captureId: String? = null,
    val accepting: Boolean = false,
    val decoding: Boolean = false,
    val totalRecords: Long = 0,
    val evictedRecords: Long = 0,
    val deferredRecords: Long = 0,
    val messages: List<CellularLiveMessage> = emptyList(),
    val pendingPreviews: Int = 0,
    val deferredPreviews: Long = 0,
    val contextBreaks: Long = 0
)

internal data class CellularLivePdu(val recordId: Long, val timestampMicros: Long, val frame: ByteArray, val generation: Long = 0)
internal data class CellularLiveSummary(val recordId: Long, val protocol: String, val info: String)

internal interface CellularLiveDecoder {
    suspend fun summaries(pdus: List<CellularLivePdu>): List<CellularLiveSummary>
    suspend fun details(pdu: CellularLivePdu): String
    suspend fun close()
}

/** No disk or native calls under this lock: capture must never wait for dissection. */
internal class CellularLiveBuffer(
    private val captureId: String,
    private val clock: RawClock,
    private val maxRecords: Int = 1000,
    private val maxBytes: Int = 16 * 1024 * 1024,
    private val maxPendingRecords: Int = 128,
    private val maxPendingBytes: Int = 4 * 1024 * 1024,
    snapshots: List<RawSubscriptionSnapshot>? = null
) {
    private data class Preview(val rows: List<CellularLiveMessage>, val bytes: Long)

    private val sources = snapshots?.associateBy { CellularSubscriptionCode(it.backend, it.code) }
        ?: CellularSubscriptionCatalog.bundled.sources.associate { source ->
            CellularSubscriptionCode(source.backend, source.code) to RawSubscriptionSnapshot.from(source, false)
        }
    private val messages = linkedMapOf<Long, Preview>()
    private val pending = linkedMapOf<Long, CellularLiveMessage>()
    private var bytes = 0L
    private var rows = 0
    private var pendingBytes = 0
    private var highPending = 0
    private var highBytes = 0
    private var total = 0L
    private var lastId = 0L
    private var evicted = 0L
    private var deferred = 0L
    private var deferredPreviews = 0L
    private var contextBreaks = 0L
    private var accepting = true
    private var decoding = true

    init {
        require(maxRecords > 0 && maxBytes >= 65535 && maxPendingRecords > 0 && maxPendingBytes >= 65535)
    }

    @Synchronized fun offer(record: FullLogRecord) {
        if (!accepting) return
        require(record.recordId > lastId && record.callbackBytes.size <= 65535)
        lastId = record.recordId
        total++
        val source = liveSource(record, sources)
        val high = source.isHighVolume()
        val size = record.callbackBytes.size
        val queued = pending.size < maxPendingRecords && size <= maxPendingBytes - pendingBytes &&
            (!high || highPending < (maxPendingRecords * 3 / 4).coerceAtLeast(1) &&
                size <= (maxPendingBytes * 3 / 4).coerceAtLeast(65535) - highBytes)
        val message = liveRow(record, LteRrcRecord.timestampMicros(clock, record.receivedBoottimeNanos), source,
            state = if (queued) CellularLiveDecodeState.Pending else CellularLiveDecodeState.OnDemand)
        val cost = size + message.retainedBytes()
        messages[record.recordId] = Preview(listOf(message), cost)
        rows++
        bytes += cost
        if (queued) {
            pending[record.recordId] = message
            pendingBytes += size
            if (high) { highPending++; highBytes += size }
        } else deferred++
        evictOverflow()
    }

    @Synchronized fun takeBatch(): List<CellularLiveMessage> {
        val result = mutableListOf<CellularLiveMessage>()
        var size = 0
        val iterator = pending.entries.iterator()
        while (iterator.hasNext() && result.size < CellularLiveWire.MAX_BATCH_RECORDS) {
            val (_, message) = iterator.next()
            val cost = message.record.callbackBytes.size + CellularLiveWire.FRAME_OVERHEAD
            if (size + cost > CellularLiveWire.MAX_BATCH_BYTES) break
            iterator.remove()
            releasePending(message)
            result += message
            size += cost
        }
        return result
    }

    @Synchronized fun update(message: CellularLiveMessage) {
        update(CellularLiveRowRef(message.recordId, message.subrecordIndex, message.windowGeneration)) {
            message.copy(assemblyEnd = it.assemblyEnd)
        }
    }

    @Synchronized fun update(ref: CellularLiveRowRef, transform: (CellularLiveMessage) -> CellularLiveMessage) {
        val preview = messages[ref.recordId] ?: return
        val index = ref.subrecordIndex
        val current = preview.rows.getOrNull(index) ?: return
        if (current.windowGeneration != ref.generation) return
        val updated = transform(current)
        val delta = updated.retainedBytes() - current.retainedBytes()
        bytes += delta
        messages[ref.recordId] = Preview(preview.rows.toMutableList().also { it[index] = updated }, preview.bytes + delta)
        evictOverflow()
    }

    @Synchronized fun updateRecord(recordId: Long, updated: List<CellularLiveMessage>) {
        val preview = messages[recordId] ?: return
        require(updated.isNotEmpty() && updated.all { it.recordId == recordId })
        replace(recordId, preview, updated)
    }

    private fun replace(recordId: Long, preview: Preview, updated: List<CellularLiveMessage>) {
        val cost = updated.first().record.callbackBytes.size + updated.sumOf { it.retainedBytes() }
        rows += updated.size - preview.rows.size
        bytes += cost - preview.bytes
        messages[recordId] = Preview(updated, cost)
        evictOverflow()
    }

    @Synchronized fun contextBreak() { contextBreaks++ }
    @Synchronized fun deferPreview(count: Int = 1) { deferredPreviews += count }

    @Synchronized fun endAssemblies(generation: Long, ended: List<CellularUnfinishedAssembly>) {
        for (assembly in ended) for (recordId in assembly.recordRefs) {
            val preview = messages[recordId] ?: continue
            messages[recordId] = preview.copy(rows = preview.rows.map { message ->
                if (message.windowGeneration == generation && message.entry?.reassemblyId == assembly.id)
                    message.copy(assemblyEnd = assembly.reason) else message
            })
        }
    }

    @Synchronized fun finish() { accepting = false }
    @Synchronized fun drained() { accepting = false; decoding = false }
    @Synchronized fun isAccepting() = accepting
    @Synchronized fun snapshot(): CellularLiveState {
        val visible = messages.values.flatMap { it.rows }
        return CellularLiveState(captureId, accepting, decoding, total, evicted, deferred, visible,
            visible.count { it.state == CellularLiveDecodeState.Pending }, deferredPreviews, contextBreaks)
    }

    private fun evictOverflow() {
        while (messages.isNotEmpty() && (rows > maxRecords || bytes > maxBytes)) {
            val id = messages.keys.first()
            val removed = messages.remove(id)!!
            rows -= removed.rows.size
            bytes -= removed.bytes
            pending.remove(id)?.let { releasePending(it); deferred++ }
            evicted++
        }
    }

    private fun releasePending(message: CellularLiveMessage) {
        val size = message.record.callbackBytes.size
        pendingBytes -= size
        if (message.source.isHighVolume()) { highPending--; highBytes -= size }
    }
}

internal fun RawSubscriptionSnapshot?.isHighVolume() = this?.rateClass == CellularSubscriptionRateClass.HighVolume.id

// Budget the retained result separately from the callback shared by all its rows.
private fun CellularLiveMessage.retainedBytes(): Long {
    fun fieldSize(field: CellularField) = 64L + 2 * ((field.value as? String)?.length ?: 0)
    return 192L + 2 * (protocol.length + info.length) + (entry?.let {
        it.fields.sumOf(::fieldSize) + (it.configuration?.fields?.sumOf(::fieldSize) ?: 0) +
            8 * it.relatedRecordIds.size + it.pdus.sumOf { pdu ->
                128 + (pdu.reassembled?.let { value -> value.bytes.size + 8 * value.recordRefs.size } ?: 0)
            }
    } ?: 0)
}

internal fun liveSource(record: FullLogRecord, sources: Map<CellularSubscriptionCode, RawSubscriptionSnapshot>) =
    if (record.backend in 1..2) sources[CellularSubscriptionCode("vendor_dci_log", record.code)] else null

internal fun liveRow(
    record: FullLogRecord,
    timestampMicros: Long?,
    source: RawSubscriptionSnapshot? = null,
    subrecordIndex: Int = 0,
    state: CellularLiveDecodeState = CellularLiveDecodeState.Decoded,
    entry: CellularParsedEntry? = null
) = CellularLiveMessage(record, timestampMicros, state = state,
    protocol = source?.layer.orEmpty(), info = entry?.messageKey ?: entry?.contentKind.orEmpty(),
    direction = entry?.direction, channel = entry?.channel, status = entry?.status,
    subrecordIndex = subrecordIndex, source = source, entry = entry)

/** Shared limits, independent of Android so queue behaviour is testable on the JVM. */
internal object CellularLiveWire {
    const val MAX_BATCH_RECORDS = 16
    const val MAX_BATCH_BYTES = 192 * 1024
    const val FRAME_OVERHEAD = 128
    const val MAX_FRAME_BYTES = 65535
    const val REQUEST_TIMEOUT_MS = 10_000L
    const val MAX_DETAIL_CHARS = 128 * 1024
    const val PROCESS_SUFFIX = ":cellular_decoder"
    const val SUMMARIES = 1
    const val DETAILS = 2
    const val RESPONSE = 3

    fun cost(pdu: CellularLivePdu) = pdu.frame.size + FRAME_OVERHEAD

    fun valid(pdus: List<CellularLivePdu>) = pdus.size in 1..MAX_BATCH_RECORDS &&
        pdus.sumOf(::cost) <= MAX_BATCH_BYTES && pdus.all {
            it.generation == pdus.first().generation && it.generation >= 0 && it.recordId > 0 &&
                it.timestampMicros in 0..4_294_967_295_999_999L && it.frame.size in 1..MAX_FRAME_BYTES
        } && pdus.map { it.recordId }.distinct().size == pdus.size
}
