package com.example.layanalyzer.capture.cellular

internal enum class CellularCompleteness(val wire: String) {
    Complete("complete"), Partial("partial"), HeaderOnly("header_only"), Protected("protected"), Unknown("unknown")
}

/** Absolute range in the owning DIAG callback, not an offset in the exported frame. */
internal data class CellularByteRange(val offset: Int, val declaredLength: Int, val capturedLength: Int) {
    init { require(offset >= 0 && capturedLength in 0..declaredLength) }
    fun fits(size: Int) = offset <= size && capturedLength <= size - offset
    fun contains(other: CellularByteRange) = other.offset >= offset && other.fits(offset + capturedLength)
    fun read(raw: ByteArray): ByteArray = raw.copyOfRange(offset, offset + capturedLength)
}

internal data class CellularField(val name: String, val value: Any, val unit: String? = null) {
    init {
        require(name.length in 1..128 && (unit?.length ?: 0) <= 32)
        require(when (value) {
            is Boolean, is Int, is Long -> true
            is Double -> value.isFinite()
            is String -> value.length <= 65535
            else -> false
        })
    }
}

internal data class CellularEncapsulation(
    val dissector: String,
    val direction: CellularUpperPdu.Direction? = null,
    val lteGsmtap: LteRrcChannel? = null,
    val integrityOnlyNas: Boolean = false,
    val framePrefix: List<Byte> = emptyList()
) {
    init { require(!integrityOnlyNas || (lteGsmtap == null && dissector in setOf("nas-eps", "nas-5gs"))) }
}

internal data class CellularParsedPdu(
    val range: CellularByteRange,
    val completeness: CellularCompleteness,
    val encapsulation: CellularEncapsulation? = null,
    val reassembled: CellularReassembled? = null
) {
    fun bytes(record: FullLogRecord) = reassembled?.bytes ?: range.read(record.callbackBytes)

    fun upperPdu(record: FullLogRecord): CellularUpperPdu.Result.Pdu? {
        val plan = encapsulation ?: return null
        if (completeness != CellularCompleteness.Complete &&
            !(completeness == CellularCompleteness.Protected && plan.integrityOnlyNas)) return null
        if (reassembled == null && range.capturedLength != range.declaredLength) return null
        if ((reassembled?.bytes?.size ?: range.capturedLength) !in 1..65535) return null
        return CellularUpperPdu.Result.Pdu(plan.dissector, bytes(record), plan.direction, plan.framePrefix)
    }

    fun frame(record: FullLogRecord, gsmtap: Boolean = false): ByteArray? {
        val pdu = upperPdu(record) ?: return null
        if (!gsmtap) return CellularUpperPdu.frame(pdu)
        val channel = encapsulation?.lteGsmtap ?: return null
        return if (pdu.bytes.size in 1..LteRrcFrame.MAX_PDU) LteRrcFrame.encode(channel, pdu.bytes) else null
    }
}

internal data class CellularParsedEntry(
    val range: CellularByteRange,
    val contentKind: String,
    val status: RawRecordStatus,
    val completeness: CellularCompleteness = CellularCompleteness.Unknown,
    val direction: CellularUpperPdu.Direction? = null,
    val directionBasis: String = "unknown",
    val channel: String? = null,
    val messageKey: String? = null,
    val fields: List<CellularField> = emptyList(),
    val configuration: CellularConfiguration? = null,
    val reassemblyId: String? = null,
    val pdus: List<CellularParsedPdu> = emptyList(),
    val logRadioId: Int? = null,
    val relatedRecordIds: List<Long> = emptyList()
) {
    fun detailFields(receivedBoottimeNanos: Long? = null): List<CellularField> = buildList {
        receivedBoottimeNanos?.let { add(CellularField("received_boottime", it, "ns")) }
        logRadioId?.let { add(CellularField("log_radio_id", it)) }
        direction?.let { add(CellularField("direction", if (it == CellularUpperPdu.Direction.Uplink) "uplink" else "downlink")) }
        if (directionBasis != "unknown") add(CellularField("direction_basis", directionBasis))
        channel?.let { add(CellularField("channel", it)) }
        messageKey?.let { add(CellularField("message_key", it)) }
        addAll(fields)
    }

    fun recordRefs(owner: Long) = buildSet {
        add(owner)
        addAll(relatedRecordIds)
        configuration?.let { add(it.recordId) }
        pdus.forEach { pdu -> pdu.reassembled?.let { addAll(it.recordRefs) } }
    }.sorted()
}

internal data class CellularParseResult(
    val record: FullLogRecord, val source: RawSubscriptionSnapshot?, val entries: List<CellularParsedEntry>,
    val unfinishedAssemblies: List<CellularUnfinishedAssembly>
) {
    val rat get() = source?.rat
    val layer get() = source?.layer
    val radioSource get() = record.source.takeUnless { it == 0 }
    val logRadioId get() = entries.firstNotNullOfOrNull { it.logRadioId }
    val failures get() = entries.filter { it.status != RawRecordStatus.Converted }
    val status get() = failures.firstOrNull()?.status ?: RawRecordStatus.Converted
    private val partiallyParsed get() = failures.isNotEmpty() && failures.size < entries.size
    val wireStatus get() = if (partiallyParsed) "partially_parsed" else status.wire
    val indexWireStatus get() = if (partiallyParsed) "partially_parsed" else status.indexWire

    fun singleEncapsulatedPdu() = entries.asSequence().flatMap { it.pdus.asSequence() }
        .filter { it.encapsulation != null }.take(2).toList().singleOrNull()
}

internal fun interface CellularRecordAdapter {
    /** Emit in callback byte order. Stop reading the layout as soon as emit returns false. */
    fun parse(input: CellularParserInput, emit: (CellularParsedEntry) -> Boolean)
}

internal data class CellularParserInput(val record: FullLogRecord, val source: RawSubscriptionSnapshot, val context: CellularParserContext) {
    /** Adapters choose fixed version offsets for their layouts, without scanning. */
    fun version(offset: Int, width: Int): Long? {
        val raw = record.callbackBytes
        require(width in 1..4)
        if (offset < 0 || offset > raw.size - width) return null
        return (0 until width).fold(0L) { acc, i -> acc or ((raw[offset + i].toLong() and 255) shl (8 * i)) }
    }
}

/** One parser per ordered session. The native vendor and fake helper use the same callback layout. */
internal class CellularRecordParser(
    snapshots: List<RawSubscriptionSnapshot>? = null,
    private val adapters: Map<String, CellularRecordAdapter> = CellularUpperPdu.adapters,
    private val context: CellularParserContext = CellularParserContext()
) {
    private val sources = snapshots?.associateBy { CellularSubscriptionCode(it.backend, it.code) } ?: currentSources

    fun parse(record: FullLogRecord): CellularParseResult {
        val backend = when (record.backend) { 1, 2 -> "vendor_dci_log"; else -> null }
        val source = backend?.let { sources[CellularSubscriptionCode(it, record.code)] }
        val raw = record.callbackBytes
        fun result(status: RawRecordStatus) = CellularParseResult(record, source, listOf(rawOnly(0, raw.size, status)), context.drainUnfinished())
        try { LacdArchive.validateStructure(record) } catch (_: RawArchiveException) { return result(RawRecordStatus.MalformedRecord) }
        context.advance(record)
        if (record.flags != 0 || (record.numericSourceId != null && source?.numericSourceId != record.numericSourceId)) {
            if (source?.rat == "lte" && source.layer in setOf("rlc", "pdcp") && "configuration" in source.contentKinds)
                context.clearLteBearers(source.layer, source.direction)
            return result(RawRecordStatus.MalformedRecord)
        }
        if (source == null) return result(RawRecordStatus.UnsupportedVersion)
        val adapter = adapters[source.parserId] ?: return result(RawRecordStatus.NoParser)
        val entries = mutableListOf<CellularParsedEntry>()
        var pdus = 0
        var limitReached = false
        adapter.parse(CellularParserInput(record, source, context)) emit@{ entry ->
            if (limitReached) return@emit false
            require(entry.range.fits(raw.size) && entry.range.offset >= (entries.lastOrNull()?.range?.offset ?: 0))
            if (entries.size == MAX_ENTRIES || entry.pdus.size > MAX_PDUS - pdus) {
                val start = if (entries.size == MAX_ENTRIES) minOf(entries.removeAt(entries.lastIndex).range.offset, entry.range.offset)
                    else entry.range.offset
                entries += rawOnly(start, raw.size - start, RawRecordStatus.ResourceLimit)
                limitReached = true
                return@emit false
            }
            require(entry.contentKind in source.contentKinds || (entry.contentKind == RAW_ONLY &&
                entry.status != RawRecordStatus.Converted && entry.pdus.isEmpty() && entry.fields.isEmpty()))
            require(entry.fields.size <= 128 && entry.pdus.all { entry.range.contains(it.range) } &&
                entry.recordRefs(record.recordId).size <= MAX_ENTRIES)
            entries += entry
            pdus += entry.pdus.size
            true
        }
        return if (entries.isEmpty()) result(RawRecordStatus.MalformedRecord) else
            CellularParseResult(record, source, entries.toList(), context.drainUnfinished())
    }

    fun rotateWindow(reason: String): List<CellularUnfinishedAssembly> {
        context.breakContinuity(reason)
        return context.drainUnfinished()
    }

    fun finish(): List<CellularUnfinishedAssembly> = context.finish()

    companion object {
        const val VERSION = "cellular-record-v10"
        const val MAX_ENTRIES = 256
        const val MAX_PDUS = 256
        const val RAW_ONLY = "raw_only"
        private val currentSources by lazy {
            CellularSubscriptionCatalog.bundled.sources.associate {
                CellularSubscriptionCode(it.backend, it.code) to RawSubscriptionSnapshot.from(it, false)
            }
        }
        fun rawOnly(offset: Int, length: Int, status: RawRecordStatus) =
            CellularParsedEntry(CellularByteRange(offset, length, length), RAW_ONLY, status)
    }
}
