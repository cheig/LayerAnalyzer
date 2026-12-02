package com.example.layanalyzer.capture.cellular

/** Only construct from verified radio/carrier identity, never from numericSourceId. */
internal data class CellularContextKey(
    val backend: Int, val radioSource: Int, val rat: String, val carrier: Int, val bearer: Int
) {
    init { require(backend in 1..2 && radioSource in 1..65535 && carrier >= 0 && bearer >= 0 && rat.isNotBlank()) }
}

internal data class CellularConfiguration(val generation: Long, val recordId: Long, val fields: List<CellularField>)
internal data class CellularAssemblyKey(
    val scope: CellularContextKey, val numericSourceId: Int, val protocol: String, val channel: String,
    val direction: CellularUpperPdu.Direction, val messageId: Long, val configurationGeneration: Long
)
internal data class CellularReassembled(val id: String, val bytes: ByteArray, val recordRefs: List<Long>)
internal data class CellularUnfinishedAssembly(val id: String, val recordRefs: List<Long>, val reason: String)

internal sealed interface CellularFragmentResult {
    data class Pending(val id: String, val duplicate: Boolean = false) : CellularFragmentResult
    data class Complete(val pdu: CellularReassembled) : CellularFragmentResult
    data class Rejected(val status: RawRecordStatus, val reason: String) : CellularFragmentResult
}

internal class CellularParserContext(
    private val maxAssemblies: Int = 128,
    private val maxBytes: Int = 8 * 1024 * 1024,
    private val maxMessageBytes: Int = 1024 * 1024,
    private val timeoutNanos: Long = 5_000_000_000L
) {
    private data class Fragment(val recordId: Long, val bytes: ByteArray)
    private class Assembly(val id: String, val firstTime: Long, val declared: Int, val count: Int) {
        val fragments = sortedMapOf<Int, Fragment>()
        var bytes = 0
        fun refs() = fragments.values.map { it.recordId }.distinct().sorted()
    }

    private val configurations = linkedMapOf<CellularContextKey, CellularConfiguration>()
    private data class LteBearerTable(val radio: Int, val layer: String, val direction: String)
    // These DIAG config indices belong to logical bearer tables, not to physical carriers.
    private val lteBearers = linkedMapOf<LteBearerTable, Map<Int, CellularConfiguration>>()
    private data class ServingCell(val pci: Int, val dl: Long, val ul: Long, val configuration: CellularConfiguration)
    private val servingCells = linkedMapOf<Pair<Int, String>, ServingCell>()
    private val fiveGmmStates = linkedMapOf<Int, Long>()
    private val umtsMobilityEvents = linkedMapOf<Pair<Int, Int>, Long>()
    private data class ImsIdentity(val radio: Int, val callId: String)
    private data class LteCellIdentity(val radio: Int, val pci: Int, val earfcn: Long)
    private val imsObservations = RecentObservations<ImsIdentity>(120_000_000_000L)
    private val lteCellObservations = RecentObservations<LteCellIdentity>(5_000_000_000L)
    private val assemblies = linkedMapOf<CellularAssemblyKey, Assembly>()
    private val unfinished = mutableListOf<CellularUnfinishedAssembly>()
    private var buffered = 0
    private var generation = 0L
    private var occurrence = 0L
    private var current: FullLogRecord? = null

    init { require(maxAssemblies in 1..128 && maxBytes > 0 && maxMessageBytes > 0 && timeoutNanos > 0) }

    fun advance(record: FullLogRecord) {
        val previous = current
        require(previous == null || (record.recordId > previous.recordId &&
            record.receivedBoottimeNanos >= previous.receivedBoottimeNanos && record.backend == previous.backend))
        if (previous != null && record.recordId - previous.recordId > 1) breakContinuity("record_gap")
        current = record
        assemblies.filterValues { record.receivedBoottimeNanos - it.firstTime >= timeoutNanos }.keys.forEach { abandon(it, "timeout") }
    }

    fun imsObservation(callId: String, sip: Boolean): List<Long> {
        if (callId.length !in 1..255 || callId.any { it !in '!'..'~' }) return emptyList()
        val record = checkNotNull(current)
        return imsObservations.observe(ImsIdentity(record.source, callId), sip, record)
    }

    fun lteCellObservation(pci: Int, earfcn: Long, rrc: Boolean): List<Long> {
        val record = checkNotNull(current)
        if (record.source == 0 || pci !in 0..503 || earfcn !in 0L..262143L) return emptyList()
        return lteCellObservations.observe(LteCellIdentity(record.source, pci, earfcn), rrc, record)
    }

    private class RecentObservations<K>(private val horizonNanos: Long) {
        private data class Seen(val time: Long, val id: Long)
        private val entries = linkedMapOf<Pair<K, Boolean>, Seen>()

        fun observe(key: K, side: Boolean, record: FullLogRecord): List<Long> {
            val peer = entries[key to !side]?.takeIf { record.receivedBoottimeNanos - it.time <= horizonNanos }
            entries.remove(key to side)
            if (entries.size == 128) entries.remove(entries.keys.first())
            entries[key to side] = Seen(record.receivedBoottimeNanos, record.recordId)
            return listOfNotNull(peer?.id)
        }

        fun clear() = entries.clear()
    }

    private fun matches(scope: CellularContextKey) = current?.let { it.backend == scope.backend && it.source == scope.radioSource } == true

    fun rememberServingCell(rat: String, pci: Int, dl: Long, ul: Long, fields: List<CellularField>) {
        val record = checkNotNull(current)
        if (record.source == 0) return
        val key = record.source to rat
        val old = servingCells[key]
        if (rat == "lte" && old != null && (old.pci != pci || old.dl != dl || old.ul != ul ||
                old.configuration.fields.find { it.name == "cell_id" } != fields.find { it.name == "cell_id" }))
            lteBearers.keys.removeAll { it.radio == record.source }
        if (key !in servingCells && servingCells.size == 64) servingCells.remove(servingCells.keys.first())
        servingCells[key] = ServingCell(pci, dl, ul, CellularConfiguration(++generation, record.recordId, fields))
    }

    fun servingCell(rat: String, pci: Int, arfcn: Long, direction: CellularUpperPdu.Direction?): CellularConfiguration? {
        val record = checkNotNull(current)
        if (direction == null || arfcn == 0L) return null
        val cell = servingCells[record.source to rat] ?: return null
        val expected = if (direction == CellularUpperPdu.Direction.Uplink) cell.ul else cell.dl
        return cell.configuration.takeIf { it.recordId < record.recordId && pci == cell.pci && arfcn == expected }
    }

    fun rememberFiveGmmState() {
        val record = checkNotNull(current)
        if (record.source == 0) return
        if (record.source !in fiveGmmStates && fiveGmmStates.size == 64) fiveGmmStates.remove(fiveGmmStates.keys.first())
        fiveGmmStates[record.source] = record.recordId
    }

    fun fiveGmmStateRef(): Long? = checkNotNull(current).let { record ->
        fiveGmmStates[record.source]?.takeIf { it < record.recordId }
    }

    fun rememberUmtsMobilityEvent() {
        val record = checkNotNull(current)
        if (record.source == 0) return
        val key = record.source to record.code
        if (key !in umtsMobilityEvents && umtsMobilityEvents.size == 64) umtsMobilityEvents.remove(umtsMobilityEvents.keys.first())
        umtsMobilityEvents[key] = record.recordId
    }

    fun umtsMobilityEventRefs(): List<Pair<String, Long>> {
        val radio = checkNotNull(current).source
        return listOf(0x7130 to "gmm_state_record_id", 0x7131 to "mm_state_record_id", 0x7135 to "registration_record_id")
            .mapNotNull { (code, name) -> umtsMobilityEvents[radio to code]?.let { name to it } }
    }

    fun configuration(key: CellularContextKey): CellularConfiguration? =
        if (!matches(key)) null else configurations[key]?.takeIf { it.recordId < current!!.recordId }

    private fun lteBearerTable(layer: String, direction: String) = current?.source?.takeIf { it != 0 }
        ?.let { LteBearerTable(it, layer, direction) }

    fun clearLteBearers(layer: String, direction: String) {
        lteBearerTable(layer, direction)?.let(lteBearers::remove)
    }

    fun replaceLteBearers(layer: String, direction: String, active: Map<Int, List<CellularField>>) {
        val key = lteBearerTable(layer, direction) ?: return
        if (active.isEmpty()) {
            lteBearers.remove(key)
            return
        }
        if (key !in lteBearers && lteBearers.size >= 32) lteBearers.remove(lteBearers.keys.first())
        val recordId = checkNotNull(current).recordId
        val nextGeneration = ++generation
        lteBearers[key] = active.mapValues { (_, fields) -> CellularConfiguration(nextGeneration, recordId, fields) }
    }

    fun lteBearer(layer: String, direction: String, index: Int): CellularConfiguration? =
        lteBearers[lteBearerTable(layer, direction)]?.get(index)?.takeIf { it.recordId < checkNotNull(current).recordId }

    fun configure(key: CellularContextKey, fields: List<CellularField>): CellularConfiguration? {
        if (!matches(key) || key !in configurations && configurations.size >= 256) return null
        require(fields.size <= 128)
        invalidate(key)
        return CellularConfiguration(++generation, current!!.recordId, fields.toList()).also { configurations[key] = it }
    }

    fun invalidate(key: CellularContextKey) {
        if (!matches(key)) return
        configurations.remove(key)
        assemblies.keys.filter { it.scope == key }.forEach { abandon(it, "configuration_invalidated") }
    }

    /** The caller supplies layout-defined sequence/count and total length, or does not reassemble. */
    fun fragment(key: CellularAssemblyKey, index: Int, count: Int, declaredLength: Int, range: CellularByteRange): CellularFragmentResult {
        fun reject(status: RawRecordStatus, reason: String) = CellularFragmentResult.Rejected(status, reason)
        val record = checkNotNull(current)
        if (!matches(key.scope) || key.numericSourceId != record.numericSourceId ||
            key.configurationGeneration != (configuration(key.scope)?.generation ?: 0L))
            return reject(RawRecordStatus.FragmentIncomplete, "missing_context")
        if (count > 255 || declaredLength > maxMessageBytes)
            return reject(RawRecordStatus.ResourceLimit, "message_limit")
        if (count < 2 || index !in 0 until count || declaredLength <= 0 || !range.fits(record.callbackBytes.size) ||
            range.capturedLength == 0 || range.declaredLength != range.capturedLength)
            return reject(RawRecordStatus.MalformedRecord, "invalid_fragment")
        val existing = assemblies[key]
        if (existing != null && (existing.declared != declaredLength || existing.count != count)) {
            abandon(key, "length_or_count_changed")
            return reject(RawRecordStatus.ReassemblyConflict, "length_or_count_changed")
        }
        val bytes = range.read(record.callbackBytes)
        existing?.fragments?.get(index)?.let {
            if (it.bytes.contentEquals(bytes)) return CellularFragmentResult.Pending(existing.id, duplicate = true)
            abandon(key, "conflicting_fragment")
            return reject(RawRecordStatus.ReassemblyConflict, "conflicting_fragment")
        }
        if (bytes.size > declaredLength - (existing?.bytes ?: 0)) {
            abandon(key, "length_overflow")
            return reject(RawRecordStatus.ReassemblyConflict, "length_overflow")
        }
        if (bytes.size > maxBytes - buffered || existing == null && assemblies.size >= maxAssemblies)
            return reject(RawRecordStatus.ResourceLimit, "reassembly_budget")
        val assembly = existing ?: Assembly("assembly-${++occurrence}", record.receivedBoottimeNanos, declaredLength, count)
            .also { assemblies[key] = it }
        assembly.fragments[index] = Fragment(record.recordId, bytes)
        assembly.bytes += bytes.size
        buffered += bytes.size
        if (assembly.fragments.size != count) return CellularFragmentResult.Pending(assembly.id)
        remove(key)
        if (assembly.bytes != declaredLength) {
            remember(assembly, "length_mismatch")
            return reject(RawRecordStatus.ReassemblyConflict, "length_mismatch")
        }
        val payload = ByteArray(declaredLength)
        var offset = 0
        for (part in assembly.fragments.values) {
            part.bytes.copyInto(payload, offset)
            offset += part.bytes.size
        }
        return CellularFragmentResult.Complete(CellularReassembled(assembly.id, payload, assembly.refs()))
    }

    private fun remove(key: CellularAssemblyKey) = assemblies.remove(key)?.also { buffered -= it.bytes }
    private fun abandon(key: CellularAssemblyKey, reason: String) { remove(key)?.let { remember(it, reason) } }
    private fun remember(assembly: Assembly, reason: String) {
        unfinished += CellularUnfinishedAssembly(assembly.id, assembly.refs(), reason)
    }

    fun drainUnfinished(): List<CellularUnfinishedAssembly> = unfinished.toList().also { unfinished.clear() }

    fun breakContinuity(reason: String) {
        assemblies.keys.toList().forEach { abandon(it, reason) }
        configurations.clear()
        lteBearers.clear()
        servingCells.clear()
        fiveGmmStates.clear()
        umtsMobilityEvents.clear()
        imsObservations.clear()
        lteCellObservations.clear()
    }

    fun finish(): List<CellularUnfinishedAssembly> {
        breakContinuity("session_end")
        current = null
        return drainUnfinished()
    }
}
