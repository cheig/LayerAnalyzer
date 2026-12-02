package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction

/** Version 1 envelope. Size includes the four-byte subpacket header. */
internal class LteAccessSubpacket(
    val input: CellularParserInput, val start: Int, val end: Int, index: Int
) {
    private val raw = input.record.callbackBytes
    val index = index
    var pos = start + 4
        private set
    val id = u8(start)
    val version = u8(start + 1)
    val direction = when (input.source.direction) {
        "uplink" -> Direction.Uplink
        "downlink" -> Direction.Downlink
        else -> null
    }
    private val header = listOf(CellularField("subpacket_index", index), CellularField("subpacket_id", id),
        CellularField("subpacket_version", version), CellularField("subpacket_size", end - start, "bytes"))

    fun take(bytes: Int): Int {
        checkLayout(bytes in 0..end - pos, RawRecordStatus.TruncatedBySource)
        return pos.also { pos += bytes }
    }
    fun u8(at: Int) = raw[at].toInt() and 255
    fun u16(at: Int) = u8(at) or (u8(at + 1) shl 8)
    fun u32(at: Int) = u16(at).toLong() or (u16(at + 2).toLong() shl 16)
    fun u64(at: Int) = (u32(at).toULong() or (u32(at + 4).toULong() shl 32)).toString()
    fun finish() = checkLayout(pos == end)
    fun versionIs(expectedId: Int, vararg versions: Int) =
        checkLayout(id == expectedId && version in versions, RawRecordStatus.UnsupportedVersion)

    fun entry(kind: String, fields: List<CellularField>, from: Int = start, until: Int = end,
              configuration: CellularConfiguration? = null) =
        CellularParsedEntry(CellularByteRange(from, until - from, until - from), kind, RawRecordStatus.Converted,
            direction = direction, directionBasis = if (direction == null) "unknown" else "subscription_code",
            fields = header + fields, configuration = configuration)

    fun pdu(from: Int, payload: Int, declared: Int, logged: Int, fields: List<CellularField>,
            representation: CellularCompleteness, configuration: CellularConfiguration? = null,
            status: RawRecordStatus = RawRecordStatus.Converted,
            encapsulation: CellularEncapsulation? = null): CellularParsedEntry {
        val kind = when (representation) {
            CellularCompleteness.Complete -> "complete_pdu"
            CellularCompleteness.HeaderOnly -> "header_only"
            CellularCompleteness.Protected -> "protected_pdu"
            else -> "partial_pdu"
        }
        return entry(kind, fields + listOf(CellularField("declared_pdu_bytes", declared, "bytes"),
            CellularField("logged_pdu_bytes", logged, "bytes")), from, pos, configuration).copy(
            status = status, completeness = representation,
            pdus = listOf(CellularParsedPdu(CellularByteRange(payload, declared, logged), representation, encapsulation)))
    }

    fun frameTime(at: Int) = listOf(CellularField("sfn", u16(at) ushr 4), CellularField("subframe", u8(at) and 15))

    companion object {
        private const val BODY = 12
        fun adapter(configuration: Boolean = false, parse: LteAccessSubpacket.((CellularParsedEntry) -> Boolean) -> Unit) =
            CellularRecordAdapter { input, emit ->
                val raw = input.record.callbackBytes
                fun invalidate() {
                    if (configuration) input.context.clearLteBearers(input.source.layer, input.source.direction)
                }
                fun fail(offset: Int, end: Int, status: RawRecordStatus): Boolean {
                    invalidate()
                    return emit(CellularRecordParser.rawOnly(offset, end - offset, status))
                }
                if (raw.size < BODY + 4) {
                    fail(0, raw.size, RawRecordStatus.TruncatedBySource)
                    return@CellularRecordAdapter
                }
                if (input.version(BODY, 1) != 1L) {
                    fail(0, raw.size, RawRecordStatus.UnsupportedVersion)
                    return@CellularRecordAdapter
                }
                val count = raw[BODY + 1].toInt() and 255
                var start = BODY + 4
                if (count == 0) {
                    fail(start, raw.size, RawRecordStatus.MalformedRecord)
                    return@CellularRecordAdapter
                }
                var failed = false
                repeat(count) { index ->
                    if (raw.size - start < 4) {
                        fail(start, raw.size, RawRecordStatus.TruncatedBySource)
                        return@CellularRecordAdapter
                    }
                    val size = (raw[start + 2].toInt() and 255) or ((raw[start + 3].toInt() and 255) shl 8)
                    if (size !in 4..raw.size - start) {
                        fail(start, raw.size, if (size < 4) RawRecordStatus.MalformedRecord else RawRecordStatus.TruncatedBySource)
                        return@CellularRecordAdapter
                    }
                    val sp = LteAccessSubpacket(input, start, start + size, index)
                    var stopped = false
                    try {
                        sp.parse { entry -> emit(entry).also { stopped = !it } }
                    } catch (failure: LteAccessLayoutFailure) {
                        failed = true
                        stopped = !fail(failure.offset ?: start, sp.end, failure.status)
                    }
                    if (stopped) {
                        invalidate()
                        return@CellularRecordAdapter
                    }
                    start = sp.end
                }
                if (start != raw.size) fail(start, raw.size, RawRecordStatus.MalformedRecord)
                if (failed) invalidate()
            }
    }
}

internal class LteAccessLayoutFailure(val status: RawRecordStatus, val offset: Int? = null) : RuntimeException()

internal fun checkLayout(ok: Boolean, status: RawRecordStatus = RawRecordStatus.MalformedRecord) {
    if (!ok) throw LteAccessLayoutFailure(status)
}

internal inline fun LteAccessSubpacket.samples(count: Int, headerSize: Int, emit: (CellularParsedEntry) -> Boolean,
                                               emptyKind: String = "header_only",
                                               parse: LteAccessSubpacket.(Int) -> CellularParsedEntry) {
    if (count == 0) {
        finish()
        emit(entry(emptyKind, listOf(CellularField("sample_count", 0))))
        return
    }
    repeat(count) { index ->
        val from = pos
        val entry = try { parse(take(headerSize)) } catch (failure: LteAccessLayoutFailure) {
            throw LteAccessLayoutFailure(failure.status, from)
        }
        if (!emit(entry.copy(fields = entry.fields + listOf(CellularField("sample_index", index),
                CellularField("sample_count", count))))) return
    }
    if (pos != end) throw LteAccessLayoutFailure(RawRecordStatus.MalformedRecord, pos)
}
