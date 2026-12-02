package com.example.layanalyzer.capture.cellular

// Format references: SCAT 17b3d495 and QCSuper 65e14771; provenance in THIRD_PARTY_NOTICES.md.
internal enum class LteRrcChannel(val v30Number: Int, val subtype: Byte, val uplink: Boolean) {
    BcchBch(1, 4, false), BcchDlSch(3, 5, false), Pcch(7, 6, false),
    DlCcch(8, 0, false), DlDcch(9, 1, false), UlCcch(10, 2, true), UlDcch(11, 3, true)
}

internal enum class RawRecordStatus(val wire: String) {
    Converted("converted"), UnsupportedVersion("unsupported_version"), UnsupportedChannel("unsupported_channel"),
    MalformedRecord("malformed_record"), TruncatedBySource("truncated_by_source"),
    FragmentIncomplete("fragment_incomplete"), ReassemblyConflict("reassembly_conflict"), ResourceLimit("resource_limit"),
    MissingContext("missing_context"), NoParser("no_parser");

    // Keep the on-disk status vocabulary readable by older apps. The source snapshot
    // lets the reader distinguish a missing adapter from an unsupported layout.
    val indexWire: String get() = if (this == NoParser) UnsupportedVersion.wire else wire
}

internal sealed interface LteRrcResult {
    data class CompletePdu(val recordId: Long, val channel: LteRrcChannel, val bytes: ByteArray) : LteRrcResult
    data class Undecoded(val status: RawRecordStatus) : LteRrcResult
}

internal sealed interface LteRrcLayout {
    data class Pdu(val channel: LteRrcChannel) : LteRrcLayout
    data class Failure(val status: RawRecordStatus) : LteRrcLayout
}

internal object LteRrcRecord {
    const val PARSER_VERSION = "lte-v30-101-v1"
    const val HEADER_BYTES = 36

    fun parse(record: FullLogRecord): LteRrcResult {
        try { LacdArchive.validateStructure(record) } catch (_: RawArchiveException) {
            return LteRrcResult.Undecoded(RawRecordStatus.MalformedRecord)
        }
        return when (val result = layout(record)) {
            is LteRrcLayout.Pdu -> LteRrcResult.CompletePdu(record.recordId, result.channel,
                record.callbackBytes.copyOfRange(HEADER_BYTES, record.callbackBytes.size))
            is LteRrcLayout.Failure -> LteRrcResult.Undecoded(result.status)
        }
    }

    fun layout(record: FullLogRecord): LteRrcLayout {
        val raw = record.callbackBytes
        fun fail(status: RawRecordStatus) = LteRrcLayout.Failure(status)
        if (record.flags != 0 || raw.size <= 12) return fail(RawRecordStatus.MalformedRecord)
        if (record.code != 0xb0c0 || raw[12].toInt() and 255 != 30) return fail(RawRecordStatus.UnsupportedVersion)
        if (raw.size < HEADER_BYTES) return fail(RawRecordStatus.TruncatedBySource)
        val length = (raw[31].toInt() and 255) or ((raw[32].toInt() and 255) shl 8)
        val available = raw.size - HEADER_BYTES
        if (length == 0 || length < available) return fail(RawRecordStatus.MalformedRecord)
        if (length > available) return fail(RawRecordStatus.TruncatedBySource)
        val channel = LteRrcChannel.entries.firstOrNull { it.v30Number == raw[26].toInt() and 255 }
            ?: return fail(RawRecordStatus.UnsupportedChannel)
        if (length > LteRrcFrame.MAX_PDU) return fail(RawRecordStatus.ResourceLimit)
        // A fragment number alone cannot distinguish concurrent messages or SIM sources.
        if (raw[35] != 0.toByte()) return fail(RawRecordStatus.FragmentIncomplete)
        return LteRrcLayout.Pdu(channel)
    }

    fun timestampMicros(clock: RawClock, receivedBoottimeNanos: Long): Long? {
        if (clock.wallStartMillis < 0 || clock.boottimeStartNanos < 0 || receivedBoottimeNanos < clock.boottimeStartNanos) return null
        return try {
            Math.addExact(Math.multiplyExact(clock.wallStartMillis, 1000),
                (receivedBoottimeNanos - clock.boottimeStartNanos) / 1000).takeIf { it <= 4_294_967_295_999_999L }
        } catch (_: ArithmeticException) { null }
    }
}
