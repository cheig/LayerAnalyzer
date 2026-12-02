package com.example.layanalyzer.capture.cellular

import java.nio.ByteBuffer

/** Fixed DIAG layouts; unknown or incomplete records stay in the raw archive. */
internal object CellularUpperPdu {
    const val PARSER_VERSION = "cellular-upper-pdu-v4"

    // Wireshark P2P_DIR_SENT/RECV, relative to the captured handset.
    enum class Direction(val p2p: Int) { Uplink(0), Downlink(1) }

    sealed interface Result {
        data class Pdu(val dissector: String, val bytes: ByteArray, val direction: Direction? = null,
                       val framePrefix: List<Byte> = emptyList()) : Result
        data class Unconverted(val status: RawRecordStatus) : Result
    }

    private val sipRequest = Regex("[A-Za-z0-9.!%*_+`'~-]+ [!-~]+ SIP/2\\.0")
    private val sipResponse = Regex("SIP/2\\.0 [1-6][0-9]{2} [ -~]*")

    /** Single-PDU projection for the existing live preview and detail decoder. */
    fun parse(record: FullLogRecord): Result = parse(CellularRecordParser().parse(record))

    fun parse(result: CellularParseResult): Result {
        if (result.status != RawRecordStatus.Converted) return Result.Unconverted(result.status)
        return result.singleEncapsulatedPdu()?.upperPdu(result.record)
            ?: Result.Unconverted(RawRecordStatus.ResourceLimit)
    }

    val adapters: Map<String, CellularRecordAdapter> = mapOf(
        "qcom_lte_rrc_ota" to single(0xb0c0) { CellularRrcControl.parse(it, isNr = false) },
        "qcom_nr_rrc_ota" to single(0xb821) { CellularRrcControl.parse(it, isNr = true) },
        "qcom_ims_sip" to single(0x156e) { sip(it) },
        "qcom_eps_nas_plain" to nas(0xb0e2, 0xb0e3, 0xb0ec, 0xb0ed),
        "qcom_eps_nas_protected" to nas(0xb0e0, 0xb0e1, 0xb0ea, 0xb0eb),
        "qcom_5gs_nas_plain" to nas(0xb800, 0xb801, 0xb80a, 0xb80b),
        "qcom_5gs_nas_protected" to nas(0xb808, 0xb809),
        "qcom_5gs_nas_container" to nas(0xb814),
        "qcom_lte_rrc_mib" to single(0xb0c1, parse = CellularControlFields::parse),
        "qcom_lte_rrc_serving_cell" to single(0xb0c2, parse = CellularControlFields::parse),
        "qcom_nr_rrc_mib" to single(0xb822, parse = CellularControlFields::parse),
        "qcom_nr_rrc_serving_cell" to single(0xb823, parse = CellularControlFields::parse),
        "qcom_nr_nas_mm_state" to single(0xb80c, parse = CellularControlFields::parse)
    ) + CellularLegacyRadio.adapters + LteMacRecords.adapters + LteBearerRecords.adapters + LteBearerStatistics.adapters +
        NrAccessRecords.adapters + CellularCdmaEvdo.adapters + CellularLtePhy.adapters + CellularImsEvents.adapters

    private fun single(vararg codes: Int, parse: (CellularParserInput) -> CellularParsedEntry) = CellularRecordAdapter { input, emit ->
        emit(if (input.record.code in codes) parse(input) else unsupported(input.record.callbackBytes))
    }

    private fun nas(vararg codes: Int) = CellularRecordAdapter { input, emit ->
        if (input.record.code in codes) CellularNasControl.parse(input, emit)
        else emit(unsupported(input.record.callbackBytes))
    }

    fun frame(pdu: Result.Pdu): ByteArray? {
        val name = pdu.dissector.toByteArray(Charsets.US_ASCII)
        val padded = (name.size + 3) and -4
        val total = 8 + padded + (if (pdu.direction == null) 0 else 8) + pdu.framePrefix.size + pdu.bytes.size
        if (total > 65535) return null
        return ByteBuffer.allocate(total).apply {
            putShort(12).putShort(padded.toShort()).put(name) // EXP_PDU_TAG_DISSECTOR_NAME
            position(4 + padded)
            pdu.direction?.let { putShort(35).putShort(4).putInt(it.p2p) } // EXP_PDU_TAG_P2P_DIRECTION
            putInt(0)
            pdu.framePrefix.forEach { put(it) }
            put(pdu.bytes)
        }.array()
    }


    private fun sip(input: CellularParserInput): CellularParsedEntry {
        val raw = input.record.callbackBytes
        if (raw.size < 28) return truncated(raw)
        if (input.version(12, 1) != 1L) return unsupported(raw)
        val idLength = raw.u8(15)
        val start = 28 + idLength
        val declared = raw.u16(16)
        val logged = raw.u16(18)
        if (start + logged > raw.size) return truncated(raw)
        if (idLength == 0 || logged < 2 || start + logged != raw.size || raw[start - 1] != 0.toByte()) return malformed(raw)
        if (raw.last() != 0.toByte()) return truncated(raw)
        // Observed v1 firmware counts the final NUL only in logged length. Older v1 counts it in both.
        if (declared != logged && declared != logged - 1) return truncated(raw)
        val end = raw.lastIndex
        var separator = start
        while (separator + 3 < end && !(raw[separator] == 13.toByte() && raw[separator + 1] == 10.toByte() &&
                raw[separator + 2] == 13.toByte() && raw[separator + 3] == 10.toByte())) separator++
        if (separator + 3 >= end) return truncated(raw)
        val lines = raw.decodeToString(start, separator).split("\r\n")
        val first = lines.first()
        if (!sipRequest.matches(first) && !sipResponse.matches(first)) return malformed(raw)
        var bodyLength: Int? = null
        var callId: String? = null
        var callIdCount = 0
        var lastHeaderWasCallId = false
        for (line in lines.drop(1)) {
            if (line.startsWith(' ') || line.startsWith('\t')) {
                if (lastHeaderWasCallId) callId = null
                continue
            }
            val colon = line.indexOf(':')
            if (colon <= 0) return malformed(raw)
            val key = line.substring(0, colon).trim()
            lastHeaderWasCallId = key.equals("Call-ID", true) || key.equals("i", true)
            if (lastHeaderWasCallId) {
                callIdCount++
                callId = line.substring(colon + 1).trim(' ', '\t').takeIf { value ->
                    value.length in 1..255 && value.all { it in '!'..'~' }
                }
            }
            if (!key.equals("Content-Length", true) && !key.equals("l", true)) continue
            if (bodyLength != null) return malformed(raw)
            val value = line.substring(colon + 1).trim()
            if (value.isEmpty() || value.any { it !in '0'..'9' }) return malformed(raw)
            bodyLength = value.toIntOrNull() ?: return malformed(raw)
        }
        val available = end - (separator + 4)
        if ((bodyLength ?: 0) > available) return truncated(raw)
        if ((bodyLength ?: 0) != available) return malformed(raw)
        val range = CellularByteRange(start, end - start, end - start)
        val observedCallId = callId?.takeIf { callIdCount == 1 }
        return CellularParsedEntry(range, "complete_pdu", RawRecordStatus.Converted, CellularCompleteness.Complete,
            fields = observedCallId?.let { listOf(CellularField("call_id", it)) }.orEmpty(),
            pdus = listOf(CellularParsedPdu(range, CellularCompleteness.Complete, CellularEncapsulation("sip"))),
            relatedRecordIds = observedCallId?.let { input.context.imsObservation(it, sip = true) }.orEmpty())
    }

    private fun ByteArray.u8(at: Int) = this[at].toInt() and 255
    private fun ByteArray.u16(at: Int) = u8(at) or (u8(at + 1) shl 8)
    private fun failed(raw: ByteArray, status: RawRecordStatus) = CellularRecordParser.rawOnly(0, raw.size, status)
    private fun malformed(raw: ByteArray) = failed(raw, RawRecordStatus.MalformedRecord)
    private fun unsupported(raw: ByteArray) = failed(raw, RawRecordStatus.UnsupportedVersion)
    private fun truncated(raw: ByteArray) = failed(raw, RawRecordStatus.TruncatedBySource)
}
