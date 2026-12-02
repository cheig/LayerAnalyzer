package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction

/** Code-specific, unversioned layouts. See layouts/gsm-umts.json for evidence and gaps. */
internal object CellularLegacyRadio {
    private const val BODY = 12
    private val ul = Direction.Uplink
    private val dl = Direction.Downlink

    val adapters = mapOf(
        "qcom_gsm_rr_signaling" to single(0x512f) { gsm(it, false) },
        "qcom_gsm_rr_signaling_dsds" to single(0x5b2f) { gsm(it, true) },
        "qcom_gprs_mac" to single(0x5226, ::mac),
        "qcom_gprs_nas_ota" to single(0x5230) { nas(it, gprs = true) },
        "qcom_umts_rrc_signaling" to single(0x412f, ::rrc),
        "qcom_umts_nas_ota" to CellularRecordAdapter { input, emit ->
            if (input.record.code != 0x713a) emit(fail(input.record.callbackBytes, RawRecordStatus.UnsupportedVersion))
            else {
                val entry = nas(input.record.callbackBytes)
                val refs = if (entry.status == RawRecordStatus.Converted) input.context.umtsMobilityEventRefs() else emptyList()
                emit(entry.copy(fields = entry.fields + refs.map { (name, id) -> field(name, id) },
                    relatedRecordIds = refs.map { it.second }))
            }
        },
        "qcom_umts_nas_ota_dsds" to single(0x7b3a) { nas(it, dsds = true) },
        "qcom_umts_rlc_am_signaling_dl" to signaling(0x4135, dl),
        "qcom_umts_rlc_am_signaling_ul" to signaling(0x413c, ul),
        "qcom_umts_rlc_am_control_ul" to single(0x4145) { control(it, ul) },
        "qcom_umts_rlc_am_control_dl" to single(0x4146) { control(it, dl) },
        "qcom_umts_nas_gmm_state" to mobilityEvent(0x7130) { mobility(it, "gmm") },
        "qcom_umts_nas_mm_state" to mobilityEvent(0x7131) { mobility(it, "mm") },
        "qcom_umts_nas_mm_registration" to mobilityEvent(0x7135, ::registration),
        "qcom_umts_rrc_state" to single(0x4125) { state(it, 1) {
            val value = u8(BODY)
            listOfNotNull(field("rrc_state", value), rrcStates.getOrNull(value)?.let { field("rrc_state_name", it) })
        } },
        "qcom_umts_rrc_serving_cell" to single(0x4127, ::servingCell)
    )

    private val gsmChannels = listOf("dcch", "bcch", "rach", "ccch", "sacch", "sdcch", "facch")
    private val families = mapOf(3 to "cc", 5 to "mm", 6 to "rr", 8 to "gmm", 9 to "sms", 10 to "sm", 11 to "ss")
    private val gsmFamilies = setOf(3, 5, 6, 9, 11)
    private val packetFamilies = setOf(8, 10)
    private val nasFamilies = (gsmFamilies - 6) + packetFamilies
    private val rrcStates = listOf("disconnected", "connecting", "cell_fach", "cell_dch", "cell_pch", "ura_pch")

    private fun gsm(raw: ByteArray, dsds: Boolean): CellularParsedEntry {
        val header = BODY + if (dsds) 1 else 0
        val radio = if (dsds) raw.getOrNull(BODY)?.toInt()?.and(255) else null
        val start = header + 3
        if (raw.size < start) return fail(raw, RawRecordStatus.TruncatedBySource, radio = radio)
        val channel = raw.u8(header) and 0x7f
        val direction = directionBit(raw.u8(header))
        val meta = Meta(direction, "log_direction_bit", gsmChannels.getOrNull(channel), fields = listOf(
            field("channel_id", channel), field("log_message_type", raw.u8(header + 1))), radio = radio)
        val length = raw.u8(header + 2)
        bounded(raw, start, length, meta)?.let { return it }
        return when (channel) {
            0, 4 -> l3(raw, start, meta, gsmFamilies, "gsm")
            1, 3 -> {
                // BCCH/CCCH already carry the pseudo-length octet; never manufacture LAPDm.
                if (direction != dl || length < 3 || raw.u8(start) and 3 != 1 || raw.u8(start) ushr 2 !in 2 until length)
                    return fail(raw, RawRecordStatus.MalformedRecord, radio = radio)
                l3(raw, start, meta, setOf(6), "gsm", "gsm_a_ccch", start + 1)
            }
            2 -> if (direction == ul && length == 1) payload(raw, start, length,
                meta.copy(key = "gsm.rr.channel_request")) else fail(raw, RawRecordStatus.UnsupportedChannel, radio = radio)
            else -> fail(raw, RawRecordStatus.UnsupportedChannel, radio = radio)
        }
    }

    private fun mac(raw: ByteArray): CellularParsedEntry {
        val start = BODY + 3
        if (raw.size < start) return fail(raw, RawRecordStatus.TruncatedBySource)
        val direction = directionBit(raw.u8(BODY))
        val channel = raw.u8(BODY) and 0x7f
        val meta = Meta(direction, "log_direction_bit", "pacch".takeIf { channel == 3 }, fields = listOf(
            field("channel_id", channel), field("log_message_type", raw.u8(BODY + 1))))
        val length = raw.u8(BODY + 2)
        bounded(raw, start, length, meta)?.let { return it }
        if (channel != 3) return fail(raw, RawRecordStatus.UnsupportedChannel)
        val type = raw.u8(start) ushr 6
        val control = type == 1 || direction == dl && type == 2
        val classified = meta.copy(key = "gprs.mac.control".takeIf { control },
            fields = meta.fields + field("mac_payload_type", type))
        // Only complete 23-octet control blocks; do not fill omitted padding.
        return if (length == 23 && control) payload(raw, start, length, classified,
            if (direction == ul) "gsm_rlcmac_ul" else "gsm_rlcmac_dl")
        else payload(raw, start, length, classified, status = RawRecordStatus.UnsupportedVersion)
    }

    private fun nas(raw: ByteArray, gprs: Boolean = false, dsds: Boolean = false): CellularParsedEntry {
        val header = BODY + if (dsds) 1 else 0
        val radio = if (dsds) raw.getOrNull(BODY)?.toInt()?.and(255) else null
        val start = header + if (gprs) 4 else 5
        if (raw.size < start) return fail(raw, RawRecordStatus.TruncatedBySource, radio = radio)
        val direction = when (raw.u8(header)) {
            0 -> if (gprs) ul else dl
            1 -> if (gprs) dl else ul
            else -> return fail(raw, RawRecordStatus.MalformedRecord, radio = radio)
        }
        val meta = Meta(direction, "log_direction", fields = if (gprs)
            listOf(field("log_message_type", raw.u8(header + 1))) else emptyList(), radio = radio)
        val length = if (gprs) raw.u16(header + 2).toLong() else raw.u32(header + 1)
        if (length > 65535) return fail(raw, RawRecordStatus.MalformedRecord, radio = radio)
        bounded(raw, start, length.toInt(), meta)?.let { return it }
        return l3(raw, start, meta, if (gprs) packetFamilies else nasFamilies, if (gprs) "gprs" else "umts")
    }

    private fun l3(raw: ByteArray, start: Int, meta: Meta, allowed: Set<Int>, rat: String,
                   dissector: String = "gsm_a_dtap", l3Start: Int = start): CellularParsedEntry {
        if (raw.size - l3Start < 2) return fail(raw, RawRecordStatus.MalformedRecord, radio = meta.radio)
        val first = raw.u8(l3Start)
        val pd = first and 15
        val hasTi = pd == 3 || pd == 9 || pd == 10 || pd == 11
        val typeOffset = l3Start + if (hasTi && first and 0x70 == 0x70) 2 else 1
        if (typeOffset >= raw.size || dissector == "gsm_a_ccch" && first and 0xf0 != 0)
            return fail(raw, RawRecordStatus.MalformedRecord, radio = meta.radio)
        val mask = if (pd == 3 || pd == 5 || pd == 11) 0x3f else 0xff
        val type = raw.u8(typeOffset) and mask
        val classified = meta.copy(fields = meta.fields + listOf(field("protocol_discriminator", pd), field("message_type", type)))
        if (pd !in allowed) return payload(raw, start, raw.size - start, classified, status = RawRecordStatus.UnsupportedChannel)
        return payload(raw, start, raw.size - start,
            classified.copy(key = "$rat.${families.getValue(pd)}.${type.toString(16).padStart(2, '0')}"), dissector)
    }

    private val rrcChannels = listOf("ul.ccch", "ul.dcch", "dl.ccch", "dl.dcch", "bcch.bch", "bcch.fach", "pcch", "mcch", "msch")
    private val completeSibs = setOf(1, 2, 3, 5, 7, 11, 12, 19)

    private fun rrc(raw: ByteArray): CellularParsedEntry {
        val start = BODY + 4
        if (raw.size < start) return fail(raw, RawRecordStatus.TruncatedBySource)
        val channel = raw.u8(BODY)
        val length = raw.u16(BODY + 2)
        val base = Meta(if (channel in 0..1) ul else dl, "log_channel", fields = listOf(
            field("channel_id", channel), field("radio_bearer_id", raw.u8(BODY + 1))))
        val standard = rrcChannels.getOrNull(channel)
        if (standard != null) {
            val meta = base.copy(channel = standard, key = "umts.rrc.$standard")
            bounded(raw, start, length, meta)?.let { return it }
            return payload(raw, start, length, meta, "rrc.$standard")
        }
        // MobileInsight includes the leading SIB type in the declared length for these forms.
        if (channel != 9 && channel != 0xfe) return fail(raw, RawRecordStatus.UnsupportedChannel)
        if (length < 2) return fail(raw, RawRecordStatus.MalformedRecord)
        if (raw.size == start) return fail(raw, RawRecordStatus.TruncatedBySource)
        val sib = raw.u8(start)
        val name = when {
            channel == 9 && sib == 0x43 -> "sib19"
            channel == 0xfe && sib == 0 -> "mib"
            channel == 0xfe && sib in completeSibs -> "sib$sib"
            else -> return fail(raw, RawRecordStatus.UnsupportedChannel)
        }
        val meta = base.copy(channel = "sib", key = "umts.rrc.$name", fields = base.fields + field("sib_type", sib))
        bounded(raw, start + 1, length - 1, meta)?.let { return it }
        return payload(raw, start + 1, length - 1, meta, "rrc.si.$name")
    }

    private fun signaling(code: Int, direction: Direction) = CellularRecordAdapter { input, emit ->
        val raw = input.record.callbackBytes
        if (input.record.code != code || raw.size <= BODY) {
            emit(fail(raw, if (input.record.code != code) RawRecordStatus.UnsupportedVersion else RawRecordStatus.TruncatedBySource))
            return@CellularRecordAdapter
        }
        val samples = raw.u8(BODY)
        var cursor = BODY + 1
        repeat(samples) {
            if (raw.size - cursor < 5) {
                emit(fail(raw, RawRecordStatus.TruncatedBySource, cursor))
                return@CellularRecordAdapter
            }
            val bits = raw.u16(cursor + 3)
            val length = (bits + 7) / 8
            val start = cursor + 5
            if (length == 0) {
                emit(fail(raw, RawRecordStatus.MalformedRecord, cursor))
                return@CellularRecordAdapter
            }
            val meta = rlcMeta(direction, "signaling", listOf(field("sample_count", samples), field("lcid", raw.u8(cursor)),
                field("reported_pdu_count", raw.u16(cursor + 1)), field("declared_bit_length", bits, "bits")))
            val truncated = length > raw.size - start
            if (!emit(payload(raw, start, length, meta, status = if (truncated) RawRecordStatus.TruncatedBySource else RawRecordStatus.Converted)) || truncated)
                return@CellularRecordAdapter
            cursor = start + length
        }
        if (samples == 0 || cursor != raw.size) emit(fail(raw, RawRecordStatus.MalformedRecord, cursor))
    }

    private fun control(raw: ByteArray, direction: Direction): CellularParsedEntry {
        val start = BODY + 3
        if (raw.size < start) return fail(raw, RawRecordStatus.TruncatedBySource)
        val length = raw.u16(BODY + 1)
        val meta = rlcMeta(direction, "control", listOf(field("lcid", raw.u8(BODY))))
        bounded(raw, start, length, meta)?.let { return it }
        return payload(raw, start, length, meta)
    }

    private fun rlcMeta(direction: Direction, kind: String, fields: List<CellularField>) =
        Meta(direction, "log_code", "am", "umts.rlc.am.$kind", fields + field("mode", "am"))

    private fun mobility(raw: ByteArray, family: String) = state(raw, 3) {
        listOf(field("${family}_state", u8(BODY)), field("${family}_substate", u8(BODY + 1)),
            field("${family}_update_status", u8(BODY + 2)))
    }

    private fun registration(raw: ByteArray) = state(raw, 13) {
        listOf(field("network_operation_mode", u8(BODY)), field("service_type", u8(BODY + 1)),
            field("plmn_raw", hex(BODY + 2, 3)), field("lac", u16(BODY + 5)), field("rac", u8(BODY + 7)),
            field("available_plmn_count", u8(BODY + 8)), field("csg", u32(BODY + 9)))
    }

    private fun servingCell(raw: ByteArray) = state(raw, 32, "configuration") {
        listOf(field("ul_uarfcn", u32(BODY)), field("dl_uarfcn", u32(BODY + 4)), field("cell_id", u32(BODY + 8)),
            field("ura_id", u8(BODY + 12)), field("allowed_call_access", u8(BODY + 15)),
            field("psc_raw", u16(BODY + 16)), field("psc", u16(BODY + 16) ushr 4),
            field("plmn_raw", hex(BODY + 18, 6)), field("lac", u32(BODY + 24)), field("rac", u32(BODY + 28)))
    }

    private fun state(raw: ByteArray, length: Int, kind: String = "state_event", fields: ByteArray.() -> List<CellularField>): CellularParsedEntry {
        if (raw.size < BODY + length) return fail(raw, RawRecordStatus.TruncatedBySource)
        if (raw.size != BODY + length) return fail(raw, RawRecordStatus.UnsupportedVersion)
        return CellularParsedEntry(CellularByteRange(BODY, length, length), kind, RawRecordStatus.Converted, fields = raw.fields())
    }

    private data class Meta(val direction: Direction, val basis: String, val channel: String? = null,
                            val key: String? = null, val fields: List<CellularField> = emptyList(), val radio: Int? = null)

    private fun bounded(raw: ByteArray, start: Int, length: Int, meta: Meta): CellularParsedEntry? = when {
        length == 0 || length < raw.size - start -> fail(raw, RawRecordStatus.MalformedRecord, radio = meta.radio)
        length > raw.size - start -> payload(raw, start, length, meta, status = RawRecordStatus.TruncatedBySource)
        else -> null
    }

    private fun payload(raw: ByteArray, start: Int, length: Int, meta: Meta, dissector: String? = null,
                        status: RawRecordStatus = RawRecordStatus.Converted): CellularParsedEntry {
        val range = CellularByteRange(start, length, minOf(length, raw.size - start))
        val completeness = if (dissector == null) CellularCompleteness.Partial else CellularCompleteness.Complete
        val plan = dissector?.let { CellularEncapsulation(it, meta.direction) }
        return CellularParsedEntry(range, if (plan == null) "partial_pdu" else "complete_pdu", status, completeness,
            meta.direction, meta.basis, meta.channel, meta.key, meta.fields, pdus = listOf(CellularParsedPdu(range, completeness, plan)),
            logRadioId = meta.radio)
    }

    private fun single(code: Int, parse: (ByteArray) -> CellularParsedEntry) = CellularRecordAdapter { input, emit ->
        val raw = input.record.callbackBytes
        emit(if (input.record.code == code) parse(raw) else fail(raw, RawRecordStatus.UnsupportedVersion))
    }

    private fun mobilityEvent(code: Int, parse: (ByteArray) -> CellularParsedEntry) = CellularRecordAdapter { input, emit ->
        val raw = input.record.callbackBytes
        val entry = if (input.record.code == code) parse(raw) else fail(raw, RawRecordStatus.UnsupportedVersion)
        if (emit(entry) && entry.status == RawRecordStatus.Converted) input.context.rememberUmtsMobilityEvent()
    }

    private fun fail(raw: ByteArray, status: RawRecordStatus, start: Int = 0, radio: Int? = null) =
        CellularRecordParser.rawOnly(start, raw.size - start, status).copy(logRadioId = radio)
    private fun field(name: String, value: Any, unit: String? = null) = CellularField(name, value, unit)
    private fun directionBit(value: Int) = if (value and 0x80 == 0) ul else dl
    private fun ByteArray.u8(at: Int) = this[at].toInt() and 255
    private fun ByteArray.u16(at: Int) = u8(at) or (u8(at + 1) shl 8)
    private fun ByteArray.u32(at: Int) = u16(at).toLong() or (u16(at + 2).toLong() shl 16)
    private fun ByteArray.hex(at: Int, size: Int) = (at until at + size).joinToString("") { u8(it).toString(16).padStart(2, '0') }
}
