package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction
import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.Downlink
import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.Uplink

/** The DIAG source says where bytes came from; the NAS header says what bytes are visible. */
internal object CellularNasControl {
    fun parse(input: CellularParserInput, emit: (CellularParsedEntry) -> Boolean) {
        val raw = input.record.callbackBytes
        val code = input.record.code
        val eps = code < 0xb800
        val protected = input.source.parserId in setOf("qcom_eps_nas_protected", "qcom_5gs_nas_protected")
        val standaloneContainer = code == 0xb814
        val start = if (eps) 16 else 19
        fun fail(status: RawRecordStatus) { emit(input.controlFailure(status)) }
        val version = input.version(12, if (eps) 1 else 4)
        if (version == null || raw.size <= start) return fail(RawRecordStatus.TruncatedBySource)
        if (version != 1L) return fail(RawRecordStatus.UnsupportedVersion)
        val end = raw.size
        val outer = CellularByteRange(start, end - start, end - start)
        val codeDirection = if (standaloneContainer) null else if (code and 1 == 0) Downlink else Uplink
        val refs = if (eps) emptyList() else listOfNotNull(input.context.fiveGmmStateRef())
        val fields = mutableListOf(CellularField("layout_version", 1), CellularField("standard_version",
            (start - 3 until start).joinToString(".") { raw.controlU8(it).toString() }))
        if (standaloneContainer) fields += CellularField("log_representation", "plain_nas_container")

        val plainHeader: Header?
        val headerStart: Int
        val encap: CellularEncapsulation?
        val completeness: CellularCompleteness
        var direction = codeDirection
        var basis = if (direction == null) "unknown" else "log_code"
        if (protected) {
            val first = raw.controlU8(start)
            if (!eps && outer.capturedLength < 2) return fail(RawRecordStatus.TruncatedBySource)
            if (if (eps) first and 15 != 7 else first != 0x7e) return fail(RawRecordStatus.MalformedRecord)
            val sht = if (eps) first ushr 4 else raw.controlU8(start + 1)
            fields += CellularField("security_header_type", sht)
            fields += CellularField("mac_verified", false)
            if (eps && sht == 12) {
                if (code != 0xb0eb) return fail(RawRecordStatus.MalformedRecord)
                if (outer.capturedLength < 4) return fail(RawRecordStatus.TruncatedBySource)
                if (outer.capturedLength != 4) return fail(RawRecordStatus.MalformedRecord)
                fields += CellularField("security_representation", "short_service_request")
                fields += CellularField("key_set_identifier", raw.controlU8(start + 1) ushr 5)
                fields += CellularField("sequence_number", raw.controlU8(start + 1) and 31)
                fields += CellularField("short_mac", raw.controlHex(start + 2, 2))
                emit(CellularParsedEntry(outer, "protected_pdu", RawRecordStatus.Converted, CellularCompleteness.Protected,
                    direction, basis, messageKey = "lte.nas.emm.service_request", fields = fields,
                    pdus = listOf(CellularParsedPdu(outer, CellularCompleteness.Protected))))
                return
            }
            if (sht !in 1..4) return fail(if (sht == 0) RawRecordStatus.MalformedRecord else RawRecordStatus.UnsupportedVersion)
            val mac = start + if (eps) 1 else 2
            headerStart = mac + 5
            val ciphered = sht == 2 || sht == 4
            fields += CellularField("security_representation", if (ciphered) "ciphered" else "integrity_only")
            if (end <= headerStart) {
                val minimum = headerStart - start + 1
                val partial = CellularByteRange(start, minimum, outer.capturedLength)
                emit(CellularParsedEntry(partial, "partial_pdu", RawRecordStatus.TruncatedBySource,
                    CellularCompleteness.Partial, direction, basis, fields = fields,
                    pdus = listOf(CellularParsedPdu(partial, CellularCompleteness.Partial)), relatedRecordIds = refs))
                return
            }
            fields += CellularField("message_authentication_code", raw.controlHex(mac, 4))
            fields += CellularField("sequence_number", raw.controlU8(mac + 4))
            plainHeader = if (ciphered) null else plainHeader(raw, headerStart, end, eps)
            if (!ciphered && (plainHeader == null || (eps && plainHeader.family != (if (code < 0xb0ea) "esm" else "emm")) ||
                    (!eps && plainHeader.family != "mm"))) return fail(RawRecordStatus.MalformedRecord)
            // Do not hand ciphered octets to a dissector that may guess null encryption.
            encap = if (ciphered) null else CellularEncapsulation(if (eps) "nas-eps" else "nas-5gs", direction, integrityOnlyNas = true)
            completeness = CellularCompleteness.Protected
        } else {
            headerStart = start
            val sm = if (eps) code <= 0xb0e3 else code <= 0xb801
            val minimum = if (eps) (if (sm) 3 else 2) else (if (sm) 4 else 3)
            if (outer.capturedLength < minimum) return fail(RawRecordStatus.TruncatedBySource)
            val family = if (eps) (if (sm) "esm" else "emm") else (if (sm) "sm" else "mm")
            plainHeader = plainHeader(raw, start, end, eps)?.takeIf { it.family == family }
                ?: return fail(RawRecordStatus.MalformedRecord)
            if (standaloneContainer) {
                direction = transportDirection(plainHeader)
                if (direction != null) basis = "nas_transport_message_type"
            }
            encap = CellularEncapsulation(if (eps) "nas-eps_plain" else "nas-5gs", direction)
            completeness = CellularCompleteness.Complete
        }
        val child = plainHeader?.let { transportPayload(raw, headerStart, end, it, direction, basis, start, refs) }
        plainHeader?.let {
            fields += CellularField("nas_message_family", it.family)
            fields += CellularField("nas_message_type", it.type)
            if (headerStart != start) fields += CellularField("visible_nas_offset", headerStart)
        }
        val status = child?.status ?: RawRecordStatus.Converted
        if (!protected && status != RawRecordStatus.Converted && "partial_pdu" !in input.source.contentKinds) return fail(status)
        val mainCompleteness = if (status == RawRecordStatus.Converted || protected) completeness else CellularCompleteness.Partial
        val main = CellularParsedEntry(outer, when {
            protected -> "protected_pdu"
            status != RawRecordStatus.Converted -> "partial_pdu"
            else -> "complete_pdu"
        }, status, mainCompleteness,
            direction, basis, messageKey = plainHeader?.key, fields = fields,
            pdus = listOf(CellularParsedPdu(outer, mainCompleteness, encap.takeIf { status == RawRecordStatus.Converted })), relatedRecordIds = refs)
        if (emit(main) && child != null && child.contentKind in input.source.contentKinds) emit(child)
    }

    private data class Header(val eps: Boolean, val family: String, val type: Int) {
        val key get() = "${if (eps) "lte" else "nr"}.nas.$family.${type.toString(16).padStart(2, '0')}"
    }

    private fun plainHeader(raw: ByteArray, start: Int, end: Int, eps: Boolean): Header? {
        if (start >= end) return null
        val first = raw.controlU8(start)
        val size = end - start
        return when {
            eps && first == 7 && size >= 2 -> Header(true, "emm", raw.controlU8(start + 1))
            eps && first and 15 == 2 && size >= 3 -> Header(true, "esm", raw.controlU8(start + 2))
            !eps && first == 0x7e && size >= 3 && raw.controlU8(start + 1) == 0 -> Header(false, "mm", raw.controlU8(start + 2))
            !eps && first == 0x2e && size >= 4 -> Header(false, "sm", raw.controlU8(start + 3))
            else -> null
        }
    }

    private fun transportDirection(header: Header): Direction? = when {
        !header.eps && header.family == "mm" && header.type == 0x67 -> Uplink
        !header.eps && header.family == "mm" && header.type == 0x68 -> Downlink
        header.eps && header.family == "emm" && header.type in listOf(0x63, 0x69) -> Uplink
        header.eps && header.family == "emm" && header.type in listOf(0x62, 0x68) -> Downlink
        else -> null
    }

    // Only the mandatory LV/LV-E field has a proven offset here. Optional NAS IEs stay in Wireshark's tree.
    private fun transportPayload(raw: ByteArray, start: Int, end: Int, header: Header, direction: Direction?, basis: String,
                                 ownerStart: Int, refs: List<Long>): CellularParsedEntry? {
        val transportDirection = transportDirection(header) ?: return null
        val epsSms = header.eps && header.type in listOf(0x62, 0x63)
        val value = start + when {
            epsSms -> 3
            header.eps -> 5
            else -> 6
        }
        val fields = mutableListOf(CellularField("parent_byte_offset", ownerStart), CellularField("carrier_nas_message_type", header.type))
        val lengthOffset = value - if (epsSms) 1 else 2
        val type = if (epsSms) 2 else if (lengthOffset > end || lengthOffset <= start) null
            else raw.controlU8(lengthOffset - 1).let { if (header.eps) it else it and 15 }
        type?.let { fields += CellularField("container_type", it) }
        val length = if (value > end) null else if (epsSms) raw.controlU8(lengthOffset)
            else (raw.controlU8(lengthOffset) shl 8) or raw.controlU8(lengthOffset + 1)
        val payload = minOf(value, end)
        val range = CellularByteRange(payload, length ?: 0, minOf(end - payload, length ?: 0))
        val sm = !header.eps && type == 1 && length != null && length <= end - payload
        val innerSm = if (sm) plainHeader(raw, payload, payload + length!!, false)?.takeIf { it.family == "sm" } else null
        val status = when {
            direction != null && direction != transportDirection -> RawRecordStatus.MalformedRecord
            length == null || length > end - payload -> RawRecordStatus.TruncatedBySource
            length == 0 || (sm && innerSm == null) -> RawRecordStatus.MalformedRecord
            else -> RawRecordStatus.Converted
        }
        val key = when {
            status != RawRecordStatus.Converted -> null
            innerSm != null -> innerSm.key
            epsSms || (!header.eps && type == 2) -> "nas.container.sms"
            (header.eps && type == 1) || (!header.eps && type == 3) -> "nas.container.lpp"
            else -> "nas.container.unknown"
        }
        val complete = status == RawRecordStatus.Converted
        val completeness = if (complete) CellularCompleteness.Complete else CellularCompleteness.Partial
        return CellularParsedEntry(range, if (complete) "complete_pdu" else "partial_pdu", status, completeness, direction, basis,
            messageKey = key, fields = fields, pdus = listOf(CellularParsedPdu(range, completeness)), relatedRecordIds = refs)
    }
}
