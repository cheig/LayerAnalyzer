package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.RawRecordStatus.*

internal object CellularLtePhy {
    private const val BODY = 12
    val adapters = mapOf(
        "qcom_lte_phy_serving_measurement" to CellularRecordAdapter(::serving),
        "qcom_lte_phy_neighbor_measurement" to CellularRecordAdapter(::neighbors),
        "qcom_lte_phy_serving_measurement_response" to LteAccessSubpacket.adapter(parse = ::response),
        "qcom_lte_phy_serving_cell" to CellularRecordAdapter(::cellInfo)
    )

    private fun entry(start: Int, length: Int, key: String, fields: List<CellularField>,
                      kind: String = "measurement", refs: List<Long> = emptyList()) =
        CellularParsedEntry(CellularByteRange(start, length, length), kind, Converted,
            messageKey = "lte.phy.$key", fields = fields, relatedRecordIds = refs)

    private fun MutableList<CellularField>.metric(name: String, raw: Int, zero: Double, unit: String) {
        add(CellularField("${name}_raw", raw))
        add(CellularField(name, zero + raw * 0.0625, unit))
    }

    private fun serving(input: CellularParserInput, emit: (CellularParsedEntry) -> Boolean) {
        val raw = input.record.callbackBytes
        val v = input.version(BODY, 1)?.toInt() ?: return fail(emit, raw, 0, TruncatedBySource)
        if (v !in 4..5) return fail(emit, raw, 0, UnsupportedVersion)
        if (raw.size < BODY + 2) return fail(emit, raw, 0, TruncatedBySource)
        val release = raw.controlU8(BODY + 1)
        val base = if (v == 4) 32 else 36
        val length = base + if (release == 1) 4 else 0
        if (raw.size < BODY + length) return fail(emit, raw, 0, TruncatedBySource)
        val earfcn = raw.controlLe(BODY + 4, if (v == 4) 2 else 4)
        val pciPriority = raw.le16(BODY + if (v == 4) 6 else 8)
        val pci = pciPriority ushr 7
        val m = BODY + base - 24
        val rsrq = raw.le32(m + 8)
        val rxlev = raw.le32(m + 16)
        val search = raw.le32(m + 20)
        val fields = buildList {
            add(CellularField("layout_version", v))
            add(CellularField("rrc_release_raw", release))
            add(CellularField("earfcn", earfcn))
            add(CellularField("pci", pci))
            add(CellularField("serving_layer_priority_raw", pciPriority and 127))
            metric("rsrp", raw.le32(m) and 4095, -180.0, "dBm")
            metric("avg_rsrp", raw.le32(m + 4) and 4095, -180.0, "dBm")
            metric("rsrq", rsrq ushr 22, -30.0, "dB")
            metric("avg_rsrq", rsrq ushr 2 and 1023, -30.0, "dB")
            metric("rssi", raw.le32(m + 12) ushr 11 and 2047, -110.0, "dBm")
            add(CellularField("q_rxlevmin_raw", rxlev ushr 26))
            add(CellularField("p_max_raw", rxlev ushr 19 and 127))
            add(CellularField("max_ue_tx_power_raw", rxlev ushr 13 and 63))
            add(CellularField("s_rxlev_raw", rxlev ushr 6 and 127))
            add(CellularField("drx_s_fail_count", rxlev and 63, "count"))
            add(CellularField("s_intra_search_raw", search ushr 26))
            add(CellularField("s_non_intra_search_raw", search ushr 20 and 63))
            if (release == 1) {
                val rel9 = raw.le32(BODY + base)
                add(CellularField("q_qual_min_raw", rel9 ushr 25))
                add(CellularField("s_qual_raw", rel9 ushr 18 and 127))
                add(CellularField("s_intra_search_q_raw", rel9 ushr 12 and 63))
                add(CellularField("s_non_intra_search_q_raw", rel9 ushr 6 and 63))
            }
        }
        val refs = if (raw.size == BODY + length) input.context.lteCellObservation(pci, earfcn, rrc = false) else emptyList()
        if (!emit(entry(BODY, length, "serving_measurement", fields, refs = refs))) return
        if (raw.size > BODY + length) fail(emit, raw, BODY + length, UnsupportedVersion)
    }

    private fun neighbors(input: CellularParserInput, emit: (CellularParsedEntry) -> Boolean) {
        val raw = input.record.callbackBytes
        val v = input.version(BODY, 1)?.toInt() ?: return fail(emit, raw, 0, TruncatedBySource)
        if (v !in 4..5) return fail(emit, raw, 0, UnsupportedVersion)
        val headerSize = if (v == 4) 8 else 12
        var offset = BODY + headerSize
        if (raw.size < offset) return fail(emit, raw, 0, TruncatedBySource)
        val release = raw.controlU8(BODY + 1)
        val earfcn = raw.controlLe(BODY + 4, if (v == 4) 2 else 4)
        val packed = raw.controlLe(BODY + if (v == 4) 6 else 8, if (v == 4) 2 else 4)
        val count = (packed ushr 6).toInt()
        val common = listOf(CellularField("layout_version", v), CellularField("rrc_release_raw", release),
            CellularField("earfcn", earfcn), CellularField("cell_count", count, "count"),
            CellularField("q_rxlevmin_raw", (packed and 63).toInt()))
        if (!emit(entry(BODY, headerSize, "neighbor_measurement", common))) return
        repeat(count) { index ->
            if (raw.size - offset < 32) return fail(emit, raw, offset, TruncatedBySource)
            val powers = raw.le32(offset)
            val levels = raw.le32(offset + 12)
            val fields = buildList {
                addAll(common)
                add(CellularField("cell_index", index))
                add(CellularField("pci", powers ushr 23))
                metric("rssi", powers ushr 12 and 2047, -110.0, "dBm")
                metric("rsrp", powers and 4095, -180.0, "dBm")
                metric("avg_rsrp", raw.le32(offset + 4) ushr 12 and 4095, -180.0, "dBm")
                metric("rsrq", raw.le32(offset + 8) ushr 12 and 1023, -30.0, "dB")
                metric("avg_rsrq", levels and 1023, -30.0, "dB")
                add(CellularField("s_rxlev_raw", levels ushr 20 and 63))
                add(CellularField("frequency_offset_raw", raw.le16(offset + 16)))
                repeat(2) { antenna ->
                    val value = raw.le32(offset + 20 + 4 * antenna)
                    add(CellularField("ant${antenna}_frame_offset_raw", value and 2047))
                    add(CellularField("ant${antenna}_sample_offset_raw", value ushr 11))
                }
                if (release == 1) add(CellularField("rel9_extension_raw", raw.controlLe(offset + 28, 4)))
            }
            if (!emit(entry(offset, 32, "neighbor_measurement", fields))) return
            offset += 32
        }
        if (offset != raw.size) fail(emit, raw, offset, UnsupportedVersion)
    }

    private fun response(packet: LteAccessSubpacket, emit: (CellularParsedEntry) -> Boolean) = with(packet) {
        versionIs(0x19, 36, 48, 50)
        val small = version == 36
        val head = take(if (small) 8 else 12)
        val earfcn = u32(head)
        val count = u16(head + 4)
        val common = buildList {
            add(CellularField("earfcn", earfcn))
            add(CellularField("cell_count", count, "count"))
            add(CellularField("valid_rx_raw", u16(head + 6)))
            if (!small) add(CellularField("rx_map_raw", u32(head + 8)))
        }
        val key = "lte.phy.serving_measurement_response"
        val stride = if (small) 128 else 140
        val lengthVerified = end - pos == count * stride
        if (!emit(entry("measurement", common, start, pos).copy(messageKey = key))) return@with
        if (count == 0) {
            if (!lengthVerified) throw LteAccessLayoutFailure(MalformedRecord, pos)
            return@with
        }
        samples(count, stride, emit, "measurement") { at ->
            val pciAndIndex = u16(at)
            val time = u16(at + 4)
            val pci = pciAndIndex and 511
            val serving = pciAndIndex and 0x1000 != 0
            val fields = buildList {
                addAll(common)
                if (small) {
                    // The MobileInsight v36 decoder fixes the bit order; SCAT cuts these words from the opposite end.
                    add(CellularField("pci", pci))
                    add(CellularField("serving_cell_index", pciAndIndex ushr 9 and 7))
                    add(CellularField("is_serving_cell", serving))
                    add(CellularField("sfn", time and 1023))
                    add(CellularField("subframe", time ushr 10 and 15))
                    metric("rsrp_rx0", (u32(at + 16) shr 10 and 4095).toInt(), -180.0, "dBm")
                    metric("rsrp_rx1", (u32(at + 20) shr 12 and 4095).toInt(), -180.0, "dBm")
                    metric("rsrp", (u32(at + 32) and 4095).toInt(), -180.0, "dBm")
                    val rsrq = u32(at + 36).toInt()
                    metric("rsrq_rx0", rsrq and 1023, -30.0, "dB")
                    metric("rsrq_rx1", rsrq ushr 20 and 1023, -30.0, "dB")
                    add(CellularField("rsrq_word_raw", u32(at + 44)))
                } else {
                    add(CellularField("cell_identity_word_raw", pciAndIndex))
                    add(CellularField("cell_time_word_raw", time))
                }
            }
            entry("measurement", fields, at, pos).copy(messageKey = key,
                status = if (small) Converted else UnsupportedVersion,
                relatedRecordIds = if (small && serving && lengthVerified)
                    input.context.lteCellObservation(pci, earfcn, rrc = false) else emptyList())
        }
    }

    private fun cellInfo(input: CellularParserInput, emit: (CellularParsedEntry) -> Boolean) {
        val raw = input.record.callbackBytes
        val v = input.version(BODY, 1)?.toInt() ?: return fail(emit, raw, 0, TruncatedBySource)
        if (v !in 1..3) return fail(emit, raw, 0, UnsupportedVersion)
        val length = if (v == 1) 32 else 36
        if (raw.size < BODY + length) return fail(emit, raw, 0, TruncatedBySource)
        val extended = if (v == 1) 0 else 4
        val packed = raw.le16(BODY + if (v == 1) 6 else 8)
        val bandwidth = raw.controlU8(BODY + 1)
        val fields = buildList {
            add(CellularField("layout_version", v))
            add(CellularField("dl_bandwidth_prbs", bandwidth, "PRB"))
            when (bandwidth) {
                6 -> 1.4; 15 -> 3.0; 25 -> 5.0; 50 -> 10.0; 75 -> 15.0; 100 -> 20.0; else -> null
            }?.let { add(CellularField("dl_bandwidth", it, "MHz")) }
            add(CellularField("sfn", raw.le16(BODY + 2)))
            add(CellularField("earfcn", raw.controlLe(BODY + 4, if (v == 1) 2 else 4)))
            add(CellularField("pci", packed ushr 7))
            add(CellularField("pbch_raw", packed ushr 6 and 1))
            add(CellularField("phich_duration_raw", packed ushr 3 and 7))
            add(CellularField("phich_resource_raw", packed and 7))
            add(CellularField("pss_raw", raw.controlLe(BODY + 8 + extended, 4)))
            add(CellularField("sss_raw", raw.controlLe(BODY + 12 + extended, 4)))
            add(CellularField("reference_time_raw", raw.controlLe(BODY + 16 + extended, 8).toULong().toString()))
            add(CellularField("mib_word_raw", raw.controlLe(BODY + 24 + extended, 4)))
            add(CellularField("frequency_offset_raw", raw.le16(BODY + 28 + extended).toShort().toInt()))
            add(CellularField("antenna_count", raw.le16(BODY + 30 + extended), "count"))
        }
        if (!emit(entry(BODY, length, "serving_cell", fields, "configuration"))) return
        if (raw.size > BODY + length) fail(emit, raw, BODY + length, UnsupportedVersion)
    }

    private fun fail(emit: (CellularParsedEntry) -> Boolean, raw: ByteArray, offset: Int, status: RawRecordStatus) {
        emit(CellularRecordParser.rawOnly(offset, raw.size - offset, status))
    }

    private fun ByteArray.le16(at: Int) = controlLe(at, 2).toInt()
    private fun ByteArray.le32(at: Int) = controlLe(at, 4).toInt()
}
