package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularCompleteness.*

internal object LteBearerRecords {
    private val config = LteAccessSubpacket.adapter(configuration = true) { config(it) }
    private val rlc = LteAccessSubpacket.adapter { rlcPdus(it) }
    private val summary = LteAccessSubpacket.adapter { pdcpSummaries(it) }
    private val secured = LteAccessSubpacket.adapter { pdcpSecured(it) }

    val adapters = buildMap {
        for (direction in listOf("dl", "ul")) {
            put("qcom_lte_rlc_config_$direction", config)
            put("qcom_lte_rlc_am_all_pdu_$direction", rlc)
            put("qcom_lte_pdcp_config_$direction", config)
            put("qcom_lte_pdcp_control_pdu_$direction", summary)
            put("qcom_lte_pdcp_cipher_data_pdu_$direction", secured)
            put("qcom_lte_pdcp_srb_integrity_pdu_$direction", secured)
        }
        put("qcom_lte_pdcp_data_pdu_ul", summary)
    }

    private fun LteAccessSubpacket.config(emit: (CellularParsedEntry) -> Boolean) {
        val layer = input.source.layer
        val dir = input.source.direction
        val dl = dir == "downlink"
        val pdcp = layer == "pdcp"
        if (pdcp) {
            if (dl) versionIs(0xc0, 2, 4, 24) else versionIs(0xc1, 2, 3, 24)
        } else {
            if (dl) versionIs(0x40, 1, 2) else versionIs(0x45, 1, 3)
        }
        val h = take(if (pdcp) 8 else 2)
        val reason = u8(h)
        val max = u8(pos - 1)
        val released = u8(take(1))
        checkLayout(released <= max)
        val releasedAt = take(max)
        val changed = u8(take(1))
        checkLayout(changed <= max)
        val changedAt = take(2 * max)
        val count = u8(take(1))
        val activeAt = pos
        val stride = when {
            pdcp && dl -> 13
            pdcp -> if (version == 2) 14 else 20
            dl -> if (version == 1) 9 else 10
            else -> if (version == 1) 14 else 15
        }
        take(count * stride)
        finish()

        val active = linkedMapOf<Int, List<CellularField>>()
        val entries = List(count) { index ->
            val at = activeAt + index * stride
            val rbIndex = u8(at + if (pdcp) 1 else 3)
            val mode = u8(at + if (pdcp) 3 else 0)
            val fields = buildList {
                add(CellularField("bearer_config_index", rbIndex))
                add(CellularField("bearer_id", u8(at + if (pdcp) 0 else 2)))
                add(CellularField("bearer_mode_raw", mode))
                add(CellularField("bearer_type_raw", u8(at + 4)))
                if (pdcp) {
                    add(CellularField("sn_length", u8(at + 5), "bits"))
                    add(CellularField("srb_cipher_algorithm_raw", u8(h + 1)))
                    add(CellularField("srb_integrity_algorithm_raw", u8(h + 3)))
                    add(CellularField("drb_cipher_algorithm_raw", u8(h + 5)))
                    if (dl && version != 4 || !dl && version == 2) {
                        add(CellularField("rohc_enabled_raw", u8(at + if (dl) 8 else 9)))
                    } else {
                        add(CellularField("compression_type_raw", u8(at + if (dl) 7 else 8)))
                    }
                } else {
                    add(CellularField("lcid", u8(at + 1)))
                    if (version != 1 || mode == 1) {
                        add(CellularField("sn_length", if (version == 1) 10 else u8(at + stride - 1), "bits"))
                    }
                    add(if (dl) CellularField("reordering_timer", u16(at + 5), "ms") else
                        CellularField("poll_retransmit_timer", u16(at + 11), "ms"))
                }
            }
            checkLayout(active.put(rbIndex, fields) == null)
            entry("configuration", fields, at, at + stride)
        }
        // A validated active array replaces the old generation. Do not keep released indices.
        val releasedIds = List(released) { u8(releasedAt + it) }
        val changedIds = List(changed) { u8(changedAt + 2 * it) }
        val fields = listOf(CellularField("reason_raw", reason), CellularField("released_count", released),
            CellularField("released_indices", releasedIds.joinToString(",")), CellularField("changed_count", changed),
            CellularField("changed_indices", changedIds.joinToString(",")), CellularField("active_bearer_count", count))
        if (!emit(entry("configuration", fields, start, activeAt))) return
        for (item in entries) if (!emit(item)) return
        // RLC reason 8 is radio-link failure, not an active configuration.
        active.keys.removeAll(releasedIds.toSet() - changedIds.toSet())
        input.context.replaceLteBearers(layer, dir, if (!pdcp && reason and 8 != 0) emptyMap() else active)
    }

    private fun LteAccessSubpacket.rlcPdus(emit: (CellularParsedEntry) -> Boolean) {
        val dl = input.source.direction == "downlink"
        if (dl) versionIs(0x41, 3, 4) else versionIs(0x46, 3, 4)
        val h = take(if (dl) 16 else 20)
        val index = u8(h)
        val mode = u8(h + 1)
        val snBits = u8(h + 2)
        val cfg = bearer(index, mode, snBits)
        samples(u16(pos - 2), 7, emit) { from ->
            val declared = u16(from + 2)
            val logged = u16(from + 4)
            checkLayout(logged in 2..declared)
            val payload = take(logged) // logged_bytes includes the first two RLC octets.
            val fields = bearerFields(index, mode, snBits) + frameTime(from) + buildList {
                if (mode == 1 && snBits == 10) {
                    val first = u8(payload)
                    val second = u8(payload + 1)
                    val data = first and 0x80 != 0
                    add(CellularField("pdu_type", if (data) "data" else "control"))
                    if (data) {
                        add(CellularField("sequence_number", ((first and 3) shl 8) or second))
                        add(CellularField("resegmented", first and 0x40 != 0))
                        add(CellularField("poll", first and 0x20 != 0))
                    } else if (first and 0x70 == 0) {
                        add(CellularField("ack_sequence_number", ((first and 15) shl 6) or (second ushr 2)))
                    }
                }
            }
            val representation = when {
                logged == declared -> Complete
                logged == 2 -> HeaderOnly
                else -> Partial
            }
            val encap = if (representation == Complete && mode == 1 && snBits == 10) srbFrame(cfg) else null
            pdu(from, payload, declared, logged, fields, representation, cfg,
                if (representation == Complete && encap == null) RawRecordStatus.MissingContext else RawRecordStatus.Converted,
                encap)
        }
    }

    private fun LteAccessSubpacket.pdcpSummaries(emit: (CellularParsedEntry) -> Boolean) {
        val data = input.record.code == 0xb0b1
        if (data) versionIs(0xc2, 1) else versionIs(0xc2, 1, 24)
        val wideCount = data || version == 24
        val h = take(if (wideCount) 5 else 4)
        val index = u8(h)
        val mode = u8(h + 1)
        val snBits = u8(h + 2)
        val cfg = bearer(index, mode, snBits)
        val count = if (wideCount) u16(h + 3) else u8(h + 3)
        samples(count, if (wideCount) 9 else 8, emit) { from ->
            val fields = bearerFields(index, mode, snBits) + frameTime(from + 4) + buildList {
                add(CellularField("reported_logged_bytes", u16(from + 2), "bytes"))
                if (data) add(CellularField("sequence_number_raw", u8(from + 6))) else {
                    if (version == 24) add(CellularField("control_pdu_type_raw", u8(from + 6)))
                    add(CellularField("first_missing_sequence_raw", u16(from + if (version == 24) 7 else 6)))
                }
            }
            // The fixed MI rows carry decoded metadata, not a variable byte array after each row.
            pdu(from, pos, u16(from), 0, fields, HeaderOnly, cfg)
        }
    }

    private fun LteAccessSubpacket.pdcpSecured(emit: (CellularParsedEntry) -> Boolean) {
        val code = input.record.code
        val cipher = code in setOf(0xb0a3, 0xb0b3)
        val dl = input.source.direction == "downlink"
        if (cipher) versionIs(0xc3, 24, 26) else versionIs(if (dl) 0xc6 else 0xc7, 1)
        val h = take(36)
        // The two opaque 16-byte security fields are never projected into fields/frames.
        val algo1 = u8(h + 32)
        val algo2 = u8(h + 33)
        samples(u16(h + 34), if (cipher) 13 else if (dl) 20 else 16, emit, "protected_pdu") { from ->
            val cfgBits = u16(from)
            val index = cfgBits and 63
            val valid = cfgBits and 0x4000 != 0
            val mode = if (cfgBits and 64 == 0) 1 else null // AM equality only; UM coding not verified.
            val snBits = when ((cfgBits ushr 7) and 3) { 0 -> 5; 1 -> 7; 2 -> 12; else -> 15 }
            val rbId = ((cfgBits ushr 9) and 31) + 1
            val declared = u16(from + 2)
            val logged = u16(from + 4)
            checkLayout(logged <= declared)
            val payload = take(logged)
            val cfg = if (valid && mode != null) bearer(index, mode, snBits)?.takeIf {
                it.fields.any { f -> f.name == "bearer_id" && f.value == rbId }
            } else null
            val fields = frameTime(from + 6) + buildList {
                add(CellularField("bearer_config_index", index))
                add(CellularField("bearer_id", rbId))
                add(CellularField("bearer_mode", if (mode == 1) "am" else "um"))
                add(CellularField("sn_length", snBits, "bits"))
                add(CellularField("configuration_valid", valid))
                add(CellularField("pdcp_count", u32(from + 8)))
                add(CellularField(if (cipher) "srb_cipher_algorithm_raw" else "cipher_algorithm_raw", algo1))
                add(CellularField(if (cipher) "drb_cipher_algorithm_raw" else "integrity_algorithm_raw", algo2))
                add(CellularField("security_representation", if (cipher) "cipher_data_log" else "srb_integrity_log"))
                if (cipher) add(CellularField("compression_flag", u8(from + 12))) else {
                    add(CellularField("mac_i_raw", u32(from + 12)))
                    if (dl) add(CellularField("expected_mac_i_raw", u32(from + 16)))
                }
            }
            pdu(from, payload, declared, logged, fields, Protected, cfg)
        }
    }

    private fun LteAccessSubpacket.bearer(index: Int, mode: Int, snBits: Int): CellularConfiguration? =
        input.context.lteBearer(input.source.layer, input.source.direction, index)?.takeIf { configuration ->
            configuration.fields.any { it.name == "bearer_mode_raw" && it.value == mode } &&
                configuration.fields.any { it.name == "sn_length" && it.value == snBits }
        }

    private fun LteAccessSubpacket.srbFrame(cfg: CellularConfiguration?): CellularEncapsulation? {
        val direction = direction ?: return null
        val fields = cfg?.fields ?: return null
        if (fields.none { it.name == "bearer_type_raw" && it.value == 1 }) return null
        val rbId = fields.first { it.name == "bearer_id" }.value as Int
        val radio = input.record.source
        if (rbId !in 1..2 || radio == 0) return null
        // Version, direction, SRB identity and capture-local radio scope. See EngineLifecycle.cpp.
        val prefix = listOf(1.toByte(), direction.p2p.toByte(), rbId.toByte(), (radio ushr 8).toByte(), radio.toByte())
        return CellularEncapsulation("layeranalyzer-rlc-lte-am-srb", direction, framePrefix = prefix)
    }

    private fun bearerFields(index: Int, mode: Int, snBits: Int) = listOf(CellularField("bearer_config_index", index),
        CellularField("bearer_mode_raw", mode), CellularField("sn_length", snBits, "bits"))
}
