package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction
import com.example.layanalyzer.capture.cellular.RawRecordStatus.*

/** Reads one NR DIAG body. Unknown variable-length layouts never resynchronize by scanning. */
internal class NrAccessBody private constructor(
    private val input: CellularParserInput,
    private val emit: (CellularParsedEntry) -> Boolean
) {
    private val raw = input.record.callbackBytes
    private var pos = BODY
    private val direction = when (input.source.direction) {
        "uplink" -> Direction.Uplink
        "downlink" -> Direction.Downlink
        else -> null
    }
    val major get() = u16(BODY + 2)
    val minor get() = u16(BODY)
    val version get() = "$major.$minor"

    val remaining get() = raw.size - pos

    fun take(size: Int): Int {
        if (size > raw.size - pos) fail(pos, TruncatedBySource)
        return pos.also { pos += size }
    }

    fun u8(at: Int) = raw[at].toInt() and 255
    fun u16(at: Int) = u8(at) or (u8(at + 1) shl 8)
    fun u32(at: Int) = u16(at).toLong() or (u16(at + 2).toLong() shl 16)
    fun be32(at: Int) = (u8(at).toLong() shl 24) or (u8(at + 1).toLong() shl 16) or
        (u8(at + 2).toLong() shl 8) or u8(at + 3).toLong()
    fun u64(at: Int) = (u32(at).toULong() or (u32(at + 4).toULong() shl 32)).toString()
    fun hex(at: Int, size: Int) = (at until at + size).joinToString("") { u8(it).toString(16).padStart(2, '0') }

    fun requireVersion(major: Int, vararg minors: Int) {
        if (this.major != major || minor !in minors) fail(0, UnsupportedVersion)
    }

    fun requireVersion32(version: Int) {
        if (u32(BODY) != version.toLong()) fail(0, UnsupportedVersion)
    }

    fun fail(offset: Int, status: RawRecordStatus): Nothing = throw LayoutFailure(offset, status)

    fun entry(from: Int, kind: String, fields: List<CellularField>, channel: String? = null,
              direction: Direction? = this.direction, directionBasis: String = if (direction == null) "unknown" else "subscription_code",
              pdu: CellularParsedPdu? = null) {
        val entry = CellularParsedEntry(CellularByteRange(from, pos - from, pos - from), kind, Converted,
            completeness = pdu?.completeness ?: CellularCompleteness.Unknown, direction = direction,
            directionBasis = directionBasis, channel = channel, fields = fields, pdus = listOfNotNull(pdu))
        if (!emit(entry)) throw Stop
    }

    companion object {
        private const val BODY = 12
        fun adapter(parse: NrAccessBody.() -> Unit) = CellularRecordAdapter { input, emit ->
            val body = NrAccessBody(input, emit)
            try {
                if (input.record.callbackBytes.size < BODY + 4) body.fail(0, TruncatedBySource)
                body.parse()
                if (body.pos != body.raw.size) body.fail(body.pos, MalformedRecord)
            } catch (failure: LayoutFailure) {
                emit(CellularRecordParser.rawOnly(failure.offset, body.raw.size - failure.offset, failure.status))
            } catch (_: Stop) {
                // The common parser emitted a resource-limit entry. Do not read the remaining bytes.
            }
        }
    }

    private class LayoutFailure(val offset: Int, val status: RawRecordStatus) : RuntimeException()
    private object Stop : RuntimeException(null, null, false, false)
}

internal object NrAccessRecords {
    val adapters = mapOf(
        "qcom_nr_mac_ul_tb_stats" to NrAccessBody.adapter { ulTb() },
        "qcom_nr_mac_pdsch_stats" to NrAccessBody.adapter { pdsch() },
        "qcom_nr_mac_ul_schedule" to NrAccessBody.adapter { nrUlSchedule() },
        "qcom_nr_mac_rach_trigger" to NrAccessBody.adapter { rachTrigger() },
        "qcom_nr_rlc_dl_stats" to NrAccessBody.adapter { rlcDl() },
        "qcom_nr_pdcp_ul_control_pdu" to NrAccessBody.adapter { pdcpUl() },
        "qcom_nr_phy_measurement_database" to NrAccessBody.adapter { nrMeasurementDatabase() }
    )

    private fun NrAccessBody.ulTb() {
        if (major == 3) {
            requireVersion(3, 1)
            // SM8650 capture: one 80-byte counter block following a 12-byte header.
            val start = take(92)
            if (u8(start + 7) != 1 || remaining != 0) fail(start, UnsupportedVersion)
            entry(start, "statistics", listOf(CellularField("layout_version", version),
                CellularField("layout_scope", "selected_statistics_fields"),
                CellularField("new_tx_tb_bytes", u64(start + 12), "bytes"),
                CellularField("retx_tb_bytes", u64(start + 20), "bytes"),
                CellularField("new_tx_tb_count", u32(start + 56), "count"),
                CellularField("retx_tb_count", u32(start + 60), "count")))
            return
        }
        requireVersion(2, 0, 1)
        val start = take(20)
        val count = u8(start + 15)
        val version01 = minor == 1
        entry(start, "statistics", macHeader(start) + listOf(
            CellularField("record_count", count), CellularField("ul_config", u8(start + 9) and 15),
            CellularField("ml1_state_change", u8(start + 9) ushr 4), CellularField("counter_interval", "not_reported")))
        repeat(count) { index ->
            val row = take(if (version01) 96 else 92)
            val counters = row + if (version01) 48 else 44
            entry(row, "statistics", buildList {
                add(CellularField("record_index", index))
                add(CellularField("new_tx_tb_bytes", u64(row), "bytes"))
                add(CellularField("retx_tb_bytes", u64(row + 8), "bytes"))
                add(CellularField("mcs_raw", u64(row + 16)))
                add(CellularField("prb_raw", u64(row + 24)))
                add(CellularField("phr_raw", u64(row + 32)))
                add(CellularField("total_power_raw", if (version01) u64(row + 40) else u32(row + 40)))
                addAll(countFields(counters, "new_tx_tb_count", "retx_tb_count"))
                if (!version01) add(CellularField("dtx_count", u32(counters + 8), "count"))
                val ri = counters + if (version01) 8 else 12
                add(CellularField("ri_count", u32(ri), "count"))
                add(CellularField("ri_raw", u32(ri + 4)))
                add(CellularField("cqi_count", u32(ri + 8), "count"))
                add(CellularField("cqi_raw", u32(ri + 12)))
                add(CellularField("phr_count", u32(ri + 16), "count"))
                add(CellularField("tpc_accum_raw", u32(ri + 20)))
                addAll(countFields(ri + 24, "ulsch_scheduled_count", "no_ulsch_scheduled_count"))
                add(CellularField("pcmax_raw", u16(row + 88), if (version01) "0.1 dBm (raw)" else null))
                add(CellularField("flush_gap_count", u16(row + 90), "count"))
            })
        }
    }

    private fun NrAccessBody.pdsch() {
        if (major == 3) {
            requireVersion(3, 1)
            // SM8650 capture: two 72-byte counter blocks with a 16-bit carrier and 16-bit tag.
            val start = take(164)
            val first = start + 20
            if (u8(start + 7) != 1 || remaining != 0 ||
                u32(first) != 0x10000L || u32(first + 72) != 0x10001L) fail(start, UnsupportedVersion)
            repeat(2) { carrier ->
                val row = first + carrier * 72
                if (u32(row + 8) != ((u32(row + 12) + u32(row + 16)) and 0xffffffffL) ||
                    u64(row + 48).toULong() != u64(row + 32).toULong() + u64(row + 40).toULong())
                    fail(start, UnsupportedVersion)
            }
            entry(start, "statistics", buildList {
                add(CellularField("layout_version", version))
                add(CellularField("layout_scope", "selected_statistics_fields"))
                repeat(2) { carrier ->
                    val row = first + carrier * 72
                    val prefix = "carrier_${carrier}_"
                    val pass = u32(row + 12)
                    val fail = u32(row + 16)
                    add(CellularField(prefix + "crc_pass_tb_count", pass, "count"))
                    add(CellularField(prefix + "crc_fail_tb_count", fail, "count"))
                    add(CellularField(prefix + "crc_pass_tb_bytes", u64(row + 32), "bytes"))
                    if (pass + fail > 0) add(CellularField(prefix + "bler_estimate", 100.0 * fail / (pass + fail), "%"))
                }
            }, channel = "pdsch")
            return
        }
        requireVersion(2, 2)
        val start = take(28)
        val count = u8(start + 15)
        entry(start, "statistics", macHeader(start) + listOf(CellularField("record_count", count),
            CellularField("ul_config_raw", u8(start + 9))))
        repeat(count) { index ->
            val row = take(72)
            val pass = u32(row + 12)
            val fail = u32(row + 16)
            entry(row, "statistics", buildList {
                add(CellularField("record_index", index))
                add(CellularField("carrier_id", u32(row)))
                add(CellularField("slots_elapsed", u32(row + 4), "slots"))
                addAll(countFields(row + 8, "pdsch_decode_count", "crc_pass_tb_count", "crc_fail_tb_count",
                    "retx_count", "ack_as_nack_count", "harq_failure_count"))
                listOf("crc_pass_tb_bytes", "crc_fail_tb_bytes", "tb_bytes", "padding_bytes", "retx_bytes")
                    .forEachIndexed { i, name -> add(CellularField(name, u64(row + 32 + 8 * i), "bytes")) }
                if (pass + fail != 0L) add(CellularField("bler_estimate", 100.0 * fail / (pass + fail), "%"))
            }, channel = "pdsch")
        }
    }

    private fun NrAccessBody.rachTrigger() {
        requireVersion(2, 1)
        val start = take(24)
        // The reference reads exactly six bytes, irrespective of either count field.
        val storage = take(6)
        val reported = u8(start + 23)
        entry(start, "state_event", listOf(CellularField("layout_version", version),
            CellularField("sleep_raw", u8(start + 4)), CellularField("dl_dynamic_config_change", u8(start + 7)),
            CellularField("dl_config", u8(start + 8)), CellularField("ul_config", u8(start + 9) and 15),
            CellularField("ml1_state_change", u8(start + 9) ushr 4), CellularField("fields_changed_mask", u16(start + 12)),
            CellularField("sub_id", u8(start + 14)), CellularField("reported_record_count", u8(start + 15)),
            CellularField("c_rnti", u16(start + 16)), CellularField("rach_reason_code", u8(start + 18)),
            CellularField("carrier_id", u8(start + 19)), CellularField("first_active_ul_bwp", u8(start + 20)),
            CellularField("rach_contention_code", u8(start + 21)), CellularField("ra_id", u8(start + 22)),
            CellularField("reported_msg3_size", reported, "bytes"), CellularField("msg3_storage_hex", hex(storage, 6))))
        // A reported length larger than the fixed window proves it is partial. Even when the
        // length fits, firmware evidence is needed to identify a complete MAC PDU in this field.
        if (reported > 0) {
            val logged = minOf(6, reported)
            entry(storage, "partial_pdu", listOf(CellularField("reported_msg3_size", reported, "bytes"),
                CellularField("logged_msg3_bytes", logged, "bytes")), direction = Direction.Uplink,
                directionBasis = "nr_rach_msg3", pdu = CellularParsedPdu(CellularByteRange(storage, reported, logged),
                    if (logged < reported) CellularCompleteness.Partial else CellularCompleteness.Unknown))
        }
    }

    private fun NrAccessBody.rlcDl() {
        requireVersion32(4)
        val start = take(84)
        val count = u8(start + 4)
        entry(start, "statistics", buildList {
            add(CellularField("layout_version", 4))
            add(CellularField("rb_count", count))
            add(CellularField("reason_code", u8(start + 5)))
            add(CellularField("counter_interval", "not_reported"))
            addAll(countFields(start + 6, "fc_down_commands", "fc_up_commands", "shutdown_issued", "rlf_issued",
                "level1_down_commands", "level1_up_commands", "scell_ta_start", "scell_ta_stop", "scell_fc_start",
                "scell_fc_stop", "rf_available", "fc_rx_win"))
            add(CellularField("last_rlf_raw", u32(start + 54)))
            addAll(countFields(start + 58, "fc_level1_inc_segments_dropped_0", "fc_level1_inc_segments_dropped_1",
                "fc_level1_inc_segments_dropped_2", "fc_level1_inc_segments_dropped_3"))
            add(CellularField("fc_level1_history_index", u32(start + 74)))
            add(CellularField("fc_shutdown_inc_segments_dropped", u32(start + 78), "count"))
        })
        repeat(count) { index ->
            val row = take(100)
            entry(row, "statistics", buildList {
                add(CellularField("rb_index", index)) // The reference does not identify an RB ID in this layout.
                add(CellularField("rb_mode_raw", u8(row + 1)))
                addAll(countFields(row + 6, "data_pdu_count", "stats_rxed_count", "invalid_pdu_count", "retx_pdu_count",
                    "duplicate_pdu_count", "dropped_pdu_count", "segment_join_count", "segment_collapse_count",
                    "status_trigger_count", "status_update_count", "status_ota_count", "status_pdu_drop_count",
                    "reassembly_expired_count", "reassembly_start_count", "missed_um_pdu_count"))
                addAll(countFields(row + 70, "status_trigger_ack_sn_only_count", "status_trigger_nack_list_count",
                    "status_update_ack_sn_only_count", "status_update_nack_list_count", "status_ackd_count", "status_nack_list_count"))
                add(CellularField("rlc_data_bytes", u32(row + 94), "bytes"))
            })
        }
    }

    private fun NrAccessBody.pdcpUl() {
        requireVersion32(1)
        val start = take(8)
        val count = u8(start + 4)
        if (count == 0) entry(start, "header_only", listOf(CellularField("layout_version", 1), CellularField("pdu_count", 0)))
        repeat(count) { index ->
            val row = take(16)
            val context = u32(row).toInt()
            val sn = context ushr 6 and 7
            val mode = context ushr 9 and 3
            val type = context ushr 11 and 3
            val size = context ushr 13 and 1023
            val control = u8(row + 8)
            val pduType = control ushr 4 and 3
            val dc = control ushr 6
            // Fixed metadata row, not a variable-length PDCP PDU. FMC and pad fields must not
            // be concatenated into unobserved wire bytes or treated as a known security context.
            entry(row, "header_only", buildList {
                add(CellularField("layout_version", 1))
                add(CellularField("pdu_index", index))
                add(CellularField("pdu_count", count))
                add(CellularField("rb_id", context and 63))
                add(CellularField("sn_length_code", sn))
                if (sn == 2) add(CellularField("sn_length", 18, "bits"))
                add(CellularField("rb_mode_code", mode))
                if (mode == 1) add(CellularField("rb_mode", "AM"))
                add(CellularField("rb_type_code", type))
                if (type in 1..2) add(CellularField("rb_type", if (type == 1) "SRB" else "DRB"))
                add(CellularField("reported_pdu_size", size, "bytes"))
                add(CellularField("reported_pad_size", context ushr 23 and 3, "bytes"))
                add(CellularField("slot", u8(row + 4)))
                add(CellularField("sfn", u16(row + 6) and 1023))
                add(CellularField("r_raw", control and 15))
                add(CellularField("pdcp_type_code", pduType))
                if (pduType == 0 && dc == 0) add(CellularField("pdcp_type", "STATUS_REPORT"))
                add(CellularField("dc_raw", dc))
                add(CellularField("first_missing_count", be32(row + 9)))
                add(CellularField("pad_field_hex", hex(row + 13, 3)))
                add(CellularField("security_context", "not_reported"))
            }, pdu = CellularParsedPdu(CellularByteRange(row + 16, size, 0), CellularCompleteness.HeaderOnly))
        }
    }

    private fun NrAccessBody.macHeader(start: Int) = listOf(CellularField("layout_version", version),
        CellularField("sleep_raw", u8(start + 4)), CellularField("beam_change_raw", u8(start + 5)),
        CellularField("signal_change_raw", u8(start + 6)), CellularField("dl_dynamic_config_change", u8(start + 7)),
        CellularField("dl_config", u8(start + 8)), CellularField("fields_changed_mask", u16(start + 12)))

    private fun NrAccessBody.countFields(start: Int, vararg names: String) =
        names.mapIndexed { index, name -> CellularField(name, u32(start + index * 4), "count") }
}
