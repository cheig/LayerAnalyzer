package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularCompleteness.HeaderOnly
import com.example.layanalyzer.capture.cellular.CellularCompleteness.Partial
import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.Downlink
import com.example.layanalyzer.capture.cellular.RawRecordStatus.*

internal object CellularCdmaEvdo {
    val adapters = mapOf(
        "qcom_cdma_paging_message" to adapter(0x1007) { paging() },
        "qcom_evdo_control_broadcast" to adapter(0x107c) { broadcast() },
        "qcom_evdo_connection_attempt" to adapter(0x106e) { attempt() },
        "qcom_evdo_connection_release" to adapter(0x1071) { release() },
        "qcom_evdo_rlp_partial_packet" to adapter(0x1277) { partialRlp() },
        "qcom_evdo_phy_connected_search" to adapter(0x118a) { connectedSearch() },
        "qcom_evdo_phy_multicarrier_pilot_sets" to adapter(0x12a1) { pilotSets() }
    )

    private fun Body.paging() {
        val header = take(2)
        val length = u8(header)
        val id = u8(header + 1)
        if (length < 2) fail(header, MalformedRecord)
        val captured = minOf(remaining, length - 2)
        val payload = take(captured)
        val systemParameters = id == 1
        val status = when {
            captured < length - 2 -> TruncatedBySource
            systemParameters && captured < 28 -> MalformedRecord
            else -> Converted
        }
        val fields = buildList {
            add(CellularField("message_id", id))
            add(CellularField("logged_total_length", length, "bytes"))
            add(CellularField("captured_message_bits", (1 + captured) * 8, "bits"))
            if (systemParameters) {
                add(CellularField("message_name", "System Parameters"))
                if (captured >= 28) {
                    val b = payload * 8
                    add(CellularField("pilot_pn", bits(b, 9)))
                    add(CellularField("config_msg_seq", bits(b + 9, 6)))
                    add(CellularField("sid", bits(b + 15, 15)))
                    add(CellularField("nid", bits(b + 30, 16)))
                    add(CellularField("base_id", bits(b + 66, 16)))
                    coordinates(this, b + 105, b + 127)
                    add(CellularField("t_add_raw", bits(b + 194, 6)))
                    add(CellularField("t_drop_raw", bits(b + 200, 6)))
                    add(CellularField("t_comp_raw", bits(b + 206, 4)))
                    add(CellularField("t_tdrop_raw", bits(b + 210, 4)))
                }
            }
        }
        // Include MSG_TYPE but not the DIAG length octet; the air-interface padding is unknown.
        val pdu = CellularParsedPdu(CellularByteRange(header + 1, length - 1, captured + 1), Partial)
        entry(header, "partial_pdu", fields, "pch", "cdma.paging.$id", "subscription_code", pdu, status)
    }

    private fun Body.broadcast() {
        val header = take(13)
        val protocol = u8(header + 11)
        val id = u8(header + 12)
        val captured = remaining
        val payload = take(captured)
        val beginBit = payload * 8
        var status = if (captured == 0) TruncatedBySource else Converted
        val fields = buildList {
            add(CellularField("band", u8(header)))
            add(CellularField("channel_number", u16(header + 1)))
            add(CellularField("pilot_pn", u16(header + 3)))
            add(CellularField("hstr_raw", u16(header + 5)))
            add(CellularField("protocol_type", protocol))
            add(CellularField("message_id", id))
            add(CellularField("captured_payload_bits", captured * 8, "bits"))
            if (protocol == 15 && id == 1) {
                add(CellularField("message_name", "Sector Parameters"))
                if (captured < 27) status = TruncatedBySource else {
                    add(CellularField("country_code_bcd", bits(beginBit, 12).toString(16).padStart(3, '0')))
                    add(CellularField("sector_id", bits(beginBit + 116, 24)))
                    add(CellularField("subnet_mask", bits(beginBit + 140, 8), "bits"))
                    add(CellularField("sector_signature", bits(beginBit + 148, 16)))
                    coordinates(this, beginBit + 164, beginBit + 186)
                }
            } else if (protocol == 15 && id == 3) {
                add(CellularField("message_name", "Other RAT Neighbor List"))
                if (captured * 8 < 10) status = TruncatedBySource else {
                    val count = bits(beginBit + 6, 4)
                    add(CellularField("other_rat_signature", bits(beginBit, 6)))
                    add(CellularField("other_rat_count", count, "count"))
                    val end = beginBit + captured * 8
                    var bit = beginBit + 10
                    for (index in 0 until count) {
                        if (end - bit < 14) { status = TruncatedBySource; break }
                        val type = bits(bit, 6)
                        val length = bits(bit + 6, 8)
                        add(CellularField("rat_${index}_type", type))
                        add(CellularField("rat_${index}_length", length, "bytes"))
                        bit += 14
                        if (length * 8 > end - bit) { status = TruncatedBySource; break }
                        bit += length * 8
                    }
                }
            }
        }
        val pdu = if (captured == 0) null else CellularParsedPdu(CellularByteRange(payload, captured, captured), Partial)
        entry(header, "partial_pdu", fields, "control", "evdo.control.$protocol.$id", "subscription_code", pdu, status, Partial)
    }

    private fun Body.attempt() {
        val start = take(24)
        val outcome = u8(start + 2) and 15
        val tcaRtcAck = u8(start + 2) ushr 4
        entry(start, "state_event", buildList {
            add(CellularField("transaction_id", u8(start)))
            add(CellularField("message_sequence_raw", u8(start + 1)))
            add(CellularField("outcome", outcome))
            when (outcome) {
                15 -> add(CellularField("outcome_name", "Success"))
                12 -> add(CellularField("outcome_name", "Reserved"))
            }
            add(CellularField("tca_rtcack_status", tcaRtcAck))
            add(CellularField("duration_raw", u16(start + 3)))
            add(CellularField("success_count", u32(start + 5), "count"))
            add(CellularField("failure_count", u32(start + 9), "count"))
            add(CellularField("attempt_count", u32(start + 13), "count"))
            add(CellularField("pilot_pn", u16(start + 17)))
            add(CellularField("sector_id", u16(start + 19) or (u8(start + 21) shl 16)))
            add(CellularField("color_code", u8(start + 22)))
            add(CellularField("active_set_pilot_change_count", u8(start + 23), "count"))
        }, messageKey = "evdo.connection.attempt")
    }

    private fun Body.release() {
        val start = take(1)
        val reason = u8(start)
        entry(start, "state_event", buildList {
            add(CellularField("reason", reason))
            if (reason == 0) add(CellularField("reason_name", "AN Connection Close"))
        }, messageKey = "evdo.connection.release")
    }

    private fun Body.partialRlp() {
        val header = take(3)
        val count = u8(header + 2)
        val flow = u8(header) and 15
        val sequence = u8(header) ushr 4
        val headerLength = u8(header + 1)
        fun common() = listOf(CellularField("rlp_flow", flow), CellularField("sequence_length_raw", sequence),
            CellularField("header_length_raw", headerLength), CellularField("packet_count", count, "count"))
        entry(header, "header_only", common(), messageKey = "evdo.rlp.partial", directionBasis = "subscription_code",
            completeness = HeaderOnly)
        repeat(count) { index ->
            val row = take(10)
            val packed = u32(row).toInt()
            val channel = if (packed and 16 == 0) "ftc" else "control"
            // The reference's 12-bit mask and 13-bit comment disagree; retain the entire word as well.
            val pdu = CellularParsedPdu(CellularByteRange(row + 4, 6, 6), Partial)
            entry(row, "partial_pdu", common() + listOf(
                CellularField("packet_index", index), CellularField("packed_packet_header", packed.toUInt().toLong()),
                CellularField("physical_channel_rate_raw", packed and 15),
                CellularField("payload_length_raw", (packed ushr 5) and 0xfff),
                CellularField("rlp_id_length_raw", (packed ushr 18) and 63),
                CellularField("slot_time_reference_raw", packed ushr 25),
                CellularField("captured_window_length", 6, "bytes")
            ), channel, "evdo.rlp.partial", "subscription_code", pdu)
        }
        // The reference skips one byte per packet after the rows; its meaning is unverified.
        if (count > 0) {
            val trailer = take(count)
            entry(trailer, "header_only", listOf(CellularField("opaque_trailer_length", count, "bytes")),
                directionBasis = "subscription_code", completeness = HeaderOnly)
        }
    }

    private fun Body.connectedSearch() {
        val start = version(0)
        take(122)
        entry(start, "measurement", buildList {
            add(CellularField("version", 0))
            listOf("since_reset", "since_last_call").forEachIndexed { period, suffix ->
                searchCounters.forEachIndexed { index, name ->
                    add(CellularField("${name}_$suffix", u32(start + 1 + (period * searchCounters.size + index) * 4), "count"))
                }
            }
            val rssi = u8(start + 121)
            add(CellularField("rssi_raw", rssi))
            add(CellularField("rssi", -rssi, "dBm"))
            add(CellularField("data_level_indicator_raw", u8(start + 122)))
        }, messageKey = "evdo.phy.connected_search")
    }

    private val searchCounters = listOf("serving_sector_handoffs", "aset_pilot_adds", "aset_pilot_drops",
        "rset_to_cset_pilot_adds", "nset_to_rset_pilot_drops", "drop_timer_starts", "drop_timer_cancels",
        "drop_timer_expiries", "off_frequency_searches", "triage_aset_pilots", "triage_cset_pilots", "triage_nset_pilots",
        "triage_assigned_fingers", "triage_locked_fingers", "triage_cycles")

    private fun Body.pilotSets() {
        val header = version(2)
        take(12)
        val active = u8(header + 3)
        val candidate = u8(header + 7)
        val neighbor = u8(header + 9)
        entry(header, "state_event", listOf(CellularField("version", 2),
            CellularField("pilot_pn_increment", u8(header + 1)), CellularField("searcher_state", u8(header + 2)),
            CellularField("active_set_count", active, "count"), CellularField("active_set_window_raw", u8(header + 4)),
            CellularField("slot_count", u16(header + 5), "slots"), CellularField("candidate_set_count", candidate, "count"),
            CellularField("candidate_set_window_raw", u8(header + 8)), CellularField("neighbor_set_count", neighbor, "count"),
            CellularField("neighbor_set_window_raw", u8(header + 10)), CellularField("remaining_set_channel_raw", u16(header + 11))
        ), messageKey = "evdo.phy.pilot_sets")
        pilotRows("active", active, 19) { row ->
            val carrier = u8(row + 10)
            val aspRpc = u8(row + 11)
            val drcTimer = u8(row + 12)
            val forward = u16(row + 13)
            val reverse = u16(row + 15)
            add(CellularField("link_id", u8(row + 9)))
            add(CellularField("demod_carrier_index", carrier and 3))
            add(CellularField("sector_reportable", carrier and 4 != 0))
            add(CellularField("subactive_set_index", (carrier ushr 3) and 3))
            add(CellularField("scheduler_tag", carrier ushr 5))
            add(CellularField("asp_index", aspRpc and 15))
            add(CellularField("rpc_index", aspRpc ushr 4))
            add(CellularField("drc_cover", drcTimer and 7))
            add(CellularField("drop_timer_expired", drcTimer and 8 != 0))
            add(CellularField("drop_timer_active", drcTimer and 16 != 0))
            add(CellularField("forward_link_mac_index", forward and 1023))
            add(CellularField("dsc_value", (forward ushr 10) and 15))
            add(CellularField("auxiliary_drc_cover", forward ushr 14))
            add(CellularField("rab_mac_index", reverse and 127))
            add(CellularField("reverse_link_mac_index", reverse ushr 7))
            add(CellularField("window_center_x2_raw", u16(row + 17)))
        }
        pilotRows("candidate", candidate, 12) { row ->
            add(CellularField("drop_timer_expired", u8(row + 9) and 1 != 0))
            add(CellularField("drop_timer_active", u8(row + 9) and 2 != 0))
            add(CellularField("window_center_x2_raw", u16(row + 10)))
        }
        pilotRows("neighbor", neighbor, 14) { row ->
            add(CellularField("window_size_raw", u16(row + 9)))
            add(CellularField("window_offset_raw", u8(row + 11) and 7))
            add(CellularField("sector_age_raw", u16(row + 12)))
        }
    }

    private fun Body.pilotRows(set: String, count: Int, size: Int, extra: MutableList<CellularField>.(Int) -> Unit) {
        repeat(count) { index ->
            val row = take(size)
            val channel = u16(row + 7)
            entry(row, "measurement", buildList {
                add(CellularField("pilot_set", set))
                add(CellularField("pilot_index", index))
                add(CellularField("pn_offset_raw", u16(row)))
                add(CellularField("total_energy_raw", u16(row + 2)))
                add(CellularField("ofs_condition_energy_raw", u16(row + 4)))
                add(CellularField("pilot_group_id", u8(row + 6)))
                add(CellularField("channel_number", channel and 2047))
                add(CellularField("band_class", channel ushr 11))
                extra(row)
            }, messageKey = "evdo.phy.pilot_sets.$set")
        }
    }

    private fun Body.coordinates(fields: MutableList<CellularField>, latitudeBit: Int, longitudeBit: Int) {
        val latitude = (bits(latitudeBit, 22) shl 10) shr 10
        val longitude = (bits(longitudeBit, 23) shl 9) shr 9
        fields.add(CellularField("latitude_raw", latitude))
        fields.add(CellularField("longitude_raw", longitude))
        fields.add(CellularField("latitude", latitude / 14400.0, "degrees"))
        fields.add(CellularField("longitude", longitude / 14400.0, "degrees"))
    }

    private fun adapter(code: Int, parse: Body.() -> Unit) = CellularRecordAdapter { input, emit ->
        val raw = input.record.callbackBytes
        val body = Body(raw, emit)
        try {
            if (input.record.code != code) body.fail(0, UnsupportedVersion)
            body.parse()
            if (body.remaining != 0) body.fail(raw.size - body.remaining, MalformedRecord)
        } catch (failure: LayoutFailure) {
            emit(CellularRecordParser.rawOnly(failure.offset, raw.size - failure.offset, failure.status))
        } catch (_: Stop) { /* Common parser already recorded the resource limit. */ }
    }

    private class Body(private val raw: ByteArray, private val emit: (CellularParsedEntry) -> Boolean) {
        private var pos = 12
        val remaining get() = raw.size - pos
        fun take(size: Int): Int {
            if (size > remaining) fail(pos, TruncatedBySource)
            return pos.also { pos += size }
        }
        fun version(expected: Int) = take(1).also { if (u8(it) != expected) fail(it, UnsupportedVersion) }
        fun u8(at: Int) = raw[at].toInt() and 255
        fun u16(at: Int) = u8(at) or (u8(at + 1) shl 8)
        fun u32(at: Int) = u16(at).toLong() or (u16(at + 2).toLong() shl 16)
        fun bits(at: Int, count: Int): Int {
            var value = 0
            for (bit in at until at + count) value = (value shl 1) or ((u8(bit / 8) ushr (7 - bit % 8)) and 1)
            return value
        }
        fun entry(from: Int, kind: String, fields: List<CellularField>, channel: String? = null,
                  messageKey: String? = null, directionBasis: String = "unknown", pdu: CellularParsedPdu? = null,
                  status: RawRecordStatus = Converted, completeness: CellularCompleteness = pdu?.completeness ?: CellularCompleteness.Unknown) {
            val range = CellularByteRange(from, pos - from, pos - from)
            val direction = if (directionBasis == "unknown") null else Downlink
            if (!emit(CellularParsedEntry(range, kind, status, completeness, direction, directionBasis, channel,
                    messageKey, fields, pdus = listOfNotNull(pdu)))) throw Stop
        }
        fun fail(offset: Int, status: RawRecordStatus): Nothing = throw LayoutFailure(offset, status)
    }
    private class LayoutFailure(val offset: Int, val status: RawRecordStatus) : RuntimeException()
    private object Stop : RuntimeException(null, null, false, false)
}
