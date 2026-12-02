package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularCompleteness.*
import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction

internal object LteMacRecords {
    val adapters = mapOf(
        "qcom_lte_mac_tb" to LteAccessSubpacket.adapter { transportBlock(it) },
        "qcom_lte_mac_rach_trigger" to LteAccessSubpacket.adapter { trigger(it) },
        "qcom_lte_mac_rach_attempt" to LteAccessSubpacket.adapter { attempt(it) }
    )

    private fun LteAccessSubpacket.transportBlock(emit: (CellularParsedEntry) -> Boolean) {
        val dl = input.record.code == 0xb063
        if (dl) versionIs(7, 2, 4) else versionIs(8, 1, 2, 3, 5, 8)
        val prefix = if (dl && version == 2 || !dl && version == 1) 0 else 2
        val size = prefix + 12
        samples(u8(take(1)), size, emit) { from ->
            val h = from + prefix
            val declared = u16(h + if (dl) 6 else 4)
            val logged = u8(h + 11)
            checkLayout(logged <= declared)
            val payload = take(logged)
            val fields = buildList {
                addAll(frameTime(h + if (dl) 0 else 2))
                add(CellularField("rnti_type_raw", u8(h + if (dl) 2 else 1)))
                add(CellularField("harq_id_raw", u8(h + if (dl) 3 else 0)))
                if (dl) add(CellularField("pmch_id_raw", u16(h + 4))) else {
                    add(CellularField("bsr_event", u8(h + 9)))
                    add(CellularField("bsr_trigger", u8(h + 10)))
                }
                if (prefix != 0) {
                    add(CellularField("log_sub_id", u8(from)))
                    add(CellularField("log_cell_id", u8(from + 1)))
                }
                add(CellularField("rlc_pdu_count", u8(h + if (dl) 8 else 6)))
                add(CellularField("padding_bytes", u16(h + if (dl) 9 else 7), "bytes"))
                add(CellularField("logged_header_length", logged, "bytes"))
            }
            val complete = logged > 0 && logged == declared
            // No duplex, actual RNTI, or CRC is reported by these layouts.
            pdu(from, payload, declared, logged, fields, if (complete) Complete else HeaderOnly,
                status = if (complete) RawRecordStatus.MissingContext else RawRecordStatus.Converted)
        }
    }

    private fun LteAccessSubpacket.trigger(emit: (CellularParsedEntry) -> Boolean) {
        if (id == 3) {
            versionIs(3, 2)
            val h = take(25)
            finish()
            emit(entry("configuration", listOf(CellularField("power_ramping_step", u8(h + 2), "dB"),
                CellularField("preamble_tx_max", u8(h + 5)), CellularField("contention_timer", u16(h + 6), "ms"),
                CellularField("prach_config", u8(h + 15)), CellularField("root_sequence_index", u16(h + 17)),
                CellularField("max_msg3_retx", u8(h + 23)), CellularField("response_window_raw", u8(h + 24)))))
            return
        }
        versionIs(5, 1, 2)
        val prefix = if (version == 2) 2 else 0
        val from = take(15 + prefix)
        finish()
        val h = from + prefix
        emit(entry("state_event", buildList {
            add(CellularField("rach_reason", u8(h)))
            add(CellularField("preamble_mask", u8(h + 9)))
            add(CellularField("msg3_size", u8(h + 10), "bytes"))
            add(CellularField("preamble_group", u8(h + 11)))
            add(CellularField("c_rnti", u16(h + 13)))
            if (prefix != 0) {
                add(CellularField("log_sub_id", u8(from)))
                add(CellularField("log_cell_id", u8(from + 1)))
            }
        }))
    }

    private fun LteAccessSubpacket.attempt(emit: (CellularParsedEntry) -> Boolean) {
        versionIs(6, 2, 3)
        val prefix = if (version == 2) 0 else 2
        val from = take(4 + prefix)
        val h = from + prefix
        val mask = u8(h + 3)
        val fields = mutableListOf(CellularField("attempt", u8(h)), CellularField("rach_result", u8(h + 1)),
            CellularField("contention_procedure", u8(h + 2)), CellularField("message_mask", mask))
        if (prefix != 0) fields += listOf(CellularField("log_sub_id", u8(from)), CellularField("log_cell_id", u8(from + 1)))
        if (mask and 1 != 0) {
            val msg1 = take(4)
            fields += CellularField("preamble_index", u8(msg1))
        }
        if (mask and 2 != 0) {
            val msg2 = take(7)
            fields += listOf(CellularField("backoff", u16(msg2), "ms"), CellularField("rar_result", u8(msg2 + 2)),
                CellularField("temporary_c_rnti", u16(msg2 + 3)), CellularField("timing_advance_raw", u16(msg2 + 5)))
        }
        if (mask and 4 == 0) {
            // Some logs reserve unused message slots; they are not decoded as payload.
            emit(entry("state_event", fields))
            return
        }
        checkLayout(mask and 3 == 3, RawRecordStatus.UnsupportedVersion)
        val msg3 = take(7)
        val declared = u16(msg3 + 4) + 1 // MI v2/v3 counts grant + 1 octets.
        val available = minOf(end - pos, 10) // SCAT v2/v3 fixed capture slot.
        val logged = minOf(available, declared)
        val payload = take(available)
        val complete = declared == logged
        fields += listOf(CellularField("msg3_grant_raw", u16(msg3 + 4)), CellularField("msg3_harq_id", u8(msg3 + 6)))
        emit(pdu(from, payload, declared, logged, fields, if (complete) Complete else Partial,
            status = if (complete) RawRecordStatus.MissingContext else RawRecordStatus.Converted).copy(
            direction = Direction.Uplink, directionBasis = "rach_msg3", messageKey = "lte.mac.rach.msg3"))
    }
}
