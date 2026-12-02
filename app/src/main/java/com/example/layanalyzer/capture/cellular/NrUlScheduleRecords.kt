package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.RawRecordStatus.UnsupportedVersion

/** MobileInsight's NR MAC UL physical-channel schedule reports. These blocks are not TB bytes. */
internal fun NrAccessBody.nrUlSchedule() {
    if (major == 3) {
        requireVersion(3, 26)
        schedule326()
        return
    }
    requireVersion(2, 8, 11)
    val modern = minor == 11
    val header = take(16)
    val count = u8(header + 15)
    entry(header, "statistics", listOf(CellularField("layout_version", version), CellularField("record_count", count),
        CellularField("fields_changed_mask", u16(header + 12))))
    repeat(count) { index ->
        val record = take(8)
        val carrierCount = u8(record + 4)
        val time = listOf(CellularField("record_index", index), CellularField("slot", u8(record)),
            CellularField("numerology_raw", if (modern) u8(record + 1) and 15 else u8(record + 1)),
            CellularField("sfn", if (modern) u16(record + 2) and 1023 else u16(record + 2)))
        entry(record, "statistics", time + CellularField("carrier_count", carrierCount))
        repeat(carrierCount) { carrierIndex ->
            val carrier = take(4)
            val packed = u16(carrier)
            val mask = if (modern) packed ushr 6 and 63 else packed
            val carrierFields = time + listOf(CellularField("carrier_index", carrierIndex),
                CellularField("carrier_id", packed and if (modern) 3 else 15))
            if (modern) {
                // Unknown channel bits may introduce blocks of unknown size. Never infer the
                // offset for a later carrier/record or interpret that suffix as another channel.
                if (mask and 0x16.inv() != 0) fail(carrier, UnsupportedVersion)
                entry(carrier, "statistics", carrierFields + listOf(CellularField("phy_channel_mask", mask),
                    CellularField("rnti_type_code", packed ushr 2 and 15),
                    CellularField("dual_pol_status", packed ushr 12 and 3)))
                modernChannels(mask, carrierFields)
            } else {
                // Low seven bits are context and bit 13 is an upstream status flag. Bits
                // indicating other physical channels have no versioned block in the reference.
                if (mask and 0x23ff.inv() != 0) fail(carrier, UnsupportedVersion)
                entry(carrier, "statistics", carrierFields + CellularField("phy_channel_word_raw", mask))
                legacyChannels(mask, carrierFields)
            }
        }
    }
}

/** SM8650 report prefixes repeat on the indicated boundaries. Channel payload fields remain opaque. */
private fun NrAccessBody.schedule326() {
    val start = take(8)
    val count = u8(start + 7)
    // Bound the structured output to the observed layout (one to five reports per callback).
    if (count !in 1..5) fail(start, UnsupportedVersion)
    val fields = buildList<CellularField> {
        add(CellularField("layout_version", version))
        add(CellularField("layout_scope", "report_prefixes_only"))
        add(CellularField("record_count", count))
        repeat(count) { index ->
            val row = this@schedule326.take(44)
            val type = u8(row + 5)
            when (type) {
                0x08, 0x20 -> this@schedule326.take(16)
                0x10 -> Unit
                else -> fail(start, UnsupportedVersion)
            }
            add(CellularField("report_${index}_slot", u8(row)))
            add(CellularField("report_${index}_sfn", u16(row + 2) and 1023))
            add(CellularField("report_${index}_type_raw", type))
        }
    }
    if (remaining != 0) fail(start, UnsupportedVersion)
    // All ranges remain in the raw callback. Only the verified report prefixes are interpreted.
    entry(start, "statistics", fields)
}

private fun NrAccessBody.modernChannels(mask: Int, context: List<CellularField>) {
    if (mask and 0x02 != 0) {
        val p = take(40)
        val head = u24(p)
        entry(p, "statistics", context + listOf(CellularField("second_phy_channel", head and 1 != 0),
            CellularField("start_symbol", head ushr 1 and 15), CellularField("symbol_count", head ushr 5 and 15),
            CellularField("harq_id", head ushr 9 and 15), CellularField("mcs_raw", (head ushr 13) and 15),
            CellularField("mcs_table_code", head ushr 17 and 15),
            CellularField("rb_start", u16(p + 2) ushr 7), CellularField("rb_count", u16(p + 4) and 511),
            CellularField("rv", u8(p + 8) ushr 2 and 7), CellularField("tx_type_code", u8(p + 9) and 3),
            CellularField("bwp_id", u8(p + 9) ushr 2 and 3), CellularField("rnti", u16(p + 30)),
            CellularField("rbg_bitmap", u32(p + 36))), channel = "pusch")
    }
    if (mask and 0x04 != 0) {
        val prefix = take(4)
        val count = u8(prefix)
        entry(prefix, "statistics", context + CellularField("pucch_count", count), channel = "pucch")
        repeat(count) { index ->
            val p = take(16)
            entry(p, "statistics", context + listOf(CellularField("pucch_index", index),
                CellularField("pucch_format_code", u8(p) ushr 1 and 15),
                CellularField("start_symbol", u8(p + 1) and 15), CellularField("symbol_count", u8(p + 1) ushr 4),
                CellularField("rb_start", u16(p + 2) and 1023), CellularField("rb_count", u8(p + 4)),
                CellularField("hopping_mode_code", u8(p + 5) and 7),
                CellularField("harq_ack_bits", u16(p + 6) ushr 4 and 63, "bits"),
                CellularField("tpc_accum0_raw", u8(p + 14)), CellularField("tpc_accum1_raw", u8(p + 15))), channel = "pucch")
        }
    }
    if (mask and 0x10 != 0) {
        val p = take(8)
        entry(p, "statistics", context + listOf(CellularField("resource_allocation", u16(p) and 511),
            CellularField("zc_root_sequence", u24(p) ushr 9 and 511), CellularField("preamble_format_code", u8(p + 2) ushr 2),
            CellularField("symbol_offset", u8(p + 3) and 15), CellularField("prach_numerology_code", u8(p + 3) ushr 4 and 3),
            CellularField("prach_number", u16(p + 4) and 511),
            CellularField("zc_cyclic_shift", (u32(p + 4) ushr 9 and 65535).toInt())), channel = "prach")
    }
}

private fun NrAccessBody.legacyChannels(mask: Int, context: List<CellularField>) {
    if (mask and 0x0080 != 0) {
        val p = take(40)
        val head = u32(p).toInt()
        entry(p, "statistics", context + listOf(CellularField("symbol_count", head ushr 5 and 15),
            CellularField("harq_id", head ushr 9 and 15), CellularField("mcs", head ushr 13 and 31),
            CellularField("rb_start", head ushr 24), CellularField("rb_count", u16(p + 4) and 511)), channel = "pusch")
    }
    if (mask and 0x0100 != 0) entry(take(20), "statistics", context, channel = "pucch")
    if (mask and 0x0200 != 0) entry(take(20), "statistics", context, channel = "srs")
}

private fun NrAccessBody.u24(at: Int) = u16(at) or (u8(at + 2) shl 16)
