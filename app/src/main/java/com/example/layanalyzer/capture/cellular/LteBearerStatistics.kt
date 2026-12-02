package com.example.layanalyzer.capture.cellular

/** Fixed per-bearer counter arrays. Some revisions widened byte counters, not PDU counts. */
internal object LteBearerStatistics {
    private val adapter = LteAccessSubpacket.adapter { statistics(it) }
    val adapters = listOf("qcom_lte_rlc_stats_dl", "qcom_lte_rlc_stats_ul", "qcom_lte_pdcp_stats_dl",
        "qcom_lte_pdcp_stats_ul").associateWith { adapter }

    private data class Layout(val header: Int, val stride: Int, val data: Int, val bytesWidth: Int = 4,
                              val retx: Int? = null, val integrity: Int? = null)

    private fun LteAccessSubpacket.statistics(emit: (CellularParsedEntry) -> Boolean) {
        val code = input.record.code
        val layout = when (code) {
            0xb087 -> {
                versionIs(0x42, 2, 3)
                if (version == 2) Layout(9, 182, 6, retx = 30) else Layout(9, 262, 6, 8, 42)
            }
            0xb097 -> { versionIs(0x47, 1); Layout(5, 126, 6, retx = 30) }
            0xb0a4 -> {
                versionIs(0xc4, 2, 41)
                if (version == 2) Layout(13, 167, 11, integrity = 47) else Layout(25, 175, 11, integrity = 43)
            }
            else -> {
                versionIs(0xc5, 1, 2, 3, 24, 26)
                when (version) {
                    1 -> Layout(5, 111, 11, retx = 47)
                    2 -> Layout(5, 141, 17, retx = 53)
                    3, 24 -> Layout(5, 253, 21, retx = 61)
                    else -> Layout(5, 293, 21, 8, 69)
                }
            }
        }
        val h = take(layout.header)
        val count = u8(h)
        val rows = take(count * layout.stride)
        finish()
        val pdcp = input.source.layer == "pdcp"
        val headerFields = buildList {
            add(CellularField("bearer_count", count))
            add(CellularField("error_count", u32(h + if (code == 0xb087) 5 else 1)))
            if (code == 0xb087 || code == 0xb0a4) add(CellularField("queue_full_count", u32(h + if (pdcp) 5 else 1)))
            if (code == 0xb0a4) add(CellularField("queue_drop_count", u32(h + 9)))
            add(CellularField("counter_interval", "not_reported"))
        }
        if (!emit(entry("statistics", headerFields, start, rows))) return
        for (i in 0 until count) {
            val row = rows + i * layout.stride
            val index = u8(row)
            val mode = u8(row + 1)
            val cfg = input.context.lteBearer(input.source.layer, input.source.direction, index)
                ?.takeIf { it.fields.any { f -> f.name == "bearer_mode_raw" && f.value == mode } }
            val fields = buildList {
                add(CellularField("bearer_config_index", index))
                add(CellularField("bearer_mode_raw", mode))
                if (pdcp) add(CellularField("pdcp_header_length", u8(row + 2), "bytes"))
                add(CellularField("reset_count", u32(row + if (pdcp) 3 else 2)))
                add(CellularField("data_pdu_count", u32(row + layout.data)))
                val bytes = row + layout.data + 4
                add(CellularField("data_pdu_bytes", if (layout.bytesWidth == 8) u64(bytes) else u32(bytes), "bytes"))
                layout.retx?.let { add(CellularField(if (pdcp) "handover_retx_count" else "retx_pdu_count", u32(row + it))) }
                layout.integrity?.let { add(CellularField("integrity_failure_count", u32(row + it))) }
            }
            if (!emit(entry("statistics", fields, row, row + layout.stride, cfg))) return
        }
    }
}
