package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.Downlink

/** Field logs are not OTA bit streams. Never reconstruct PER or NAS bytes from these values. */
internal object CellularControlFields {
    // Use the packed field widths, not the permissive upper bound of SCAT's v1-v3 slices.
    private val lteMibSizes = mapOf(1 to 9, 2 to 11, 3 to 12, 17 to 18)
    private val nrServingStarts = mapOf(4 to 4, 0x30000 to 4, 0x30002 to 7, 0x30003 to 7, 0x30004 to 8)

    fun parse(input: CellularParserInput): CellularParsedEntry {
        val raw = input.record.callbackBytes
        val b = 12
        val code = input.record.code
        val nr = code in setOf(0xb822, 0xb823, 0xb80c)
        val version = input.version(b, if (nr) 4 else 1)?.toInt()
            ?: return input.controlFailure(RawRecordStatus.TruncatedBySource)
        val size = when (code) {
            0xb0c1 -> lteMibSizes[version]
            0xb0c2 -> when (version) { 2 -> 25; 3 -> 29; else -> null }
            0xb822 -> when (version) { 3 -> 14; 0x20000 -> 15; else -> null }
            0xb823 -> nrServingStarts[version]?.plus(if (version == 4) 34 else 42)
            0xb80c -> 26.takeIf { version == 1 || version == 0x30000 }
            else -> null
        } ?: return input.controlFailure(RawRecordStatus.UnsupportedVersion)
        if (raw.size - b < size) return input.controlFailure(RawRecordStatus.TruncatedBySource)
        if (raw.size - b != size) return input.controlFailure(RawRecordStatus.MalformedRecord)

        fun u8(at: Int) = raw.controlU8(b + at)
        fun le(at: Int, n: Int) = raw.controlLe(b + at, n)
        fun hex(at: Int, n: Int) = raw.controlHex(b + at, n)
        val fields = mutableListOf(CellularField("layout_version", version))
        fun num(name: String, at: Int, width: Int = 1, unit: String? = null) =
            fields.add(CellularField(name, if (width <= 2) le(at, width).toInt() else le(at, width), unit))
        fun bytes(name: String, at: Int, width: Int) = fields.add(CellularField(name, hex(at, width)))
        var cell: CellularConfiguration? = null
        val mib = code == 0xb0c1 || code == 0xb822
        when (code) {
            0xb0c1 -> {
                val width = if (version == 1) 2 else 4
                val sfn = 3 + width
                num("pci", 1, 2); num("earfcn", 3, width); num("sfn", sfn, 2)
                if (version == 17) {
                    num("sfn_msb4", 9); num("hsfn_lsb2", 10); num("sib1_scheduling_info", 11)
                    num("si_value_tag", 12); num("access_barring", 13); num("operation_mode", 14)
                    num("operation_mode_info", 15, 2); num("tx_antennas", 17)
                } else {
                    num("tx_antennas", sfn + 2); num("bandwidth", sfn + 3, unit = "PRB")
                    if (version == 3) num("scheduling_info_sib1_br_r13", sfn + 4)
                }
                cell = input.context.servingCell("lte", le(1, 2).toInt(), le(3, width), Downlink)
            }
            0xb0c2 -> {
                val width = if (version == 2) 2 else 4
                val bw = 3 + 2 * width
                num("pci", 1, 2); num("dl_earfcn", 3, width); num("ul_earfcn", 3 + width, width)
                num("dl_bandwidth", bw, unit = "PRB"); num("ul_bandwidth", bw + 1, unit = "PRB")
                num("cell_id", bw + 2, 4); num("tac", bw + 6, 2); num("band", bw + 8, 4)
                num("mcc", bw + 12, 2); num("mnc_digits", bw + 14); num("mnc", bw + 15, 2)
                num("allowed_access", bw + 17)
                input.context.rememberServingCell("lte", le(1, 2).toInt(), le(3, width), le(3 + width, width), fields.toList())
            }
            0xb822 -> {
                num("pci", 4, 2); num("nrarfcn", 6, 4); bytes("packed_properties", 10, size - 10)
                val packed = le(10, size - 10)
                fields += CellularField("sfn", (packed ushr (if (version == 3) 22 else 30)).toInt())
                val scs = ((packed ushr (if (version == 3) 0 else 7)) and 3).toInt()
                fields += CellularField("subcarrier_spacing", 15 shl scs, "kHz")
                cell = input.context.servingCell("nr", le(4, 2).toInt(), le(6, 4), Downlink)
            }
            0xb823 -> {
                val start = nrServingStarts.getValue(version)
                val dl = start + if (version == 4) 2 else 10
                if (start > 4) bytes("layout_prefix", 4, start - 4)
                num("pci", start, 2)
                if (version != 4) bytes("nr_cgi_le", start + 2, 8)
                num("dl_nrarfcn", dl, 4); num("ul_nrarfcn", dl + 4, 4)
                // Units for these DIAG values have not been independently confirmed.
                num("dl_bandwidth_raw", dl + 8, 2); num("ul_bandwidth_raw", dl + 10, 2)
                bytes("cell_id_le", dl + 12, 8); num("mcc", dl + 20, 2); num("mnc_digits", dl + 22)
                num("mnc", dl + 23, 2); num("allowed_access", dl + 25); num("tac", dl + 26, 4); num("band", dl + 30, 2)
                input.context.rememberServingCell("nr", le(start, 2).toInt(), le(dl, 4), le(dl + 4, 4), fields.toList())
            }
            0xb80c -> {
                num("mm5g_state", 4); num("mm5g_substate", 5, 2); bytes("plmn_bcd", 7, 3)
                bytes("guti", 10, 12); fields += CellularField("mm5g_update_status", raw[b + 22].toInt())
                fields += CellularField("tac", (u8(23) shl 16) or (u8(24) shl 8) or u8(25))
                input.context.rememberFiveGmmState()
            }
        }
        return CellularParsedEntry(CellularByteRange(b, size, size), if (code == 0xb80c) "state_event" else "configuration",
            RawRecordStatus.Converted, CellularCompleteness.Complete, if (mib) Downlink else null,
            if (mib) "log_code" else "unknown", fields = fields, configuration = cell)
    }
}
