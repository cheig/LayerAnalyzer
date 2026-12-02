package com.example.layanalyzer.capture.cellular

/** SCAT's 2.7/2.9/2.10/3.0 ML1 measurement database, with one result per fixed block. */
internal fun NrAccessBody.nrMeasurementDatabase() {
    val start = when (major) {
        2 -> {
            requireVersion(2, 7, 9, 10)
            take(if (minor == 7) 16 else 20)
        }
        else -> {
            requireVersion(3, 0)
            take(20)
        }
    }
    val v3 = major == 3
    val shortBeam = !v3 && minor != 10
    val counts = start + if (!v3 && minor == 7) 4 else 8
    val layers = u8(counts)
    entry(start, "measurement", listOf(CellularField("layout_version", version), CellularField("layer_count", layers),
        CellularField("ssb_periodicity_raw", u8(counts + 1)), CellularField("frequency_offset_raw", u32(counts + 4)),
        CellularField("timing_offset_raw", u32(counts + 8))))
    repeat(layers) { layerIndex ->
        val layer = take(if (v3) 40 else 32)
        val pci = u16(layer + 6)
        val arfcn = u32(layer)
        val carrierContext = buildList {
            add(CellularField("layer_index", layerIndex))
            add(CellularField("nr_arfcn", arfcn))
            if (v3) add(CellularField("carrier_id", u8(layer + 4)))
        }
        val rawCellCount = u8(layer + if (v3) 5 else 4)
        val servingIndex = u8(layer + if (v3) 8 else 5)
        // The reference uses the serving index as a fallback length for the two sentinel counts.
        val cells = if (rawCellCount in 1..254) rawCellCount else servingIndex.takeIf { it in 1..254 } ?: 0
        val beamBase = layer + if (v3) 28 else 20
        entry(layer, "measurement", carrierContext + buildList {
            add(CellularField("serving_pci", pci))
            add(CellularField("serving_cell_index_raw", servingIndex))
            add(CellularField("serving_ssb", u8(layer + if (v3) 9 else 8) and 15))
            add(CellularField("cell_count_raw", rawCellCount))
            add(CellularField("cell_count", cells))
            add(CellularField("cell_count_basis", if (rawCellCount in 1..254) "explicit" else
                if (cells == 0) "sentinel_no_cells" else "serving_index_fallback"))
            repeat(if (v3) 4 else 2) { rx -> addAll(q7("serving_rsrp_rx$rx", layer + 12 + rx * 4, "dBm")) }
            addAll(rxBeam("serving_rx_beam0", beamBase))
            addAll(rxBeam("serving_rx_beam1", beamBase + 2))
            add(CellularField("serving_rfic_id", u16(beamBase + 4)))
            add(CellularField("serving_subarray0", u16(beamBase + 8)))
            add(CellularField("serving_subarray1", u16(beamBase + 10)))
        })
        repeat(cells) { cellIndex ->
            val cell = take(16)
            val beamCount = u8(cell + 4)
            val cellContext = carrierContext + listOf(CellularField("cell_index", cellIndex), CellularField("pci", u16(cell)))
            entry(cell, "measurement", cellContext + listOf(CellularField("pbch_sfn", u16(cell + 2)),
                CellularField("beam_count", beamCount)) + q7("cell_rsrp", cell + 8, "dBm") + q7("cell_rsrq", cell + 12, "dB"))
            repeat(beamCount) { beamIndex ->
                val beam = take(if (shortBeam) 44 else 84)
                val filtered = beam + if (shortBeam) 28 else 68
                entry(beam, "measurement", cellContext + buildList {
                    add(CellularField("beam_index", beamIndex))
                    add(CellularField("ssb_index", u16(beam)))
                    addAll(rxBeam("rx_beam0", beam + 4))
                    addAll(rxBeam("rx_beam1", beam + 6))
                    add(CellularField("ssb_ref_timing_raw", u64(beam + 12)))
                    addAll(q7("rsrp_rx0", beam + 20, "dBm"))
                    addAll(q7("rsrp_rx1", beam + 24, "dBm"))
                    addAll(q7("nr2nr_filtered_rsrp", filtered, "dBm"))
                    addAll(q7("nr2nr_filtered_rsrq", filtered + 4, "dB"))
                    addAll(q7("l2nr_filtered_rsrp", filtered + 8, "dBm"))
                    addAll(q7("l2nr_filtered_rsrq", filtered + 12, "dB"))
                })
            }
        }
    }
}

private fun NrAccessBody.rxBeam(name: String, offset: Int): List<CellularField> {
    val raw = u16(offset)
    return listOf(CellularField(name, if (raw == 0xffff) "not_available" else raw))
}

private fun NrAccessBody.q7(name: String, offset: Int, unit: String) = buildList {
    val raw = u32(offset)
    add(CellularField("${name}_raw", raw))
    // SCAT uses a negative-domain Q7 conversion and special-cases zero. Do not present
    // an all-zero raw value as a physical reading or infer validity from any other bits.
    if (raw != 0L) add(CellularField(name, (raw and 0x7fff) / 128.0 - 256.0, unit))
}
