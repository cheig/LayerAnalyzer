package com.example.layanalyzer.capture.cellular

internal object CellularLiveFixtures {
    /** All 11 subscribed codes, including both NAS directions and both NAS message families. */
    val samples: List<CellularReadableFixtures.Sample> = CellularFullItem.entries.flatMap { item ->
        item.codes.map { code ->
            when (item) {
                CellularFullItem.Lte -> CellularReadableFixtures.samples[0]
                CellularFullItem.Nr -> CellularReadableFixtures.samples[1]
                CellularFullItem.Ims -> CellularReadableFixtures.samples[2]
                CellularFullItem.Eps -> CellularReadableFixtures.samples[3].copy(code = code,
                    pdu = if (code <= 0xb0e3) byteArrayOf(2, 1, 0xd9.toByte()) else byteArrayOf(7, 0x46))
                CellularFullItem.FiveGs -> CellularReadableFixtures.samples[4].copy(code = code,
                    pdu = if (code <= 0xb801) byteArrayOf(0x2e, 1, 1, 0xd4.toByte()) else byteArrayOf(0x7e, 0, 0x43))
            }
        }
    }

    fun records() = samples.mapIndexed { index, sample -> CellularReadableFixtures.record(index + 1L, sample) }

    fun unknown(id: Long) = LteFullFixtures.record(id, 1, byteArrayOf(0, 0, 0), version = 31)
    fun fragmented(id: Long) = CellularReadableFixtures.record(id, CellularReadableFixtures.samples[1])
        .also { it.callbackBytes[46] = 1 }
}
