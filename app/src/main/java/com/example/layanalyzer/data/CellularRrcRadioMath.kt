// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.data

import com.example.layanalyzer.model.CellularRat
import com.example.layanalyzer.model.RrcMetricKind
import java.util.Locale

data class ConvertedRadioMetric(
    val rawIndex: Int,
    val value: Double,
    val unit: String,
    val formatted: String
)

/**
 * 3GPP TS 36.133 (LTE) 与 TS 38.133 (NR) 无线测量量化索引换算。
 * 越界索引一律返回 null，绝不捏造或截断回退值。
 */
object CellularRrcRadioMath {

    fun lteRsrp(index: Int): ConvertedRadioMetric? {
        if (index !in 0..97) return null
        return when (index) {
            0 -> ConvertedRadioMetric(index, -140.0, "dBm", "< -140 dBm (idx 0)")
            97 -> ConvertedRadioMetric(index, -44.0, "dBm", ">= -44 dBm (idx 97)")
            else -> {
                val dbm = index - 141
                ConvertedRadioMetric(index, dbm.toDouble(), "dBm", "$dbm dBm (idx $index)")
            }
        }
    }

    /** TS 36.133 §9.1.7 (0..34). */
    fun lteRsrq(index: Int): ConvertedRadioMetric? {
        if (index !in 0..34) return null
        return when (index) {
            0 -> ConvertedRadioMetric(index, -19.5, "dB", "< -19.5 dB (idx 0)")
            34 -> ConvertedRadioMetric(index, -3.0, "dB", ">= -3.0 dB (idx 34)")
            else -> {
                val db = (index - 40) * 0.5
                ConvertedRadioMetric(index, db, "dB", "${formatHalfDb(db)} dB (idx $index)")
            }
        }
    }

    /** TS 36.133 §9.1.24 (0..127). */
    fun lteSinr(index: Int): ConvertedRadioMetric? = convertSinr(index)

    /** TS 38.133 §10.1.6.1 SS-RSRP (0..127). */
    fun nrRsrp(index: Int): ConvertedRadioMetric? {
        if (index !in 0..127) return null
        return when (index) {
            0 -> ConvertedRadioMetric(index, -156.0, "dBm", "< -156 dBm (idx 0)")
            127 -> ConvertedRadioMetric(index, -31.0, "dBm", ">= -31 dBm (idx 127)")
            else -> {
                val dbm = index - 157
                ConvertedRadioMetric(index, dbm.toDouble(), "dBm", "$dbm dBm (idx $index)")
            }
        }
    }

    /** TS 38.133 §10.1.11.1 SS-RSRQ (0..127). */
    fun nrRsrq(index: Int): ConvertedRadioMetric? {
        if (index !in 0..127) return null
        return when (index) {
            0 -> ConvertedRadioMetric(index, -43.0, "dB", "< -43.0 dB (idx 0)")
            127 -> ConvertedRadioMetric(index, 20.0, "dB", ">= 20.0 dB (idx 127)")
            else -> {
                val db = (index - 87) * 0.5
                ConvertedRadioMetric(index, db, "dB", "${formatHalfDb(db)} dB (idx $index)")
            }
        }
    }

    /** TS 38.133 §10.1.16.1 SS-SINR (0..127). */
    fun nrSinr(index: Int): ConvertedRadioMetric? = convertSinr(index)

    fun convert(rat: CellularRat, kind: RrcMetricKind, rawIndex: Int): ConvertedRadioMetric? =
        when (rat) {
            CellularRat.LTE -> when (kind) {
                RrcMetricKind.RSRP -> lteRsrp(rawIndex)
                RrcMetricKind.RSRQ -> lteRsrq(rawIndex)
                RrcMetricKind.SINR -> lteSinr(rawIndex)
            }
            CellularRat.NR -> when (kind) {
                RrcMetricKind.RSRP -> nrRsrp(rawIndex)
                RrcMetricKind.RSRQ -> nrRsrq(rawIndex)
                RrcMetricKind.SINR -> nrSinr(rawIndex)
            }
        }

    fun formatMetric(rat: CellularRat, kind: RrcMetricKind, rawIndex: Int?): String? {
        val index = rawIndex ?: return null
        return convert(rat, kind, index)?.formatted
    }

    private fun convertSinr(index: Int): ConvertedRadioMetric? {
        if (index !in 0..127) return null
        return when (index) {
            0 -> ConvertedRadioMetric(index, -23.0, "dB", "< -23.0 dB (idx 0)")
            127 -> ConvertedRadioMetric(index, 40.0, "dB", ">= 40.0 dB (idx 127)")
            else -> {
                val db = (index - 47) * 0.5
                ConvertedRadioMetric(index, db, "dB", "${formatHalfDb(db)} dB (idx $index)")
            }
        }
    }

    private fun formatHalfDb(value: Double): String = String.format(Locale.US, "%.1f", value)
}
