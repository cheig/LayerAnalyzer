// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.model

enum class CellularRat {
    LTE,
    NR;

    companion object {
        fun fromWire(value: String?): CellularRat? = when (value?.trim()?.uppercase()) {
            "LTE" -> LTE
            "NR" -> NR
            else -> null
        }
    }
}

enum class RrcMetricKind {
    RSRP,
    RSRQ,
    SINR
}

enum class RrcMobilityEventType {
    RRCSetup,
    RRCReconfiguration,
    RRCReestablishment,
    RRCRelease,
    MeasurementReport;

    companion object {
        fun fromWire(value: String?): RrcMobilityEventType? = when (value?.trim()) {
            "RRCSetup" -> RRCSetup
            "RRCReconfiguration" -> RRCReconfiguration
            "RRCReestablishment" -> RRCReestablishment
            "RRCRelease" -> RRCRelease
            "MeasurementReport" -> MeasurementReport
            else -> null
        }
    }
}

data class RrcMeasurementSample(
    val frameNumber: Long,
    val relTimeSec: Double,
    val rat: CellularRat,
    val isServing: Boolean,
    val pci: Int? = null,
    val arfcn: Int? = null,
    val rsrpIndex: Int? = null,
    val rsrpDbm: Double? = null,
    val rsrqIndex: Int? = null,
    val rsrqDb: Double? = null,
    val sinrIndex: Int? = null,
    val sinrDb: Double? = null,
    val fieldAbbrev: String = ""
) {
    fun valueFor(kind: RrcMetricKind): Double? = when (kind) {
        RrcMetricKind.RSRP -> rsrpDbm
        RrcMetricKind.RSRQ -> rsrqDb
        RrcMetricKind.SINR -> sinrDb
    }

    fun rawIndexFor(kind: RrcMetricKind): Int? = when (kind) {
        RrcMetricKind.RSRP -> rsrpIndex
        RrcMetricKind.RSRQ -> rsrqIndex
        RrcMetricKind.SINR -> sinrIndex
    }
}

data class RrcMobilityEvent(
    val frameNumber: Long,
    val relTimeSec: Double,
    val rat: CellularRat,
    val eventType: RrcMobilityEventType,
    val isHandover: Boolean = false,
    val isServing: Boolean = true,
    val pci: Int? = null,
    val arfcn: Int? = null,
    val measId: Int? = null,
    val eventTag: String? = null,
    val summary: String = "",
    val rsrpIndex: Int? = null,
    val rsrpDbm: Double? = null,
    val rsrqIndex: Int? = null,
    val rsrqDb: Double? = null,
    val sinrIndex: Int? = null,
    val sinrDb: Double? = null,
    val fieldAbbrev: String = ""
)

data class CellularRrcReport(
    val totalRrcFrames: Int = 0,
    val samples: List<RrcMeasurementSample> = emptyList(),
    val events: List<RrcMobilityEvent> = emptyList(),
    val samplesTruncated: Boolean = false,
    val eventsTruncated: Boolean = false
) {
    val hasMeasurements: Boolean get() = samples.isNotEmpty()
    val hasAnyData: Boolean get() = samples.isNotEmpty() || events.isNotEmpty()
}

data class CellularRrcState(
    val isLoading: Boolean = false,
    val report: CellularRrcReport? = null,
    val failed: Boolean = false,
    val errorMessage: String? = null
)
