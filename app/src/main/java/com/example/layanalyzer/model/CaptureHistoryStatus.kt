package com.example.layanalyzer.model

/** History presents archive integrity and conversion independently: conversion never repairs missing input. */
internal enum class CaptureHistoryStatus {
    Interrupted, RawComplete, RawIncomplete, RawIntegrityUnknown, CapturePartial, CaptureComplete,
    NoConversionInput, NotConverted, Converting, ConversionCancelled, ConversionFailed,
    Converted, PartiallyDecoded, ConversionUnknown
}

internal fun cellularConversionStatus(state: String?, records: Long?, undecoded: Long?): CaptureHistoryStatus =
    when (state) {
        "not_started" -> when (records) {
            0L -> CaptureHistoryStatus.NoConversionInput
            null -> CaptureHistoryStatus.ConversionUnknown
            else -> CaptureHistoryStatus.NotConverted
        }
        "running" -> CaptureHistoryStatus.Converting
        "cancelled" -> CaptureHistoryStatus.ConversionCancelled
        "failed" -> CaptureHistoryStatus.ConversionFailed
        "complete" -> if ((undecoded ?: 0) > 0) CaptureHistoryStatus.PartiallyDecoded else CaptureHistoryStatus.Converted
        else -> CaptureHistoryStatus.ConversionUnknown
    }

internal fun cellularIntegrityStatus(complete: Boolean?): CaptureHistoryStatus = when (complete) {
    true -> CaptureHistoryStatus.RawComplete
    false -> CaptureHistoryStatus.RawIncomplete
    null -> CaptureHistoryStatus.RawIntegrityUnknown
}

internal fun RecentCapture.historyStatuses(): List<CaptureHistoryStatus> = buildList {
    val raw = cellularRaw
    if (raw != null) {
        if (raw.interrupted) add(CaptureHistoryStatus.Interrupted)
        if (raw.rawComplete != true) add(cellularIntegrityStatus(raw.rawComplete))
        else if (!raw.complete && !raw.interrupted) add(CaptureHistoryStatus.CapturePartial)
        add(cellularConversionStatus(raw.conversionState, raw.recordCount, raw.undecodedRecords))
    } else cellular?.let { info ->
        add(when {
            info.interrupted -> CaptureHistoryStatus.Interrupted
            info.complete -> CaptureHistoryStatus.CaptureComplete
            else -> CaptureHistoryStatus.CapturePartial
        })
    }
}
