// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.model

internal enum class TcpGraphTab {
    Stevens,
    Throughput,
    Rtt,
    Window
}

internal data class TcpGraphRequest(
    val streamIndex: Int = -1,
    val direction: Int = 0,
    val maxPoints: Int = 800,
    val selection: String = "",
    val title: String = ""
)

internal data class TcpStreamPoint(
    val frameNumber: Long,
    val relTimeSec: Double,
    val seq: Long,
    val len: Int
)

internal data class TcpAnomalyPoint(
    val frameNumber: Long,
    val relTimeSec: Double,
    val seq: Long,
    val kind: String
)

internal data class TcpThroughputPoint(
    val frameNumber: Long,
    val relTimeSec: Double,
    val bps: Double,
    val avgBps: Double
)

internal data class TcpRttPoint(
    val frameNumber: Long,
    val relTimeSec: Double,
    val rttMs: Double
)

internal data class TcpRttSummary(
    val count: Int = 0,
    val minMs: Double = 0.0,
    val maxMs: Double = 0.0,
    val avgMs: Double = 0.0,
    val p50Ms: Double = 0.0,
    val p95Ms: Double = 0.0
)

internal data class TcpWindowPoint(
    val frameNumber: Long,
    val relTimeSec: Double,
    val windowBytes: Long,
    val bytesInFlight: Long,
    val scaleFactor: Int
)

internal data class TcpStreamGraph(
    val streamIndex: Int,
    val direction: Int,
    val clientEndpoint: String,
    val serverEndpoint: String,
    val totalFrames: Int,
    val directionFrames: Int,
    val relativeSeqEnabled: Boolean,
    val hasCapturedLoss: Boolean,
    val missingHandshake: Boolean,
    val downsampled: Boolean,
    val stevens: List<TcpStreamPoint>,
    val anomalies: List<TcpAnomalyPoint>,
    val throughput: List<TcpThroughputPoint>,
    val rtt: List<TcpRttPoint>,
    val rttSummary: TcpRttSummary,
    val window: List<TcpWindowPoint>
)

internal data class TcpStreamGraphState(
    val request: TcpGraphRequest,
    val graph: TcpStreamGraph? = null,
    val failed: Boolean = false,
    val errorMessage: String? = null
)

data class SrtHistogramBucket(
    val label: String,
    val count: Int
)

data class SrtProcedureStat(
    val procedure: String,
    val count: Int,
    val minMs: Double,
    val maxMs: Double,
    val avgMs: Double,
    val p50Ms: Double,
    val p95Ms: Double,
    val maxFrameNumber: Long,
    val filter: String
)

data class SrtProtocolTable(
    val protocol: String,
    val totalTransactions: Int = 0,
    val minMs: Double = 0.0,
    val maxMs: Double = 0.0,
    val avgMs: Double = 0.0,
    val p50Ms: Double = 0.0,
    val p95Ms: Double = 0.0,
    val histogram: List<SrtHistogramBucket> = emptyList(),
    val procedures: List<SrtProcedureStat> = emptyList()
)

data class SrtReport(
    val totalTransactions: Int = 0,
    val tables: List<SrtProtocolTable> = emptyList()
)

data class SrtUiState(
    val isLoading: Boolean = false,
    val report: SrtReport? = null,
    val error: String? = null
)

/** 从协议树中递归提取 `tcp.stream` 索引，若当前帧不含 TCP 节点或无效则返回 null。 */
internal fun extractTcpStreamIndex(root: ProtocolNode?): Int? {
    if (root == null) return null
    val filter = root.filter?.trim()
    if (filter.equals("tcp.stream", ignoreCase = true)) {
        val raw = root.filterValue?.trim()?.removeSurrounding("\"")
            ?: root.value?.trim()
        raw?.toIntOrNull()?.takeIf { it >= 0 }?.let { return it }
    }
    for (child in root.children) {
        extractTcpStreamIndex(child)?.let { return it }
    }
    return null
}
