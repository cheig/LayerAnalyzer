package com.example.layanalyzer.model

internal enum class FlowMode(val key: String) {
    All("all"), Tcp("tcp"), Web("web"), Dns("dns"), Cellular("cellular")
}

internal data class FlowRequest(val mode: FlowMode = FlowMode.All, val selection: String = "")

internal data class FlowEvent(
    val frameNumber: Long,
    val relTimeSec: Double,
    val srcNode: Int,
    val dstNode: Int,
    val protocol: String,
    val summary: String,
    val severity: String,
    val peerFrame: Long?,
    val latencyMs: Double?
)

internal data class FlowGraph(
    val nodes: List<String>,
    val events: List<FlowEvent>,
    val nodesMerged: Boolean,
    val eventsTruncated: Boolean
)

internal data class FlowGraphState(
    val request: FlowRequest,
    val graph: FlowGraph? = null,
    val failed: Boolean = false
)
