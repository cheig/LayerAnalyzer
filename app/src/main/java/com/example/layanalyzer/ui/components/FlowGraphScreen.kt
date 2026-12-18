package com.example.layanalyzer.ui.components

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.model.FlowEvent
import com.example.layanalyzer.model.FlowGraph
import com.example.layanalyzer.model.FlowGraphState
import com.example.layanalyzer.model.FlowMode
import com.example.layanalyzer.model.FlowRequest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun FlowGraphScreen(
    state: FlowGraphState,
    onRequest: (FlowRequest) -> Unit,
    onPacketClick: (Long) -> Unit,
    onBack: () -> Unit
) {
    BackHandler(onBack = onBack)
    val request = state.request
    val graph = state.graph
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        if (uri != null && graph != null) {
            scope.launch {
                val success = withContext(Dispatchers.IO) {
                    runCatching {
                        checkNotNull(context.contentResolver.openOutputStream(uri)).bufferedWriter().use {
                            it.write(graph.exportSummary(request.mode))
                        }
                    }.isSuccess
                }
                val message = if (success) R.string.flow_saved else R.string.flow_save_error
                Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
            }
        }
    }
    Scaffold(topBar = {
        TopAppBar(
            title = { Text(stringResource(R.string.flow_graph)) },
            navigationIcon = {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back))
                }
            },
            actions = {
                IconButton(
                    enabled = !graph?.events.isNullOrEmpty(),
                    onClick = { save.launch("flow-${request.mode.key}.txt") }
                ) { Icon(Icons.Default.FileDownload, stringResource(R.string.flow_export)) }
            }
        )
    }) { padding ->
        Column(Modifier.padding(padding).fillMaxSize()) {
            Text(
                stringResource(if (request.selection.isBlank()) R.string.current_filter_scope else R.string.flow_scope_selected),
                modifier = Modifier.padding(horizontal = 12.dp), style = MaterialTheme.typography.labelMedium
            )
            Row(
                Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FlowMode.entries.forEach { mode ->
                    FilterChip(
                        selected = mode == request.mode,
                        onClick = { if (mode != request.mode) onRequest(request.copy(mode = mode)) },
                        label = { Text(mode.label()) }
                    )
                }
            }
            when {
                graph != null -> FlowGraphContent(graph, onPacketClick)
                state.failed -> Column(Modifier.padding(12.dp)) {
                    Text(stringResource(R.string.flow_error), color = MaterialTheme.colorScheme.error)
                    TextButton(onClick = { onRequest(request) }) { Text(stringResource(R.string.retry)) }
                }
                else -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
            }
        }
    }
}

@Composable
private fun FlowMode.label(): String = when (this) {
    FlowMode.All -> stringResource(R.string.flow_all)
    FlowMode.Tcp -> "TCP"
    FlowMode.Web -> stringResource(R.string.flow_web)
    FlowMode.Dns -> "DNS"
    FlowMode.Cellular -> stringResource(R.string.flow_cellular)
}

@Composable
private fun FlowGraphContent(graph: FlowGraph, onPacketClick: (Long) -> Unit) {
    val other = stringResource(R.string.flow_other)
    val model = remember(graph, other) {
        val labels = if (graph.nodesMerged) graph.nodes.dropLast(1) + other else graph.nodes
        val arrows = graph.events.mapIndexed { index, event ->
            SequenceArrow(
                event.srcNode, event.dstNode, event.label(), event.frameNumber, event.relTimeSec,
                index.toFloat() / graph.events.lastIndex.coerceAtLeast(1), event.severity
            )
        }
        SequenceModel(labels, labels.size, arrows)
    }
    val rows = remember(model) {
        model.arrows.map { arrow ->
            val direction = "${model.laneLabels[arrow.fromLane]} → ${model.laneLabels[arrow.toLane]}"
            "%.6fs | %s | %s | #%d".format(Locale.US, arrow.timeRelSec, direction, arrow.label, arrow.frame)
        }
    }
    var diagram by rememberSaveable { mutableStateOf(rows.size <= SEQUENCE_DIAGRAM_LIMIT) }
    var timeline by rememberSaveable { mutableStateOf(false) }
    if (rows.isNotEmpty()) {
        Row(
            Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            FilterChip(diagram, { diagram = true }, { Text(stringResource(R.string.voip_detail_flow_diagram)) })
            FilterChip(!diagram, { diagram = false }, { Text(stringResource(R.string.voip_detail_flow_list)) })
            if (diagram) {
                FilterChip(!timeline, { timeline = false }, { Text(stringResource(R.string.flow_uniform)) })
                FilterChip(timeline, { timeline = true }, { Text(stringResource(R.string.flow_time)) })
            }
        }
        Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp)) {
            Text(stringResource(R.string.flow_summary, model.laneCount, rows.size), style = MaterialTheme.typography.labelMedium)
            if (graph.nodesMerged) GraphNotice(stringResource(R.string.flow_merged))
            if (graph.eventsTruncated) GraphNotice(stringResource(R.string.flow_truncated, rows.size))
        }
    }
    SequenceFlowDiagram(model, rows, diagram, onPacketClick, Modifier.fillMaxSize(), timeline) {
        Text(stringResource(R.string.flow_empty), modifier = Modifier.padding(12.dp))
    }
}

@Composable
private fun GraphNotice(text: String) {
    Text(text, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.tertiary)
}

private fun FlowEvent.label() = buildString {
    append(protocol)
    peerFrame?.let { append(" ↔ #$it") }
    latencyMs?.let { append(" %.2f ms".format(Locale.US, it)) }
    if (summary.isNotBlank()) append(" · $summary")
}

internal fun FlowGraph.exportSummary(mode: FlowMode) = buildString {
    appendLine("Flow graph · ${mode.key} · ${nodes.size} lanes · ${events.size} events")
    if (nodesMerged) appendLine("Extra endpoints merged into lane ${nodes.size}")
    if (eventsTruncated) appendLine("Events truncated")
    appendLine("Frame | Seconds | Lanes | Protocol | Severity | Peer frame | Latency (ms)")
    for (event in events) {
        val direction = "${event.srcNode + 1} -> ${event.dstNode + 1}"
        val protocol = event.protocol.filter { it.isLetterOrDigit() || it in " /.-" }
        append("${event.frameNumber} | ${event.relTimeSec} | $direction | $protocol | ${event.severity}")
        appendLine(" | ${event.peerFrame ?: ""} | ${event.latencyMs ?: ""}")
    }
}
