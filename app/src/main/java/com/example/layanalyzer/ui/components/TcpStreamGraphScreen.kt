// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ui.components

import android.graphics.Paint
import android.graphics.Typeface
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.model.TcpAnomalyPoint
import com.example.layanalyzer.model.TcpGraphRequest
import com.example.layanalyzer.model.TcpGraphTab
import com.example.layanalyzer.model.TcpStreamGraph
import com.example.layanalyzer.model.TcpStreamGraphState
import java.util.Locale
import kotlin.math.abs

private data class ChartPoint(
    val x: Double,
    val y: Double,
    val ySecondary: Double? = null,
    val frameNumber: Long
)

private val ColorRetransmission = Color(0xFFE65100)
private val ColorOutOfOrder = Color(0xFF7B1FA2)
private val ColorSack = Color(0xFF00838F)
private val ColorZeroWindow = Color(0xFFF9A825)
private val ColorReset = Color(0xFFC62828)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun TcpStreamGraphScreen(
    state: TcpStreamGraphState,
    onRequest: (TcpGraphRequest) -> Unit,
    onPacketClick: (Long) -> Unit,
    onBack: () -> Unit
) {
    BackHandler(onBack = onBack)
    val graph = state.graph
    val request = state.request
    var selectedTab by rememberSaveable { mutableStateOf(TcpGraphTab.Stevens) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = request.title.ifBlank { stringResource(R.string.tcp_stream_graph) },
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (graph != null) {
                            Text(
                                text = stringResource(
                                    R.string.tcp_graph_subtitle,
                                    graph.streamIndex,
                                    graph.directionFrames,
                                    graph.totalFrames
                                ),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                },
                actions = {
                    IconButton(
                        enabled = graph != null,
                        onClick = {
                            val nextDir = if (request.direction == 0) 1 else 0
                            onRequest(request.copy(direction = nextDir))
                        }
                    ) {
                        Icon(
                            Icons.Default.SwapHoriz,
                            contentDescription = stringResource(
                                if (request.direction == 0) R.string.tcp_graph_dir_s2c else R.string.tcp_graph_dir_c2s
                            )
                        )
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
        ) {
            DirectionSelectorBar(
                direction = request.direction,
                clientEndpoint = graph?.clientEndpoint.orEmpty(),
                serverEndpoint = graph?.serverEndpoint.orEmpty(),
                onSelectDirection = { nextDir ->
                    if (nextDir != request.direction) onRequest(request.copy(direction = nextDir))
                }
            )
            TcpGraphTabBar(selectedTab = selectedTab, onSelectTab = { selectedTab = it })

            when {
                graph != null -> TcpStreamGraphBody(
                    graph = graph,
                    selectedTab = selectedTab,
                    onPacketClick = onPacketClick
                )
                state.failed -> Column(Modifier.padding(16.dp)) {
                    Text(
                        text = state.errorMessage ?: stringResource(R.string.tcp_graph_error),
                        color = MaterialTheme.colorScheme.error
                    )
                    Spacer(Modifier.height(8.dp))
                    TextButton(onClick = { onRequest(request) }) {
                        Text(stringResource(R.string.retry))
                    }
                }
                else -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
            }
        }
    }
}

@Composable
private fun DirectionSelectorBar(
    direction: Int,
    clientEndpoint: String,
    serverEndpoint: String,
    onSelectDirection: (Int) -> Unit
) {
    Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp)) {
        if (clientEndpoint.isNotBlank() && serverEndpoint.isNotBlank()) {
            val endpointText = if (direction == 0) "$clientEndpoint → $serverEndpoint" else "$serverEndpoint → $clientEndpoint"
            Text(
                text = endpointText,
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = direction == 0,
                onClick = { onSelectDirection(0) },
                label = { Text(stringResource(R.string.tcp_graph_dir_c2s)) }
            )
            FilterChip(
                selected = direction == 1,
                onClick = { onSelectDirection(1) },
                label = { Text(stringResource(R.string.tcp_graph_dir_s2c)) }
            )
        }
    }
}

@Composable
private fun TcpGraphTabBar(
    selectedTab: TcpGraphTab,
    onSelectTab: (TcpGraphTab) -> Unit
) {
    TabRow(selectedTabIndex = selectedTab.ordinal) {
        TcpGraphTab.entries.forEach { tab ->
            Tab(
                selected = selectedTab == tab,
                onClick = { onSelectTab(tab) },
                text = {
                    Text(
                        text = stringResource(
                            when (tab) {
                                TcpGraphTab.Stevens -> R.string.tcp_graph_tab_stevens
                                TcpGraphTab.Throughput -> R.string.tcp_graph_tab_throughput
                                TcpGraphTab.Rtt -> R.string.tcp_graph_tab_rtt
                                TcpGraphTab.Window -> R.string.tcp_graph_tab_window
                            }
                        ),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            )
        }
    }
}

@Composable
private fun TcpStreamGraphBody(
    graph: TcpStreamGraph,
    selectedTab: TcpGraphTab,
    onPacketClick: (Long) -> Unit
) {
    val scrollState = rememberScrollState()
    var selectedIndex by remember(graph, selectedTab) { mutableIntStateOf(-1) }

    val points = remember(graph, selectedTab) {
        when (selectedTab) {
            TcpGraphTab.Stevens -> graph.stevens.map { ChartPoint(it.relTimeSec, it.seq.toDouble(), null, it.frameNumber) }
            TcpGraphTab.Throughput -> graph.throughput.map { ChartPoint(it.relTimeSec, it.bps, it.avgBps, it.frameNumber) }
            TcpGraphTab.Rtt -> graph.rtt.map { ChartPoint(it.relTimeSec, it.rttMs, null, it.frameNumber) }
            TcpGraphTab.Window -> graph.window.map {
                ChartPoint(it.relTimeSec, it.windowBytes.toDouble(), it.bytesInFlight.toDouble(), it.frameNumber)
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        QualityWarningsSection(graph)

        if (selectedTab == TcpGraphTab.Rtt && graph.rttSummary.count > 0) {
            val s = graph.rttSummary
            Surface(
                tonalElevation = 1.dp,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = stringResource(
                        R.string.tcp_graph_rtt_summary,
                        s.count,
                        formatMs(s.minMs),
                        formatMs(s.avgMs),
                        formatMs(s.p50Ms),
                        formatMs(s.p95Ms),
                        formatMs(s.maxMs)
                    ),
                    modifier = Modifier.padding(10.dp),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
            }
        }

        if (points.isEmpty()) {
            Text(
                text = stringResource(
                    if (selectedTab == TcpGraphTab.Rtt) R.string.tcp_graph_no_rtt else R.string.tcp_graph_no_data
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 24.dp)
            )
            return@Column
        }

        val yUnitFormatter: (Double) -> String = remember(selectedTab) {
            when (selectedTab) {
                TcpGraphTab.Stevens -> { v -> formatCompactCount(v) }
                TcpGraphTab.Throughput -> { v -> formatBps(v) }
                TcpGraphTab.Rtt -> { v -> "${formatMs(v)} ms" }
                TcpGraphTab.Window -> { v -> formatBytesShort(v) }
            }
        }

        TcpChartCanvas(
            points = points,
            anomalies = if (selectedTab == TcpGraphTab.Stevens) graph.anomalies else emptyList(),
            selectedIndex = selectedIndex,
            yFormatter = yUnitFormatter,
            onSelectIndex = { selectedIndex = it }
        )

        ChartLegendRow(selectedTab = selectedTab, anomalies = if (selectedTab == TcpGraphTab.Stevens) graph.anomalies else emptyList())

        SelectedPointCard(
            graph = graph,
            selectedTab = selectedTab,
            selectedIndex = selectedIndex,
            onPacketClick = onPacketClick
        )
    }
}

@Composable
private fun QualityWarningsSection(graph: TcpStreamGraph) {
    val warnings = buildList {
        if (!graph.relativeSeqEnabled) add(stringResource(R.string.tcp_graph_warn_abs_seq))
        if (graph.hasCapturedLoss) add(stringResource(R.string.tcp_graph_warn_loss))
        if (graph.missingHandshake) add(stringResource(R.string.tcp_graph_warn_no_handshake))
        if (graph.downsampled) add(stringResource(R.string.tcp_graph_warn_downsampled))
    }
    if (warnings.isEmpty()) return
    Surface(
        color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.65f),
        shape = MaterialTheme.shapes.small,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            warnings.forEach { message ->
                Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(
                        Icons.Default.Warning,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onTertiaryContainer,
                        modifier = Modifier.size(16.dp).padding(top = 2.dp)
                    )
                    Text(
                        text = message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onTertiaryContainer
                    )
                }
            }
        }
    }
}

@Composable
private fun TcpChartCanvas(
    points: List<ChartPoint>,
    anomalies: List<TcpAnomalyPoint>,
    selectedIndex: Int,
    yFormatter: (Double) -> String,
    onSelectIndex: (Int) -> Unit
) {
    val density = LocalDensity.current
    val labelSizePx = with(density) { 10.dp.toPx() }
    val leftPadPx = with(density) { 56.dp.toPx() }
    val rightPadPx = with(density) { 12.dp.toPx() }
    val topPadPx = with(density) { 12.dp.toPx() }
    val bottomPadPx = with(density) { 24.dp.toPx() }

    val primaryColor = MaterialTheme.colorScheme.primary
    val secondaryColor = MaterialTheme.colorScheme.tertiary
    val gridColor = MaterialTheme.colorScheme.outlineVariant
    val labelColor = MaterialTheme.colorScheme.onSurfaceVariant.toArgb()
    val crosshairColor = MaterialTheme.colorScheme.secondary

    val paint = remember(labelSizePx, labelColor) {
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            textSize = labelSizePx
            color = labelColor
            typeface = Typeface.MONOSPACE
        }
    }

    val bounds = remember(points, anomalies) {
        var minX = points.minOf { it.x }
        var maxX = points.maxOf { it.x }
        var minY = points.minOf { minOf(it.y, it.ySecondary ?: it.y) }
        var maxY = points.maxOf { maxOf(it.y, it.ySecondary ?: it.y) }
        anomalies.forEach { a ->
            minX = minOf(minX, a.relTimeSec)
            maxX = maxOf(maxX, a.relTimeSec)
            minY = minOf(minY, a.seq.toDouble())
            maxY = maxOf(maxY, a.seq.toDouble())
        }
        if (maxX <= minX) maxX = minX + 1.0
        if (maxY <= minY) maxY = minY + 1.0
        listOf(minX, maxX, minY, maxY)
    }
    val minX = bounds[0]
    val maxX = bounds[1]
    val minY = bounds[2]
    val maxY = bounds[3]

    val currentPoints by rememberUpdatedState(points)
    val currentOnSelect by rememberUpdatedState(onSelectIndex)

    fun pickNearest(touchX: Float, widthPx: Float) {
        val plotW = (widthPx - leftPadPx - rightPadPx).coerceAtLeast(1f)
        val frac = ((touchX - leftPadPx) / plotW).coerceIn(0f, 1f)
        val targetX = minX + frac * (maxX - minX)
        var bestIdx = 0
        var bestDist = Double.MAX_VALUE
        currentPoints.forEachIndexed { idx, p ->
            val d = abs(p.x - targetX)
            if (d < bestDist) {
                bestDist = d
                bestIdx = idx
            }
        }
        currentOnSelect(bestIdx)
    }

    Surface(
        tonalElevation = 1.dp,
        shape = MaterialTheme.shapes.medium,
        modifier = Modifier.fillMaxWidth()
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(250.dp)
                .pointerInput(minX, maxX) {
                    detectTapGestures { offset ->
                        pickNearest(offset.x, size.width.toFloat())
                    }
                }
                .pointerInput(minX, maxX) {
                    detectHorizontalDragGestures(
                        onDragStart = { offset -> pickNearest(offset.x, size.width.toFloat()) },
                        onHorizontalDrag = { change, _ ->
                            pickNearest(change.position.x, size.width.toFloat())
                            change.consume()
                        }
                    )
                }
        ) {
            val plotW = (size.width - leftPadPx - rightPadPx).coerceAtLeast(1f)
            val plotH = (size.height - topPadPx - bottomPadPx).coerceAtLeast(1f)
            fun toX(x: Double): Float = leftPadPx + (((x - minX) / (maxX - minX)).toFloat().coerceIn(0f, 1f) * plotW)
            fun toY(y: Double): Float = topPadPx + ((1f - ((y - minY) / (maxY - minY)).toFloat().coerceIn(0f, 1f)) * plotH)

            // 网格与 Y 轴刻度
            val yTicks = 4
            for (step in 0..yTicks) {
                val frac = step.toFloat() / yTicks
                val yPx = topPadPx + (1f - frac) * plotH
                drawLine(
                    color = gridColor.copy(alpha = 0.55f),
                    start = Offset(leftPadPx, yPx),
                    end = Offset(leftPadPx + plotW, yPx),
                    strokeWidth = 1f
                )
                val value = minY + frac * (maxY - minY)
                drawIntoCanvas { canvas ->
                    canvas.nativeCanvas.drawText(
                        yFormatter(value),
                        4f,
                        yPx + labelSizePx * 0.35f,
                        paint
                    )
                }
            }

            // X 轴首尾与中点时间刻度
            for (step in 0..2) {
                val frac = step / 2f
                val xPx = leftPadPx + frac * plotW
                val tSec = minX + frac * (maxX - minX)
                val label = String.format(Locale.US, "%.2fs", tSec)
                val tw = paint.measureText(label)
                val textX = when (step) {
                    0 -> xPx
                    2 -> (xPx - tw).coerceAtLeast(leftPadPx)
                    else -> xPx - tw / 2f
                }
                drawIntoCanvas { canvas ->
                    canvas.nativeCanvas.drawText(label, textX, size.height - 6f, paint)
                }
            }

            // 次曲线（Throughput avgBps / Window bytesInFlight）
            if (points.any { it.ySecondary != null }) {
                val secPath = Path()
                var started = false
                points.forEach { pt ->
                    val ySec = pt.ySecondary ?: return@forEach
                    val xPx = toX(pt.x)
                    val yPx = toY(ySec)
                    if (!started) {
                        secPath.moveTo(xPx, yPx)
                        started = true
                    } else {
                        secPath.lineTo(xPx, yPx)
                    }
                }
                drawPath(
                    path = secPath,
                    color = secondaryColor,
                    style = Stroke(
                        width = 3f,
                        cap = StrokeCap.Round,
                        join = StrokeJoin.Round,
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 8f), 0f)
                    )
                )
            }

            // 主曲线
            val mainPath = Path()
            points.forEachIndexed { idx, pt ->
                val xPx = toX(pt.x)
                val yPx = toY(pt.y)
                if (idx == 0) mainPath.moveTo(xPx, yPx) else mainPath.lineTo(xPx, yPx)
            }
            if (points.size >= 2) {
                drawPath(
                    path = mainPath,
                    color = primaryColor,
                    style = Stroke(width = 3.5f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                )
            }
            if (points.size <= 120) {
                points.forEach { pt ->
                    drawCircle(color = primaryColor, radius = 4f, center = Offset(toX(pt.x), toY(pt.y)))
                }
            }

            // Stevens 异常事件标记点
            anomalies.forEach { anomaly ->
                drawAnomalyMarker(
                    center = Offset(toX(anomaly.relTimeSec), toY(anomaly.seq.toDouble())),
                    kind = anomaly.kind
                )
            }

            // 触摸选中十字线与高亮圈
            if (selectedIndex in points.indices) {
                val sel = points[selectedIndex]
                val sx = toX(sel.x)
                val sy = toY(sel.y)
                drawLine(
                    color = crosshairColor,
                    start = Offset(sx, topPadPx),
                    end = Offset(sx, topPadPx + plotH),
                    strokeWidth = 2f
                )
                drawCircle(color = crosshairColor, radius = 9f, center = Offset(sx, sy), style = Stroke(width = 3f))
                drawCircle(color = primaryColor, radius = 5f, center = Offset(sx, sy))
            }
        }
    }
}

private fun DrawScope.drawAnomalyMarker(center: Offset, kind: String) {
    val color = anomalyColor(kind)
    val r = 7f
    when (kind) {
        "reset" -> {
            drawLine(color, Offset(center.x - r, center.y - r), Offset(center.x + r, center.y + r), strokeWidth = 3f)
            drawLine(color, Offset(center.x - r, center.y + r), Offset(center.x + r, center.y - r), strokeWidth = 3f)
        }
        "retransmission" -> {
            val tri = Path().apply {
                moveTo(center.x, center.y - r)
                lineTo(center.x + r, center.y + r)
                lineTo(center.x - r, center.y + r)
                close()
            }
            drawPath(tri, color = color)
        }
        "out_of_order" -> {
            val dia = Path().apply {
                moveTo(center.x, center.y - r)
                lineTo(center.x + r, center.y)
                lineTo(center.x, center.y + r)
                lineTo(center.x - r, center.y)
                close()
            }
            drawPath(dia, color = color)
        }
        "zero_window" -> {
            drawRect(
                color = color,
                topLeft = Offset(center.x - r * 0.85f, center.y - r * 0.85f),
                size = androidx.compose.ui.geometry.Size(r * 1.7f, r * 1.7f)
            )
        }
        else -> {
            drawCircle(color = color, radius = r * 0.85f, center = center)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ChartLegendRow(
    selectedTab: TcpGraphTab,
    anomalies: List<TcpAnomalyPoint>
) {
    val primaryColor = MaterialTheme.colorScheme.primary
    val secondaryColor = MaterialTheme.colorScheme.tertiary
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        when (selectedTab) {
            TcpGraphTab.Stevens -> {
                val presentKinds = anomalies.map { it.kind }.distinct()
                presentKinds.forEach { kind ->
                    LegendDot(color = anomalyColor(kind), label = anomalyLabel(kind))
                }
            }
            TcpGraphTab.Throughput -> {
                LegendDot(color = primaryColor, label = stringResource(R.string.tcp_graph_legend_instant))
                LegendDot(color = secondaryColor, label = stringResource(R.string.tcp_graph_legend_avg))
            }
            TcpGraphTab.Rtt -> {
                LegendDot(color = primaryColor, label = "ACK RTT")
            }
            TcpGraphTab.Window -> {
                LegendDot(color = primaryColor, label = stringResource(R.string.tcp_graph_legend_window))
                LegendDot(color = secondaryColor, label = stringResource(R.string.tcp_graph_legend_inflight))
            }
        }
    }
}

@Composable
private fun LegendDot(color: Color, label: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        Box(modifier = Modifier.size(10.dp).background(color, CircleShape))
        Text(text = label, style = MaterialTheme.typography.labelSmall)
    }
}

@Composable
private fun SelectedPointCard(
    graph: TcpStreamGraph,
    selectedTab: TcpGraphTab,
    selectedIndex: Int,
    onPacketClick: (Long) -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            val frameNumber: Long?
            val detailLine: String
            val timeSec: Double

            when (selectedTab) {
                TcpGraphTab.Stevens -> {
                    val item = graph.stevens.getOrNull(selectedIndex)
                    frameNumber = item?.frameNumber
                    timeSec = item?.relTimeSec ?: 0.0
                    detailLine = item?.let { stringResource(R.string.tcp_graph_stevens_detail, it.seq, it.len) } ?: ""
                }
                TcpGraphTab.Throughput -> {
                    val item = graph.throughput.getOrNull(selectedIndex)
                    frameNumber = item?.frameNumber
                    timeSec = item?.relTimeSec ?: 0.0
                    detailLine = item?.let {
                        stringResource(R.string.tcp_graph_throughput_detail, formatBps(it.bps), formatBps(it.avgBps))
                    } ?: ""
                }
                TcpGraphTab.Rtt -> {
                    val item = graph.rtt.getOrNull(selectedIndex)
                    frameNumber = item?.frameNumber
                    timeSec = item?.relTimeSec ?: 0.0
                    detailLine = item?.let { stringResource(R.string.tcp_graph_rtt_detail, formatMs(it.rttMs)) } ?: ""
                }
                TcpGraphTab.Window -> {
                    val item = graph.window.getOrNull(selectedIndex)
                    frameNumber = item?.frameNumber
                    timeSec = item?.relTimeSec ?: 0.0
                    detailLine = item?.let {
                        val scaleLabel = if (it.scaleFactor > 0) "×${it.scaleFactor}" else "N/A"
                        stringResource(
                            R.string.tcp_graph_window_detail,
                            formatBytesShort(it.windowBytes.toDouble()),
                            formatBytesShort(it.bytesInFlight.toDouble()),
                            scaleLabel
                        )
                    } ?: ""
                }
            }

            if (frameNumber == null) {
                Text(
                    text = stringResource(R.string.tcp_graph_touch_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(
                                R.string.tcp_graph_selected_frame,
                                frameNumber,
                                String.format(Locale.US, "%.4fs", timeSec)
                            ),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = detailLine,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace
                        )
                        if (selectedTab == TcpGraphTab.Stevens) {
                            graph.anomalies.firstOrNull { it.frameNumber == frameNumber }?.let { anomaly ->
                                Text(
                                    text = anomalyLabel(anomaly.kind),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = anomalyColor(anomaly.kind),
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(onClick = { onPacketClick(frameNumber) }) {
                        Text(stringResource(R.string.tcp_graph_jump_frame, frameNumber))
                    }
                }
            }
        }
    }
}

private fun anomalyColor(kind: String): Color = when (kind) {
    "retransmission" -> ColorRetransmission
    "out_of_order" -> ColorOutOfOrder
    "sack" -> ColorSack
    "zero_window" -> ColorZeroWindow
    "reset" -> ColorReset
    else -> ColorRetransmission
}

@Composable
private fun anomalyLabel(kind: String): String = when (kind) {
    "retransmission" -> stringResource(R.string.tcp_graph_anomaly_retransmission)
    "out_of_order" -> stringResource(R.string.tcp_graph_anomaly_out_of_order)
    "sack" -> stringResource(R.string.tcp_graph_anomaly_sack)
    "zero_window" -> stringResource(R.string.tcp_graph_anomaly_zero_window)
    "reset" -> stringResource(R.string.tcp_graph_anomaly_reset)
    else -> kind
}

private fun formatMs(ms: Double): String = String.format(Locale.US, "%.2f", ms)

private fun formatCompactCount(v: Double): String = when {
    v >= 1_000_000_000.0 -> String.format(Locale.US, "%.1fG", v / 1_000_000_000.0)
    v >= 1_000_000.0 -> String.format(Locale.US, "%.1fM", v / 1_000_000.0)
    v >= 1_000.0 -> String.format(Locale.US, "%.1fK", v / 1_000.0)
    else -> String.format(Locale.US, "%.0f", v)
}

private fun formatBps(bps: Double): String = when {
    bps >= 1_000_000_000.0 -> String.format(Locale.US, "%.2f Gbps", bps / 1_000_000_000.0)
    bps >= 1_000_000.0 -> String.format(Locale.US, "%.2f Mbps", bps / 1_000_000.0)
    bps >= 1_000.0 -> String.format(Locale.US, "%.1f Kbps", bps / 1_000.0)
    else -> String.format(Locale.US, "%.0f bps", bps)
}

private fun formatBytesShort(bytes: Double): String = when {
    bytes >= 1_048_576.0 -> String.format(Locale.US, "%.1f MB", bytes / 1_048_576.0)
    bytes >= 1024.0 -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.0f B", bytes)
}
