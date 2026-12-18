// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ui.components

import android.graphics.Paint
import android.graphics.Typeface
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import com.example.layanalyzer.data.CellularRrcRadioMath
import com.example.layanalyzer.model.CellularRat
import com.example.layanalyzer.model.CellularRrcReport
import com.example.layanalyzer.model.CellularRrcState
import com.example.layanalyzer.model.RrcMeasurementSample
import com.example.layanalyzer.model.RrcMetricKind
import com.example.layanalyzer.model.RrcMobilityEvent
import com.example.layanalyzer.model.RrcMobilityEventType
import java.util.Locale
import kotlin.math.abs

private data class RadioSeriesKey(
    val rat: CellularRat,
    val isServing: Boolean,
    val pci: Int?
)

private data class RadioPlotPoint(
    val x: Double,
    val y: Double,
    val sample: RrcMeasurementSample
)

private data class RadioSeries(
    val key: RadioSeriesKey,
    val color: Color,
    val points: List<RadioPlotPoint>
)

private sealed interface RadioChartSelection {
    val relTimeSec: Double
    val frameNumber: Long

    data class Sample(val sample: RrcMeasurementSample, val metricValue: Double) : RadioChartSelection {
        override val relTimeSec: Double get() = sample.relTimeSec
        override val frameNumber: Long get() = sample.frameNumber
    }

    data class Event(val event: RrcMobilityEvent) : RadioChartSelection {
        override val relTimeSec: Double get() = event.relTimeSec
        override val frameNumber: Long get() = event.frameNumber
    }
}

private val ServingColors = listOf(
    Color(0xFF1565C0),
    Color(0xFF00695C)
)

private val NeighborColors = listOf(
    Color(0xFF7B1FA2),
    Color(0xFF00838F),
    Color(0xFF2E7D32),
    Color(0xFFAD1457),
    Color(0xFF4527A0),
    Color(0xFFEF6C00)
)

private val HandoverLineColor = Color(0xFFD84315)
private val MeasEventLineColor = Color(0xFF6A1B9A)
private val RrcSignalingLineColor = Color(0xFF00796B)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun CellularRrcRadioScreen(
    state: CellularRrcState,
    onRefresh: () -> Unit,
    onPacketClick: (Long) -> Unit,
    onBack: () -> Unit
) {
    BackHandler(onBack = onBack)
    val report = state.report
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = stringResource(R.string.rrc_radio_title),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (report != null) {
                            Text(
                                text = stringResource(
                                    R.string.rrc_radio_subtitle,
                                    report.totalRrcFrames,
                                    report.samples.size,
                                    report.events.size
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
                    IconButton(enabled = !state.isLoading, onClick = onRefresh) {
                        Icon(Icons.Default.Refresh, contentDescription = stringResource(R.string.refresh))
                    }
                }
            )
        }
    ) { padding ->
        CellularRrcRadioContent(
            state = state,
            onRefresh = onRefresh,
            onPacketClick = onPacketClick,
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
        )
    }
}

@Composable
internal fun CellularRrcRadioContent(
    state: CellularRrcState,
    onRefresh: () -> Unit,
    onPacketClick: (Long) -> Unit,
    modifier: Modifier = Modifier
) {
    var selectedMetric by rememberSaveable { mutableStateOf(RrcMetricKind.RSRP) }
    val report = state.report

    when {
        state.isLoading && report == null -> {
            Column(
                modifier = modifier.padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                CircularProgressIndicator()
                Spacer(Modifier.height(12.dp))
                Text(stringResource(R.string.rrc_radio_loading), style = MaterialTheme.typography.bodyMedium)
            }
        }
        state.failed && report == null -> {
            Column(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = state.errorMessage ?: stringResource(R.string.rrc_radio_error),
                    color = MaterialTheme.colorScheme.error
                )
                TextButton(onClick = onRefresh) {
                    Text(stringResource(R.string.retry))
                }
            }
        }
        report == null -> {
            Column(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = stringResource(R.string.rrc_radio_no_capture),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                TextButton(onClick = onRefresh) {
                    Text(stringResource(R.string.refresh))
                }
            }
        }
        else -> {
            CellularRrcReportBody(
                report = report,
                isLoading = state.isLoading,
                selectedMetric = selectedMetric,
                onSelectMetric = { selectedMetric = it },
                onPacketClick = onPacketClick,
                modifier = modifier
            )
        }
    }
}

@Composable
private fun CellularRrcReportBody(
    report: CellularRrcReport,
    isLoading: Boolean,
    selectedMetric: RrcMetricKind,
    onSelectMetric: (RrcMetricKind) -> Unit,
    onPacketClick: (Long) -> Unit,
    modifier: Modifier = Modifier
) {
    val seriesList = remember(report, selectedMetric) {
        buildSeries(report.samples, selectedMetric)
    }
    var selectedItem by remember(report, selectedMetric) {
        mutableStateOf<RadioChartSelection?>(null)
    }

    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (isLoading) {
            item(key = "loading") {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
        }

        if (report.samplesTruncated || report.eventsTruncated) {
            item(key = "truncation") {
                RrcTruncationBanner(report.samplesTruncated, report.eventsTruncated)
            }
        }

        item(key = "metric_chips") {
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                RrcMetricKind.entries.forEach { metric ->
                    FilterChip(
                        selected = selectedMetric == metric,
                        onClick = { onSelectMetric(metric) },
                        label = { Text(metricLabel(metric)) }
                    )
                }
            }
        }

        if (!report.hasMeasurements) {
            item(key = "empty_measurements") {
                Surface(
                    tonalElevation = 1.dp,
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = stringResource(R.string.rrc_radio_no_measurements),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        } else if (seriesList.isEmpty()) {
            item(key = "empty_metric") {
                Surface(
                    tonalElevation = 1.dp,
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = stringResource(R.string.rrc_radio_no_metric_samples, metricLabel(selectedMetric)),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        } else {
            item(key = "chart") {
                CellularRrcChartCanvas(
                    seriesList = seriesList,
                    events = report.events,
                    selectedMetric = selectedMetric,
                    selectedItem = selectedItem,
                    onSelect = { selectedItem = it }
                )
            }
            item(key = "legend") {
                RrcLegendRow(seriesList = seriesList, events = report.events)
            }
            item(key = "selected_card") {
                RrcSelectionDetailCard(
                    selection = selectedItem,
                    selectedMetric = selectedMetric,
                    onPacketClick = onPacketClick
                )
            }
        }

        item(key = "events_header") {
            HorizontalDivider()
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(R.string.rrc_radio_events_title, report.events.size),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
        }

        if (report.events.isEmpty()) {
            item(key = "events_empty") {
                Text(
                    text = stringResource(R.string.rrc_radio_no_events),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            items(report.events) { event ->
                RrcEventRow(event = event, onClick = { onPacketClick(event.frameNumber) })
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun RrcTruncationBanner(samplesTruncated: Boolean, eventsTruncated: Boolean) {
    Surface(
        color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.65f),
        shape = MaterialTheme.shapes.small,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (samplesTruncated) {
                RrcWarningLine(stringResource(R.string.rrc_radio_truncated_samples))
            }
            if (eventsTruncated) {
                RrcWarningLine(stringResource(R.string.rrc_radio_truncated_events))
            }
        }
    }
}

@Composable
private fun RrcWarningLine(text: String) {
    Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Icon(
            Icons.Default.Warning,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onTertiaryContainer,
            modifier = Modifier
                .size(16.dp)
                .padding(top = 2.dp)
        )
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onTertiaryContainer
        )
    }
}

@Composable
private fun CellularRrcChartCanvas(
    seriesList: List<RadioSeries>,
    events: List<RrcMobilityEvent>,
    selectedMetric: RrcMetricKind,
    selectedItem: RadioChartSelection?,
    onSelect: (RadioChartSelection) -> Unit
) {
    val density = LocalDensity.current
    val labelSizePx = with(density) { 10.dp.toPx() }
    val leftPadPx = with(density) { 54.dp.toPx() }
    val rightPadPx = with(density) { 12.dp.toPx() }
    val topPadPx = with(density) { 18.dp.toPx() }
    val bottomPadPx = with(density) { 24.dp.toPx() }

    val gridColor = MaterialTheme.colorScheme.outlineVariant
    val labelColor = MaterialTheme.colorScheme.onSurfaceVariant.toArgb()
    val crosshairColor = MaterialTheme.colorScheme.secondary

    val axisPaint = remember(labelSizePx, labelColor) {
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            textSize = labelSizePx
            color = labelColor
            typeface = Typeface.MONOSPACE
        }
    }
    val handoverTagPaint = remember(labelSizePx) {
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            textSize = labelSizePx * 0.9f
            color = HandoverLineColor.toArgb()
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        }
    }

    val bounds = remember(seriesList, events) {
        var minX = Double.POSITIVE_INFINITY
        var maxX = Double.NEGATIVE_INFINITY
        var minY = Double.POSITIVE_INFINITY
        var maxY = Double.NEGATIVE_INFINITY
        seriesList.forEach { s ->
            s.points.forEach { p ->
                if (p.x < minX) minX = p.x
                if (p.x > maxX) maxX = p.x
                if (p.y < minY) minY = p.y
                if (p.y > maxY) maxY = p.y
            }
        }
        events.forEach { ev ->
            if (ev.relTimeSec < minX) minX = ev.relTimeSec
            if (ev.relTimeSec > maxX) maxX = ev.relTimeSec
        }
        if (!minX.isFinite() || !maxX.isFinite()) {
            minX = 0.0
            maxX = 1.0
        }
        if (maxX <= minX) maxX = minX + 1.0
        if (!minY.isFinite() || !maxY.isFinite()) {
            minY = -120.0
            maxY = -40.0
        }
        if (maxY - minY < 2.0) {
            minY -= 2.0
            maxY += 2.0
        }
        listOf(minX, maxX, minY, maxY)
    }
    val minX = bounds[0]
    val maxX = bounds[1]
    val minY = bounds[2]
    val maxY = bounds[3]

    val candidates = remember(seriesList, events) {
        buildList {
            seriesList.forEach { s ->
                s.points.forEach { p -> add(RadioChartSelection.Sample(p.sample, p.y)) }
            }
            events.forEach { ev -> add(RadioChartSelection.Event(ev)) }
        }
    }

    val currentCandidates by rememberUpdatedState(candidates)
    val currentOnSelect by rememberUpdatedState(onSelect)

    fun pickNearest(touchX: Float, widthPx: Float) {
        if (currentCandidates.isEmpty()) return
        val plotW = (widthPx - leftPadPx - rightPadPx).coerceAtLeast(1f)
        val frac = ((touchX - leftPadPx) / plotW).coerceIn(0f, 1f)
        val targetX = minX + frac * (maxX - minX)
        var best: RadioChartSelection? = null
        var bestDist = Double.MAX_VALUE
        currentCandidates.forEach { item ->
            val d = abs(item.relTimeSec - targetX)
            if (d < bestDist) {
                bestDist = d
                best = item
            } else if (d == bestDist && best is RadioChartSelection.Event && item is RadioChartSelection.Sample) {
                best = item
            }
        }
        best?.let(currentOnSelect)
    }

    val unitSuffix = if (selectedMetric == RrcMetricKind.RSRP) "dBm" else "dB"

    Surface(
        tonalElevation = 1.dp,
        shape = MaterialTheme.shapes.medium,
        modifier = Modifier.fillMaxWidth()
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(240.dp)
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
            fun toX(x: Double): Float =
                leftPadPx + (((x - minX) / (maxX - minX)).toFloat().coerceIn(0f, 1f) * plotW)
            fun toY(y: Double): Float =
                topPadPx + ((1f - ((y - minY) / (maxY - minY)).toFloat().coerceIn(0f, 1f)) * plotH)

            // Y 轴网格与刻度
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
                val label = if (selectedMetric == RrcMetricKind.RSRP) {
                    String.format(Locale.US, "%.0f%s", value, unitSuffix)
                } else {
                    String.format(Locale.US, "%.1f%s", value, unitSuffix)
                }
                drawIntoCanvas { canvas ->
                    canvas.nativeCanvas.drawText(label, 4f, yPx + labelSizePx * 0.35f, axisPaint)
                }
            }

            // X 轴时间刻度
            for (step in 0..2) {
                val frac = step / 2f
                val xPx = leftPadPx + frac * plotW
                val tSec = minX + frac * (maxX - minX)
                val label = String.format(Locale.US, "%.2fs", tSec)
                val tw = axisPaint.measureText(label)
                val textX = when (step) {
                    0 -> xPx
                    2 -> (xPx - tw).coerceAtLeast(leftPadPx)
                    else -> xPx - tw / 2f
                }
                drawIntoCanvas { canvas ->
                    canvas.nativeCanvas.drawText(label, textX, size.height - 6f, axisPaint)
                }
            }

            // 叠加信令 / 切换事件竖线标注
            events.forEach { ev ->
                val ex = toX(ev.relTimeSec)
                val lineColor = when {
                    ev.isHandover -> HandoverLineColor
                    ev.eventType == RrcMobilityEventType.MeasurementReport -> MeasEventLineColor.copy(alpha = 0.45f)
                    else -> RrcSignalingLineColor.copy(alpha = 0.7f)
                }
                val stroke = if (ev.isHandover) 3f else 1.5f
                val effect = if (ev.isHandover) {
                    PathEffect.dashPathEffect(floatArrayOf(10f, 5f), 0f)
                } else {
                    PathEffect.dashPathEffect(floatArrayOf(5f, 6f), 0f)
                }
                drawLine(
                    color = lineColor,
                    start = Offset(ex, topPadPx),
                    end = Offset(ex, topPadPx + plotH),
                    strokeWidth = stroke,
                    pathEffect = effect
                )
                if (ev.isHandover) {
                    val tag = ev.pci?.let { "HO→$it" } ?: "HO"
                    val tw = handoverTagPaint.measureText(tag)
                    val tx = ex.coerceIn(leftPadPx, (leftPadPx + plotW - tw).coerceAtLeast(leftPadPx))
                    drawIntoCanvas { canvas ->
                        canvas.nativeCanvas.drawText(tag, tx, topPadPx - 4f, handoverTagPaint)
                    }
                }
            }

            // 先绘制邻区虚线，再绘制服务小区粗实线，确保服务小区清晰在前景
            val neighborEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 8f), 0f)
            seriesList.filter { !it.key.isServing }.forEach { series ->
                if (series.points.size >= 2) {
                    val path = Path()
                    series.points.forEachIndexed { idx, pt ->
                        val px = toX(pt.x)
                        val py = toY(pt.y)
                        if (idx == 0) path.moveTo(px, py) else path.lineTo(px, py)
                    }
                    drawPath(
                        path = path,
                        color = series.color,
                        style = Stroke(
                            width = 3f,
                            cap = StrokeCap.Round,
                            join = StrokeJoin.Round,
                            pathEffect = neighborEffect
                        )
                    )
                }
                if (series.points.size <= 120) {
                    series.points.forEach { pt ->
                        drawCircle(color = series.color, radius = 3.5f, center = Offset(toX(pt.x), toY(pt.y)))
                    }
                }
            }

            seriesList.filter { it.key.isServing }.forEach { series ->
                if (series.points.size >= 2) {
                    val path = Path()
                    series.points.forEachIndexed { idx, pt ->
                        val px = toX(pt.x)
                        val py = toY(pt.y)
                        if (idx == 0) path.moveTo(px, py) else path.lineTo(px, py)
                    }
                    drawPath(
                        path = path,
                        color = series.color,
                        style = Stroke(width = 5f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                    )
                }
                if (series.points.size <= 160) {
                    series.points.forEach { pt ->
                        drawCircle(color = series.color, radius = 5f, center = Offset(toX(pt.x), toY(pt.y)))
                    }
                }
            }

            // 选中十字线与高亮圆点
            if (selectedItem != null) {
                val sx = toX(selectedItem.relTimeSec)
                drawLine(
                    color = crosshairColor,
                    start = Offset(sx, topPadPx),
                    end = Offset(sx, topPadPx + plotH),
                    strokeWidth = 2f
                )
                if (selectedItem is RadioChartSelection.Sample) {
                    val sy = toY(selectedItem.metricValue)
                    drawCircle(
                        color = crosshairColor,
                        radius = 9f,
                        center = Offset(sx, sy),
                        style = Stroke(width = 3f)
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RrcLegendRow(seriesList: List<RadioSeries>, events: List<RrcMobilityEvent>) {
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        seriesList.forEach { series ->
            val label = when {
                series.key.isServing && series.key.pci != null ->
                    stringResource(R.string.rrc_radio_serving_pci, series.key.rat.name, series.key.pci)
                series.key.isServing ->
                    stringResource(R.string.rrc_radio_serving_cell, series.key.rat.name)
                series.key.pci != null ->
                    stringResource(R.string.rrc_radio_neighbor_pci, series.key.rat.name, series.key.pci)
                else ->
                    stringResource(R.string.rrc_radio_neighbor_cell, series.key.rat.name)
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Box(
                    modifier = Modifier
                        .width(if (series.key.isServing) 16.dp else 12.dp)
                        .height(if (series.key.isServing) 4.dp else 2.5.dp)
                        .background(series.color, RoundedCornerShape(2.dp))
                )
                Text(text = label, style = MaterialTheme.typography.labelSmall)
            }
        }
        if (events.any { it.isHandover }) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Box(
                    modifier = Modifier
                        .width(3.dp)
                        .height(12.dp)
                        .background(HandoverLineColor)
                )
                Text(text = stringResource(R.string.rrc_radio_handover_marker), style = MaterialTheme.typography.labelSmall)
            }
        }
        if (events.any { !it.isHandover }) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Box(
                    modifier = Modifier
                        .width(2.dp)
                        .height(12.dp)
                        .background(RrcSignalingLineColor)
                )
                Text(text = stringResource(R.string.rrc_radio_event_marker), style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

@Composable
private fun RrcSelectionDetailCard(
    selection: RadioChartSelection?,
    selectedMetric: RrcMetricKind,
    onPacketClick: (Long) -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (selection == null) {
                Text(
                    text = stringResource(R.string.rrc_radio_touch_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                return@Column
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = stringResource(
                            R.string.rrc_radio_selected_frame,
                            selection.frameNumber,
                            String.format(Locale.US, "%.4fs", selection.relTimeSec)
                        ),
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold
                    )
                    when (selection) {
                        is RadioChartSelection.Sample -> {
                            val s = selection.sample
                            val roleText = stringResource(
                                if (s.isServing) R.string.rrc_radio_serving else R.string.rrc_radio_neighbor
                            )
                            Text(
                                text = "${s.rat.name} · $roleText · ${
                                    stringResource(
                                        R.string.rrc_radio_pci_arfcn,
                                        s.pci?.toString() ?: "--",
                                        s.arfcn?.toString() ?: "--"
                                    )
                                }",
                                style = MaterialTheme.typography.bodySmall
                            )
                            val metricLines = buildList {
                                CellularRrcRadioMath.formatMetric(s.rat, RrcMetricKind.RSRP, s.rsrpIndex)
                                    ?.let { add("RSRP: $it") }
                                CellularRrcRadioMath.formatMetric(s.rat, RrcMetricKind.RSRQ, s.rsrqIndex)
                                    ?.let { add("RSRQ: $it") }
                                CellularRrcRadioMath.formatMetric(s.rat, RrcMetricKind.SINR, s.sinrIndex)
                                    ?.let { add("SINR: $it") }
                            }.joinToString("  |  ")
                            if (metricLines.isNotBlank()) {
                                Text(
                                    text = metricLines,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Medium
                                )
                            }
                            if (s.fieldAbbrev.isNotBlank()) {
                                Text(
                                    text = stringResource(R.string.rrc_radio_field_abbrev, s.fieldAbbrev),
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        is RadioChartSelection.Event -> {
                            val ev = selection.event
                            Text(
                                text = "${ev.rat.name} · ${eventTitle(ev)}",
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                                color = if (ev.isHandover) HandoverLineColor else MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = stringResource(
                                    R.string.rrc_radio_pci_arfcn,
                                    ev.pci?.toString() ?: "--",
                                    ev.arfcn?.toString() ?: "--"
                                ),
                                style = MaterialTheme.typography.bodySmall
                            )
                            if (ev.summary.isNotBlank()) {
                                Text(
                                    text = ev.summary,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            val metricText = CellularRrcRadioMath.formatMetric(
                                ev.rat,
                                selectedMetric,
                                when (selectedMetric) {
                                    RrcMetricKind.RSRP -> ev.rsrpIndex
                                    RrcMetricKind.RSRQ -> ev.rsrqIndex
                                    RrcMetricKind.SINR -> ev.sinrIndex
                                }
                            )
                            if (metricText != null) {
                                Text(
                                    text = "${metricLabel(selectedMetric)}: $metricText",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }
                Spacer(Modifier.width(8.dp))
                Button(onClick = { onPacketClick(selection.frameNumber) }) {
                    Text(stringResource(R.string.rrc_radio_jump_frame, selection.frameNumber))
                }
            }
        }
    }
}

@Composable
private fun RrcEventRow(event: RrcMobilityEvent, onClick: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = "#${event.frameNumber}",
                style = MaterialTheme.typography.labelLarge,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.primary
            )
            Text(
                text = String.format(Locale.US, "%.4fs", event.relTimeSec),
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = event.rat.name,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = eventTitle(event),
                style = MaterialTheme.typography.labelLarge,
                color = if (event.isHandover) HandoverLineColor else MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        val badges = buildList {
            if (event.isHandover) {
                add(stringResource(R.string.rrc_radio_handover_badge))
                event.pci?.let { add(stringResource(R.string.rrc_radio_target_pci, it)) }
            } else {
                event.pci?.let { add("PCI $it") }
            }
            event.arfcn?.let { add("ARFCN $it") }
            event.eventTag?.let { add(stringResource(R.string.rrc_radio_event_tag, it)) }
            event.measId?.let { add(stringResource(R.string.rrc_radio_meas_id, it)) }
            CellularRrcRadioMath.formatMetric(event.rat, RrcMetricKind.RSRP, event.rsrpIndex)
                ?.let { add("RSRP $it") }
        }
        if (badges.isNotEmpty()) {
            Text(
                text = badges.joinToString(" · "),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = if (event.isHandover) HandoverLineColor else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (event.summary.isNotBlank()) {
            Text(
                text = event.summary,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun metricLabel(kind: RrcMetricKind): String = when (kind) {
    RrcMetricKind.RSRP -> stringResource(R.string.rrc_radio_metric_rsrp)
    RrcMetricKind.RSRQ -> stringResource(R.string.rrc_radio_metric_rsrq)
    RrcMetricKind.SINR -> stringResource(R.string.rrc_radio_metric_sinr)
}

@Composable
private fun eventTitle(event: RrcMobilityEvent): String = when (event.eventType) {
    RrcMobilityEventType.RRCSetup -> stringResource(R.string.rrc_radio_event_setup)
    RrcMobilityEventType.RRCReconfiguration -> stringResource(R.string.rrc_radio_event_reconfig)
    RrcMobilityEventType.RRCReestablishment -> stringResource(R.string.rrc_radio_event_reestab)
    RrcMobilityEventType.RRCRelease -> stringResource(R.string.rrc_radio_event_release)
    RrcMobilityEventType.MeasurementReport -> stringResource(R.string.rrc_radio_event_meas_report)
}

private fun buildSeries(
    samples: List<RrcMeasurementSample>,
    metric: RrcMetricKind
): List<RadioSeries> {
    val grouped = linkedMapOf<RadioSeriesKey, MutableList<RadioPlotPoint>>()
    samples.forEach { sample ->
        val value = sample.valueFor(metric) ?: return@forEach
        val key = RadioSeriesKey(sample.rat, sample.isServing, sample.pci)
        grouped.getOrPut(key) { mutableListOf() }
            .add(RadioPlotPoint(sample.relTimeSec, value, sample))
    }
    var servingIdx = 0
    var neighIdx = 0
    return grouped.entries.map { (key, points) ->
        val color = if (key.isServing) {
            ServingColors[servingIdx++ % ServingColors.size]
        } else {
            NeighborColors[neighIdx++ % NeighborColors.size]
        }
        RadioSeries(
            key = key,
            color = color,
            points = points.sortedBy { it.x }
        )
    }
}
