// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ui.components.rtp

import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.CacheDrawScope
import androidx.compose.ui.draw.DrawResult
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.model.RtpEvent
import com.example.layanalyzer.model.RtpGap
import kotlin.math.roundToLong

/** 把 peaks（min/max 交错）按目标宽度降采样。纯函数，可单测。 */
fun downsamplePeaks(peaks: ShortArray, targetBuckets: Int): ShortArray {
    if (peaks.isEmpty() || targetBuckets <= 0 || targetBuckets > Int.MAX_VALUE / 2) {
        return ShortArray(0)
    }

    val inputBuckets = peaks.size / 2
    if (inputBuckets == 0) return ShortArray(0)

    val output = ShortArray(targetBuckets * 2)
    val bucketsPerOutput = (inputBuckets + targetBuckets - 1) / targetBuckets
    for (outputIndex in 0 until targetBuckets) {
        val start = outputIndex * bucketsPerOutput
        if (start >= inputBuckets) break

        val end = minOf(start + bucketsPerOutput, inputBuckets)
        var minValue = Short.MAX_VALUE
        var maxValue = Short.MIN_VALUE
        for (inputIndex in start until end) {
            val inputMin = peaks[inputIndex * 2]
            val inputMax = peaks[inputIndex * 2 + 1]
            if (inputMin < minValue) minValue = inputMin
            if (inputMax > maxValue) maxValue = inputMax
        }

        output[outputIndex * 2] = minValue
        output[outputIndex * 2 + 1] = maxValue
    }
    return output
}

data class RtpWaveformTrack(
    val peaks: ShortArray,
    val samplesPerBucket: Int,
    val label: String
)

/**
 * RTP 音频波形。
 *
 * 主轨和 [extraTracks] 共用同一时间轴。绘制只使用 [MaterialTheme.colorScheme]
 * 的语义色，避免深色模式下出现不可读的固定颜色。
 */
@Composable
fun RtpWaveform(
    peaks: ShortArray,
    sampleRate: Int,
    samplesPerBucket: Int,
    durationMs: Long,
    gaps: List<RtpGap>,
    events: List<RtpEvent>,
    playheadMs: Long,
    onSeek: (Long) -> Unit,
    modifier: Modifier = Modifier,
    extraTracks: List<RtpWaveformTrack> = emptyList()
) {
    val colorScheme = MaterialTheme.colorScheme
    val waveformColor = colorScheme.primary
    val eventColor = colorScheme.secondary
    val playheadColor = colorScheme.onSurface
    val centerLineColor = colorScheme.outlineVariant
    val safeDurationMs = durationMs.coerceAtLeast(0L)

    var isDragging by remember { mutableStateOf(false) }
    val playheadState = remember {
        mutableLongStateOf(playheadMs.coerceIn(0L, safeDurationMs))
    }
    val currentOnSeek by rememberUpdatedState(onSeek)

    LaunchedEffect(playheadMs, safeDurationMs, isDragging) {
        if (!isDragging) {
            playheadState.longValue = playheadMs.coerceIn(0L, safeDurationMs)
        }
    }

    // 复用 Path 与缓存构建块，避免 20Hz 播放头刷新时重复降采样或每帧分配 Path
    val waveformPath = remember { Path() }
    val eventsPath = remember { Path() }
    val buildDrawCache = remember<CacheDrawScope.() -> DrawResult>(
        peaks,
        sampleRate,
        samplesPerBucket,
        safeDurationMs,
        gaps,
        events,
        extraTracks,
        waveformColor,
        eventColor,
        playheadColor,
        centerLineColor,
        colorScheme
    ) {
        {
            if (size.width <= 0f || size.height <= 0f) {
                onDrawBehind { }
            } else {
                val width = size.width
                val height = size.height
                val targetBuckets = width.toInt().coerceAtLeast(1)
                val trackCount = 1 + extraTracks.size
                val verticalPadding = minOf(6.dp.toPx(), height / (trackCount * 4f))
                val laneHeight = (height - verticalPadding * 2f) / trackCount

                waveformPath.reset()
                eventsPath.reset()

                val centerYs = FloatArray(trackCount)
                centerYs[0] = appendWaveformTrackToPath(
                    path = waveformPath,
                    peaks = peaks,
                    targetBuckets = targetBuckets,
                    sampleRate = sampleRate,
                    samplesPerBucket = samplesPerBucket,
                    durationMs = safeDurationMs,
                    width = width,
                    top = verticalPadding,
                    bottom = verticalPadding + laneHeight
                )
                extraTracks.forEachIndexed { index, track ->
                    val top = verticalPadding + (index + 1) * laneHeight
                    centerYs[index + 1] = appendWaveformTrackToPath(
                        path = waveformPath,
                        peaks = track.peaks,
                        targetBuckets = targetBuckets,
                        sampleRate = sampleRate,
                        samplesPerBucket = track.samplesPerBucket,
                        durationMs = safeDurationMs,
                        width = width,
                        top = top,
                        bottom = top + laneHeight
                    )
                }

                val cachedGaps = gaps.map { gap ->
                    CachedGapLine(
                        x = timeToX(gap.atMs, safeDurationMs, width),
                        color = gapColor(gap.reason, colorScheme)
                    )
                }

                val markerHeight = minOf(7.dp.toPx(), height).coerceAtLeast(0f)
                val markerHalfWidth = minOf(4.dp.toPx(), width / 2f, markerHeight)
                events.forEach { event ->
                    val x = timeToX(event.atMs, safeDurationMs, width)
                        .coerceIn(markerHalfWidth, (width - markerHalfWidth).coerceAtLeast(markerHalfWidth))
                    val left = (x - markerHalfWidth).coerceIn(0f, width)
                    val right = (x + markerHalfWidth).coerceIn(0f, width)
                    eventsPath.moveTo(left, 0f)
                    eventsPath.lineTo(right, 0f)
                    eventsPath.lineTo(x, markerHeight)
                    eventsPath.close()
                }

                val waveformStroke = Stroke(width = 1f, cap = StrokeCap.Round)
                onDrawBehind {
                    for (i in centerYs.indices) {
                        val centerY = centerYs[i]
                        drawLine(
                            color = centerLineColor,
                            start = Offset(0f, centerY),
                            end = Offset(width, centerY),
                            strokeWidth = 1f
                        )
                    }
                    drawPath(waveformPath, waveformColor, style = waveformStroke)
                    for (i in cachedGaps.indices) {
                        val gap = cachedGaps[i]
                        drawLine(
                            color = gap.color,
                            start = Offset(gap.x, 0f),
                            end = Offset(gap.x, height),
                            strokeWidth = 2f
                        )
                    }
                    drawPath(eventsPath, eventColor)
                    drawPlayhead(playheadState.longValue, safeDurationMs, width, height, playheadColor)
                }
            }
        }
    }

    Spacer(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 96.dp)
            .pointerInput(safeDurationMs) {
                detectTapGestures { position ->
                    if (size.width <= 0) return@detectTapGestures
                    val seekMs = seekMsAt(position.x, size.width, safeDurationMs)
                    playheadState.longValue = seekMs
                    currentOnSeek(seekMs)
                }
            }
            .pointerInput(safeDurationMs) {
                detectHorizontalDragGestures(
                    onDragStart = { position ->
                        if (size.width <= 0) return@detectHorizontalDragGestures
                        isDragging = true
                        playheadState.longValue = seekMsAt(
                            position.x,
                            size.width,
                            safeDurationMs
                        )
                    },
                    onHorizontalDrag = { change, _ ->
                        if (size.width > 0) {
                            playheadState.longValue = seekMsAt(
                                change.position.x,
                                size.width,
                                safeDurationMs
                            )
                            change.consume()
                        }
                    },
                    onDragEnd = {
                        if (isDragging) {
                            isDragging = false
                            currentOnSeek(playheadState.longValue)
                        }
                    },
                    onDragCancel = {
                        isDragging = false
                    }
                )
            }
            .drawWithCache(buildDrawCache)
    )
}

private class CachedGapLine(
    val x: Float,
    val color: Color
)

private fun appendWaveformTrackToPath(
    path: Path,
    peaks: ShortArray,
    targetBuckets: Int,
    sampleRate: Int,
    samplesPerBucket: Int,
    durationMs: Long,
    width: Float,
    top: Float,
    bottom: Float
): Float {
    val laneHeight = (bottom - top).coerceAtLeast(0f)
    val centerY = top + laneHeight / 2f

    if (peaks.isEmpty() || laneHeight <= 0f) return centerY

    val inputBuckets = peaks.size / 2
    val renderedPeaks = if (inputBuckets > targetBuckets) {
        downsamplePeaks(peaks, targetBuckets)
    } else {
        peaks
    }
    val renderedBuckets = renderedPeaks.size / 2
    if (renderedBuckets == 0) return centerY

    val amplitude = (laneHeight / 2f - 1f).coerceAtLeast(0f)
    val bucketDurationMs = if (sampleRate > 0 && samplesPerBucket > 0) {
        samplesPerBucket.toDouble() * 1000.0 / sampleRate
    } else {
        0.0
    }
    val usesTimeline = durationMs > 0L && bucketDurationMs > 0.0
    val inputBucketsPerOutput = if (inputBuckets > targetBuckets) {
        (inputBuckets + targetBuckets - 1) / targetBuckets
    } else {
        1
    }
    val fallbackBucketWidth = width / renderedBuckets
    for (index in 0 until renderedBuckets) {
        val valueA = renderedPeaks[index * 2]
        val valueB = renderedPeaks[index * 2 + 1]
        val minValue = minOf(valueA, valueB)
        val maxValue = maxOf(valueA, valueB)
        val yA = centerY - minValue / 32768f * amplitude
        val yB = centerY - maxValue / 32768f * amplitude
        val sourceStart = index * inputBucketsPerOutput
        val sourceEnd = minOf(sourceStart + inputBucketsPerOutput, inputBuckets)
        val x = if (usesTimeline) {
            val centerMs = ((sourceStart + sourceEnd) / 2.0 * bucketDurationMs).roundToLong()
            timeToX(centerMs, durationMs, width)
        } else {
            ((index + 0.5f) * fallbackBucketWidth).coerceIn(0f, width)
        }

        val startY = minOf(yA, yB)
        val endY = maxOf(yA, yB)
        path.moveTo(x, startY)
        // 避免零长度线段被 Skia 跳过，确保静音段也能画出中心圆点
        path.lineTo(x, if (endY - startY < 0.01f) startY + 0.01f else endY)
    }
    return centerY
}

private fun DrawScope.drawPlayhead(
    playheadMs: Long,
    durationMs: Long,
    width: Float,
    height: Float,
    color: Color
) {
    val x = timeToX(playheadMs, durationMs, width)
    drawLine(
        color = color,
        start = Offset(x, 0f),
        end = Offset(x, height),
        strokeWidth = 2f
    )
}

private fun gapColor(reason: String, colorScheme: ColorScheme): Color {
    val normalized = reason.trim().lowercase()
    return when {
        normalized.contains("lost") -> colorScheme.error
        normalized.contains("late") -> colorScheme.tertiary
        normalized.contains("silence") || normalized == "cn" -> colorScheme.onSurfaceVariant
        normalized.contains("wrong") -> colorScheme.secondary
        else -> colorScheme.outline
    }
}

private fun seekMsAt(x: Float, width: Int, durationMs: Long): Long {
    if (width <= 0 || durationMs <= 0L) return 0L
    val fraction = x.coerceIn(0f, width.toFloat()) / width.toFloat()
    return (fraction * durationMs.toDouble()).roundToLong().coerceIn(0L, durationMs)
}

private fun timeToX(timeMs: Long, durationMs: Long, width: Float): Float {
    if (durationMs <= 0L) return 0f
    val fraction = timeMs.coerceIn(0L, durationMs).toDouble() / durationMs.toDouble()
    return (fraction * width.toDouble()).toFloat().coerceIn(0f, width)
}
