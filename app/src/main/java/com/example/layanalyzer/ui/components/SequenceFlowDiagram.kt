package com.example.layanalyzer.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import java.util.Locale
import kotlin.math.max
import kotlin.math.min

data class SequenceArrow(
    val fromLane: Int,
    val toLane: Int,
    val label: String,
    val frame: Long,
    val timeRelSec: Double,
    val yFraction: Float,
    val severity: String = "none"
)

internal class SequenceSegment(
    val lane: Int,
    val startFraction: Float,
    val endFraction: Float,
    val offsetDirection: Int
)

internal class SequenceModel(
    val laneLabels: List<String>,
    val laneCount: Int,
    val arrows: List<SequenceArrow>,
    val rtpSegments: List<SequenceSegment> = emptyList()
)

internal const val SEQUENCE_DIAGRAM_LIMIT = 200

@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun SequenceFlowDiagram(
    model: SequenceModel,
    rows: List<String>,
    diagram: Boolean,
    onPacketClick: (Long) -> Unit,
    modifier: Modifier = Modifier,
    timeline: Boolean = false,
    header: (@Composable () -> Unit)? = null,
    empty: @Composable () -> Unit
) {
    val horizontal = rememberScrollState()
    val textMeasurer = rememberTextMeasurer()
    val fontScale = LocalDensity.current.fontScale.coerceAtLeast(1f)
    BoxWithConstraints(modifier) {
        val width = maxOf(maxWidth, 152.dp * model.laneCount)
        val lanes = Modifier.horizontalScroll(horizontal).width(width)
        LazyColumn(Modifier.fillMaxWidth()) {
            if (header != null) item { header() }
            if (model.arrows.isEmpty()) {
                item { empty() }
                return@LazyColumn
            }
            stickyHeader {
                if (diagram) {
                    Row(lanes.background(MaterialTheme.colorScheme.surfaceVariant)) {
                        repeat(model.laneCount) { lane ->
                            Text(
                                model.laneLabels.getOrNull(lane)?.takeIf { it.isNotBlank() }
                                    ?: stringResource(R.string.voip_detail_lane_unknown),
                                modifier = Modifier.weight(1f).padding(6.dp),
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                textAlign = TextAlign.Center,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                } else {
                    Text(
                        stringResource(R.string.voip_detail_flow_row_header),
                        modifier = Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant).padding(6.dp),
                        style = MaterialTheme.typography.labelSmall
                    )
                }
            }
            itemsIndexed(model.arrows) { index, arrow ->
                val colors = MaterialTheme.colorScheme
                val color = when (arrow.severity) {
                    "error" -> colors.error
                    "warn" -> colors.tertiary
                    "note" -> colors.primary
                    else -> if (model.rtpSegments.isEmpty()) colors.onSurfaceVariant else colors.primary
                }
                val click = Modifier.clickable { onPacketClick(arrow.frame) }
                val row = rows[index]
                if (!diagram) {
                    Text(
                        row, modifier = Modifier.fillMaxWidth().then(click).padding(horizontal = 6.dp, vertical = 10.dp),
                        fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, color = color
                    )
                    return@itemsIndexed
                }
                val gap = if (timeline && index > 0) {
                    timelineGap(arrow.timeRelSec - model.arrows[index - 1].timeRelSec)
                } else 0f
                val height = 52.dp * fontScale
                val labelStyle = MaterialTheme.typography.labelSmall.copy(color = color)
                val timeStyle = MaterialTheme.typography.labelSmall.copy(color = colors.onSurfaceVariant)
                Canvas(
                    lanes.height(height + gap.dp).then(click).semantics { contentDescription = row }
                ) {
                    drawLaneLines(model.laneCount, colors.outlineVariant)
                    val center = size.height - height.toPx() / 2f
                    val intervals = max(model.arrows.lastIndex, 1)
                    model.rtpSegments.forEach { segment ->
                        val top = (segment.startFraction * intervals - index + 0.5f).coerceIn(0f, 1f)
                        val bottom = (segment.endFraction * intervals - index + 0.5f).coerceIn(0f, 1f)
                        if (bottom > top) {
                            drawRtpMark(segment, model.laneCount, top * size.height, bottom * size.height, colors.tertiary)
                        }
                    }
                    drawArrow(arrow, model.laneCount, center, color)
                    drawArrowText(textMeasurer, arrow, model.laneCount, center, labelStyle, timeStyle)
                }
            }
        }
    }
}

internal fun timelineGap(seconds: Double): Float =
    (kotlin.math.ln1p(seconds.coerceAtLeast(0.0) * 1000.0) * 14.0).coerceAtMost(168.0).toFloat()

private fun DrawScope.laneX(index: Int, laneCount: Int): Float {
    val safeCount = max(laneCount, 1)
    val laneWidth = size.width / safeCount
    return laneWidth * (index.coerceIn(0, safeCount - 1) + 0.5f)
}

private fun DrawScope.drawLaneLines(laneCount: Int, color: Color) {
    repeat(max(laneCount, 1)) { lane ->
        val center = laneX(lane, laneCount)
        drawLine(
            color = color,
            start = Offset(center, 0f),
            end = Offset(center, size.height),
            strokeWidth = LANE_STROKE_DP.dp.toPx(),
            cap = StrokeCap.Round
        )
    }
}

/** 泳道上的 RTP 媒体区间：一条粗线段，两端带圆头（起止都看得清）。 */
private fun DrawScope.drawRtpMark(
    segment: SequenceSegment,
    laneCount: Int,
    top: Float,
    bottom: Float,
    color: Color
) {
    val center = laneX(segment.lane, laneCount) + segment.offsetDirection * RTP_LANE_OFFSET_DP.dp.toPx()
    drawLine(
        color = color,
        start = Offset(center, top),
        end = Offset(center, bottom),
        strokeWidth = RTP_STROKE_DP.dp.toPx(),
        cap = StrokeCap.Round
    )
}

/** 一支箭头：从发出方泳道到接收方泳道，箭头尖在接收方。同泳道时画一小段自消息短线。 */
private fun DrawScope.drawArrow(arrow: SequenceArrow, laneCount: Int, centerY: Float, color: Color) {
    val fromX = laneX(arrow.fromLane, laneCount)
    val toX = laneX(arrow.toLane, laneCount)
    val headLength = ARROW_HEAD_LENGTH_DP.dp.toPx()
    val strokeWidth = ARROW_STROKE_DP.dp.toPx()
    if (fromX == toX) {
        val half = SELF_MESSAGE_HALF_DP.dp.toPx()
        drawLine(color, Offset(fromX - half, centerY), Offset(fromX + half - headLength, centerY), strokeWidth)
        drawArrowHead(fromX + half, centerY, direction = 1f, color = color, headLength = headLength)
        return
    }
    val direction = if (toX > fromX) 1f else -1f
    drawLine(color, Offset(fromX, centerY), Offset(toX - direction * headLength, centerY), strokeWidth)
    drawArrowHead(toX, centerY, direction, color, headLength)
}

private fun DrawScope.drawArrowHead(
    atX: Float,
    centerY: Float,
    direction: Float,
    color: Color,
    headLength: Float
) {
    val halfWidth = ARROW_HEAD_WIDTH_DP.dp.toPx() / 2f
    val path = Path().apply {
        moveTo(atX, centerY)
        lineTo(atX - direction * headLength, centerY - halfWidth)
        lineTo(atX - direction * headLength, centerY + halfWidth)
        close()
    }
    drawPath(path = path, color = color)
}

/** 箭头标签（方法名或状态码）+ 相对时间；贴在箭头上方/下方，超出画布时自动换边。 */
private fun DrawScope.drawArrowText(
    textMeasurer: TextMeasurer,
    arrow: SequenceArrow,
    laneCount: Int,
    centerY: Float,
    labelStyle: TextStyle,
    timeStyle: TextStyle
) {
    val midX = (laneX(arrow.fromLane, laneCount) + laneX(arrow.toLane, laneCount)) / 2f
    val bounds = Constraints(maxWidth = min(size.width, 290.dp.toPx()).toInt())
    val label = textMeasurer.measure(arrow.label, labelStyle, overflow = TextOverflow.Ellipsis,
        maxLines = 1, constraints = bounds)
    val time = textMeasurer.measure("#${arrow.frame} · ${relativeSecondsText(arrow.timeRelSec)}", timeStyle)
    val labelTop = centerY - label.size.height - LABEL_GAP_DP.dp.toPx()
    val above = labelTop >= 0f
    val labelY = if (above) labelTop else centerY + LABEL_GAP_DP.dp.toPx()
    val timeY = if (above) centerY + LABEL_GAP_DP.dp.toPx() else labelY + label.size.height
    drawText(
        textLayoutResult = label,
        topLeft = Offset(
            x = (midX - label.size.width / 2f).coerceIn(0f, max(size.width - label.size.width, 0f)),
            y = labelY.coerceIn(0f, max(size.height - label.size.height, 0f))
        )
    )
    drawText(
        textLayoutResult = time,
        topLeft = Offset(
            x = (midX - time.size.width / 2f).coerceIn(0f, max(size.width - time.size.width, 0f)),
            y = timeY.coerceIn(0f, max(size.height - time.size.height, 0f))
        )
    )
}

private fun relativeSecondsText(seconds: Double): String = String.format(Locale.US, "%.6fs", seconds)

private const val LANE_STROKE_DP = 1f
private const val ARROW_STROKE_DP = 1.5f
private const val ARROW_HEAD_LENGTH_DP = 7f
private const val ARROW_HEAD_WIDTH_DP = 6f
private const val SELF_MESSAGE_HALF_DP = 14f
private const val RTP_STROKE_DP = 6f
private const val RTP_LANE_OFFSET_DP = 5f
private const val LABEL_GAP_DP = 1f
