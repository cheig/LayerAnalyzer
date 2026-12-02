package com.example.layanalyzer.ui.components

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.cellular.CoverageSubscription
import com.example.layanalyzer.capture.cellular.FullCleanup
import com.example.layanalyzer.capture.cellular.RawRecordStatus
import com.example.layanalyzer.model.CaptureHistoryStatus
import java.text.NumberFormat

internal enum class StatusTone { Normal, Unknown, Processing, Informational, Abnormal }

internal data class CellularStatus(@StringRes val label: Int, val tone: StatusTone = StatusTone.Informational)

@Composable
internal fun CellularStatusLine(text: String, tone: StatusTone, modifier: Modifier = Modifier) {
    val scheme = MaterialTheme.colorScheme
    val (icon, color) = when (tone) {
        StatusTone.Normal -> Icons.Default.CheckCircle to scheme.primary
        StatusTone.Unknown -> Icons.AutoMirrored.Filled.HelpOutline to scheme.onSurfaceVariant
        StatusTone.Processing -> Icons.Default.Schedule to scheme.secondary
        StatusTone.Informational -> Icons.Default.Info to scheme.onSurfaceVariant
        StatusTone.Abnormal -> Icons.Default.Warning to scheme.error
    }
    Row(modifier, verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Icon(icon, null, Modifier.size(16.dp).testTag("cell_status_icon_${tone.name}"), tint = color)
        Text(text, style = MaterialTheme.typography.bodySmall, color = color)
    }
}

@Composable
internal fun CellularStatusLine(status: CellularStatus, modifier: Modifier = Modifier) =
    CellularStatusLine(stringResource(status.label), status.tone, modifier)

@Composable
internal fun CellularDiagnostics(values: () -> String) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    Column {
        TextButton(onClick = { expanded = !expanded }) {
            Icon(if (expanded) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown, null)
            Spacer(Modifier.width(4.dp))
            Text(stringResource(if (expanded) R.string.cell_diagnostics_hide else R.string.cell_diagnostics_show))
        }
        if (expanded) SelectionContainer {
            Text(values(), Modifier.testTag("cell_diagnostics_values"), style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace)
        }
    }
}

@Composable
internal fun cellularCount(value: Long?): String {
    if (value == null) return stringResource(R.string.cell_history_unknown)
    val configuration = LocalConfiguration.current
    val locale = configuration.locales[0]
    return remember(locale, value) { NumberFormat.getIntegerInstance(locale).format(value) }
}

internal fun CaptureHistoryStatus.presentation(): CellularStatus = when (this) {
    CaptureHistoryStatus.Interrupted -> CellularStatus(R.string.cell_history_interrupted, StatusTone.Abnormal)
    CaptureHistoryStatus.RawComplete -> CellularStatus(R.string.cell_status_raw_complete, StatusTone.Normal)
    CaptureHistoryStatus.RawIncomplete -> CellularStatus(R.string.cell_history_raw_incomplete, StatusTone.Abnormal)
    CaptureHistoryStatus.RawIntegrityUnknown -> CellularStatus(R.string.cell_history_raw_unknown, StatusTone.Unknown)
    CaptureHistoryStatus.CapturePartial -> CellularStatus(R.string.cell_history_capture_partial)
    CaptureHistoryStatus.CaptureComplete -> CellularStatus(R.string.cell_history_complete, StatusTone.Normal)
    CaptureHistoryStatus.NoConversionInput -> CellularStatus(R.string.cell_history_no_input)
    CaptureHistoryStatus.NotConverted -> CellularStatus(R.string.cell_history_not_converted)
    CaptureHistoryStatus.Converting -> CellularStatus(R.string.cell_history_converting, StatusTone.Processing)
    CaptureHistoryStatus.ConversionCancelled -> CellularStatus(R.string.cell_history_conversion_cancelled)
    CaptureHistoryStatus.ConversionFailed -> CellularStatus(R.string.cell_history_conversion_failed, StatusTone.Abnormal)
    CaptureHistoryStatus.Converted -> CellularStatus(R.string.cell_history_converted, StatusTone.Normal)
    CaptureHistoryStatus.PartiallyDecoded -> CellularStatus(R.string.cell_history_partially_decoded)
    CaptureHistoryStatus.ConversionUnknown -> CellularStatus(R.string.cell_history_conversion_unknown, StatusTone.Unknown)
}

@Composable
internal fun CellularHistoryStatusLine(status: CaptureHistoryStatus, undecoded: Long = 0) {
    val presentation = status.presentation()
    CellularStatusLine(stringResource(presentation.label, undecoded), presentation.tone)
}

internal fun cellularRecordStatus(wire: String): CellularStatus = when (wire) {
    RawRecordStatus.Converted.wire -> CellularStatus(R.string.cell_status_decoded, StatusTone.Normal)
    "partially_parsed" -> CellularStatus(R.string.cell_status_partial_parse)
    RawRecordStatus.NoParser.wire -> CellularStatus(R.string.cell_status_no_parser)
    RawRecordStatus.UnsupportedVersion.wire -> CellularStatus(R.string.cell_status_unsupported_version)
    RawRecordStatus.UnsupportedChannel.wire -> CellularStatus(R.string.cell_status_unsupported_channel)
    RawRecordStatus.MalformedRecord.wire -> CellularStatus(R.string.cell_status_malformed, StatusTone.Abnormal)
    RawRecordStatus.TruncatedBySource.wire -> CellularStatus(R.string.cell_status_truncated, StatusTone.Abnormal)
    RawRecordStatus.FragmentIncomplete.wire -> CellularStatus(R.string.cell_status_fragment, StatusTone.Abnormal)
    RawRecordStatus.ReassemblyConflict.wire -> CellularStatus(R.string.cell_status_reassembly_conflict, StatusTone.Abnormal)
    RawRecordStatus.ResourceLimit.wire -> CellularStatus(R.string.cell_status_resource_limit)
    RawRecordStatus.MissingContext.wire -> CellularStatus(R.string.cell_status_missing_context)
    else -> CellularStatus(R.string.cell_status_record_unknown, StatusTone.Unknown)
}

internal fun cellularSubscription(status: Int?): CoverageSubscription = when (status) {
    0 -> CoverageSubscription.NotAttempted
    1 -> CoverageSubscription.Subscribed
    2 -> CoverageSubscription.Failed
    else -> CoverageSubscription.Unknown
}

internal fun CoverageSubscription.presentation(): CellularStatus = when (this) {
    CoverageSubscription.NotSelected -> CellularStatus(R.string.cell_coverage_not_selected)
    CoverageSubscription.NotAttempted -> CellularStatus(R.string.cell_full_subscription_pending)
    CoverageSubscription.Subscribed -> CellularStatus(R.string.cell_full_subscription_ok, StatusTone.Normal)
    CoverageSubscription.Failed -> CellularStatus(R.string.cell_full_subscription_failed, StatusTone.Abnormal)
    CoverageSubscription.Unknown -> CellularStatus(R.string.cell_history_unknown, StatusTone.Unknown)
}

internal fun FullCleanup.presentation(): CellularStatus = when (this) {
    FullCleanup.NotNeeded -> CellularStatus(R.string.cell_status_not_needed)
    FullCleanup.Ok -> CellularStatus(R.string.cell_status_success, StatusTone.Normal)
    FullCleanup.Failed -> CellularStatus(R.string.cell_status_failed, StatusTone.Abnormal)
    FullCleanup.Unknown -> CellularStatus(R.string.cell_history_unknown, StatusTone.Unknown)
}

internal fun cellularStopStatus(reason: String?): CellularStatus = when (reason) {
    "user_stop" -> CellularStatus(R.string.cell_status_stop_user, StatusTone.Normal)
    "time_limit" -> CellularStatus(R.string.cell_status_stop_time_limit)
    "quota" -> CellularStatus(R.string.cell_status_stop_quota)
    "app_shutdown" -> CellularStatus(R.string.cell_status_stop_app)
    "parent_eof", "transport_lost" -> CellularStatus(R.string.cell_status_stop_connection, StatusTone.Abnormal)
    "signal", "process_death" -> CellularStatus(R.string.cell_status_stop_process, StatusTone.Abnormal)
    "backend_error" -> CellularStatus(R.string.cell_status_stop_backend, StatusTone.Abnormal)
    "storage_error", "output_error" -> CellularStatus(R.string.cell_status_stop_storage, StatusTone.Abnormal)
    "invalid_ipc", "bad_control" -> CellularStatus(R.string.cell_status_stop_ipc, StatusTone.Abnormal)
    "clock_error" -> CellularStatus(R.string.cell_status_stop_clock, StatusTone.Abnormal)
    "counter_overflow" -> CellularStatus(R.string.cell_status_stop_counter, StatusTone.Abnormal)
    else -> CellularStatus(R.string.cell_status_stop_unknown, StatusTone.Unknown)
}
