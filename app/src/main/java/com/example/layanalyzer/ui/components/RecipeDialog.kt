package com.example.layanalyzer.ui.components

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.data.recipe.DiffMissingReason
import com.example.layanalyzer.data.recipe.DiffRecipeKind
import com.example.layanalyzer.data.recipe.DiffRecipeReport
import com.example.layanalyzer.data.recipe.LocalRecipeComparison
import com.example.layanalyzer.data.recipe.Side
import com.example.layanalyzer.data.recipe.diffValue
import com.example.layanalyzer.data.recipe.formatMetricNumber
import com.example.layanalyzer.model.FileSessionInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RecipeDialog(
    comparison: LocalRecipeComparison,
    file: FileSessionInfo?,
    locate: suspend (DiffRecipeKind, Side, DiffRecipeReport, Long) -> Boolean,
    open: (Long) -> Unit,
    onAnalyzeDiff: ((DiffRecipeKind, String, DiffRecipeReport, DiffRecipeReport) -> Unit)? = null,
    close: () -> Unit
) {
    var selectedKind by rememberSaveable { mutableStateOf(DiffRecipeKind.Voip) }
    var reports by remember { mutableStateOf(emptyMap<Side, DiffRecipeReport>()) }
    var busy by remember { mutableStateOf(true) }
    var error by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    suspend fun work(block: suspend () -> Unit) {
        busy = true
        error = false
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            error = true
        } finally {
            busy = false
        }
    }

    LaunchedEffect(comparison, selectedKind) {
        work {
            reports = comparison.loadDiff(selectedKind)
        }
    }

    val recipeTitle = stringResource(recipeKindTitleRes(selectedKind))
    val sideAReport = reports[Side.A]
    val sideBReport = reports[Side.B]

    AlertDialog(
        onDismissRequest = close,
        title = { Text(stringResource(R.string.recipe_title)) },
        confirmButton = {
            TextButton(onClick = close) {
                Text(stringResource(android.R.string.ok))
            }
        },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    DiffRecipeKind.entries.forEach { kind ->
                        FilterChip(
                            selected = selectedKind == kind,
                            enabled = !busy,
                            onClick = { selectedKind = kind },
                            label = { Text(stringResource(recipeKindTitleRes(kind))) }
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = stringResource(R.string.recipe_instructions),
                    style = MaterialTheme.typography.bodySmall
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Side.entries.forEach { side ->
                        TextButton(
                            enabled = !busy && file != null && !file.cellularTimeline,
                            onClick = {
                                if (file != null) {
                                    scope.launch {
                                        work {
                                            val recorded = comparison.recordDiff(selectedKind, side, file)
                                            reports = reports + (side to recorded)
                                        }
                                    }
                                }
                            }
                        ) {
                            Text(stringResource(R.string.recipe_record, side.name))
                        }
                    }
                }
                if (busy) Text(stringResource(R.string.recipe_working))
                if (error) {
                    Text(
                        text = stringResource(R.string.recipe_error),
                        color = MaterialTheme.colorScheme.error
                    )
                }
                reports.forEach { (side, r) ->
                    Text(
                        text = stringResource(
                            R.string.recipe_scope,
                            side.name,
                            r.fingerprint.take(12),
                            r.frameCount
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                val metricIds = metricIdsForKind(selectedKind)
                metricIds.forEach { metricId ->
                    Spacer(Modifier.height(8.dp))
                    HorizontalDivider()
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(metricTitleRes(metricId)),
                        style = MaterialTheme.typography.labelLarge
                    )
                    for (side in Side.entries) {
                        val report = reports[side] ?: continue
                        val reading = report.readings[metricId] ?: continue
                        val valueText = if (reading.value != null) {
                            "${formatMetricNumber(reading.value, reading.unit)} ${reading.unit}".trim()
                        } else {
                            stringResource(missingReasonRes(reading.reason ?: DiffMissingReason.unavailable))
                        }
                        Text(
                            text = "${side.name}: $valueText",
                            style = MaterialTheme.typography.bodyMedium
                        )
                        if (reading.distribution.isNotEmpty()) {
                            val distSummary = reading.distribution.entries.joinToString(", ") { (k, v) -> "$k×$v" }
                            Text(
                                text = stringResource(R.string.recipe_distribution, side.name, distSummary),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (reading.frames.isNotEmpty()) {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                reading.frames.forEach { frameNum ->
                                    TextButton(
                                        enabled = !busy,
                                        onClick = {
                                            scope.launch {
                                                work {
                                                    if (locate(selectedKind, side, report, frameNum)) {
                                                        open(frameNum)
                                                    } else {
                                                        error = true
                                                    }
                                                }
                                            }
                                        }
                                    ) {
                                        Text("${side.name} #$frameNum")
                                    }
                                }
                            }
                        }
                    }
                    if (sideAReport != null && sideBReport != null) {
                        val aReading = sideAReport.readings[metricId]
                        val bReading = sideBReport.readings[metricId]
                        val d = diffValue(aReading, bReading)
                        val unit = (bReading?.unit ?: aReading?.unit).orEmpty()
                        val deltaText = d?.let { delta ->
                            val sign = if (delta > 0) "+" else ""
                            "$sign${formatMetricNumber(delta, unit)} $unit".trim()
                        } ?: stringResource(R.string.recipe_not_comparable)
                        Text(
                            text = "B − A: $deltaText",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }

                if (sideAReport != null && sideBReport != null && onAnalyzeDiff != null) {
                    Spacer(Modifier.height(12.dp))
                    HorizontalDivider()
                    Spacer(Modifier.height(10.dp))
                    val canRunAi = !busy && file != null && !file.cellularTimeline
                    Button(
                        onClick = { onAnalyzeDiff(selectedKind, recipeTitle, sideAReport, sideBReport) },
                        enabled = canRunAi,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.recipe_ai_compare))
                    }
                    if (file == null || file.cellularTimeline) {
                        Text(
                            text = stringResource(R.string.recipe_ai_compare_need_open),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 4.dp)
                        )
                    }
                }
            }
        }
    )
}

private fun recipeKindTitleRes(kind: DiffRecipeKind): Int = when (kind) {
    DiffRecipeKind.Voip -> R.string.recipe_kind_voip
    DiffRecipeKind.WebHttps -> R.string.recipe_kind_web
    DiffRecipeKind.DnsQuality -> R.string.recipe_kind_dns
    DiffRecipeKind.CellularSignaling -> R.string.recipe_kind_cellular
}

private fun metricIdsForKind(kind: DiffRecipeKind): List<String> = when (kind) {
    DiffRecipeKind.Voip -> listOf("invite_to_2xx", "invite_retries", "reported_loss")
    DiffRecipeKind.WebHttps -> listOf(
        "tcp_syn_rtt_ms",
        "tls_handshake_ms",
        "http_ttfb_ms",
        "http_4xx_5xx_count",
        "tls_alert_count"
    )
    DiffRecipeKind.DnsQuality -> listOf(
        "dns_success_rate_pct",
        "dns_nxdomain_pct",
        "dns_servfail_pct",
        "dns_rtt_p50_ms",
        "dns_rtt_p95_ms"
    )
    DiffRecipeKind.CellularSignaling -> listOf(
        "rrc_setup_ms",
        "nas_registration_ms",
        "pdu_session_ms",
        "nas_reject_count"
    )
}

private fun metricTitleRes(metricId: String): Int = when (metricId) {
    "invite_to_2xx" -> R.string.recipe_setup
    "invite_retries" -> R.string.recipe_retries
    "reported_loss" -> R.string.recipe_loss
    "tcp_syn_rtt_ms" -> R.string.recipe_web_tcp_syn_rtt
    "tls_handshake_ms" -> R.string.recipe_web_tls_handshake
    "http_ttfb_ms" -> R.string.recipe_web_http_ttfb
    "http_4xx_5xx_count" -> R.string.recipe_web_http_errors
    "tls_alert_count" -> R.string.recipe_web_tls_alerts
    "dns_success_rate_pct" -> R.string.recipe_dns_success_rate
    "dns_nxdomain_pct" -> R.string.recipe_dns_nxdomain_rate
    "dns_servfail_pct" -> R.string.recipe_dns_servfail_rate
    "dns_rtt_p50_ms" -> R.string.recipe_dns_rtt_p50
    "dns_rtt_p95_ms" -> R.string.recipe_dns_rtt_p95
    "rrc_setup_ms" -> R.string.recipe_cell_rrc_setup
    "nas_registration_ms" -> R.string.recipe_cell_nas_reg
    "pdu_session_ms" -> R.string.recipe_cell_pdu_session
    "nas_reject_count" -> R.string.recipe_cell_nas_reject
    else -> R.string.recipe_not_comparable
}

private fun missingReasonRes(reason: DiffMissingReason): Int = when (reason) {
    DiffMissingReason.unavailable -> R.string.recipe_unavailable
    DiffMissingReason.truncated -> R.string.recipe_truncated
    DiffMissingReason.ambiguous -> R.string.recipe_ambiguous
    DiffMissingReason.incomplete -> R.string.recipe_incomplete
}
