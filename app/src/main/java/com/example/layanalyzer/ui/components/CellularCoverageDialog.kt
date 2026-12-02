package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.model.cellularConversionStatus
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

@Composable
internal fun CellularCoverageDialog(
    captureId: String? = null,
    selected: List<CellularFullItem> = emptyList(),
    subscriptions: List<FullSubscription>? = null,
    onClose: () -> Unit
) {
    val context = LocalContext.current.applicationContext
    var coverage by remember(captureId) { mutableStateOf<CellularArchiveCoverage?>(null) }
    var failed by remember(captureId) { mutableStateOf(false) }
    LaunchedEffect(context, captureId) {
        if (captureId == null) return@LaunchedEffect
        val job = currentCoroutineContext()
        try {
            coverage = withContext(Dispatchers.IO) { CellularRawRepository(context).coverage(captureId) { !job.isActive } }
        } catch (_: IOException) {
            failed = true
        }
    }
    val archive = coverage
    AlertDialog(onDismissRequest = onClose, title = { Text(stringResource(R.string.cell_coverage_title, CellularCoverageCatalog.VERSION)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                CellularCoverageContent(archive, captureId, selected, subscriptions, failed)
            }
        }, confirmButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.close)) } })
}

@Composable
internal fun CellularCoverageContent(
    archive: CellularArchiveCoverage?,
    captureId: String?,
    selected: List<CellularFullItem> = emptyList(),
    subscriptions: List<FullSubscription>? = null,
    failed: Boolean = false
) {
    val unknown = stringResource(R.string.cell_history_unknown)
    CoverageLine(stringResource(R.string.cell_coverage_source, when (archive?.backend) {
        1 -> stringResource(R.string.cell_status_vendor_backend)
        2 -> stringResource(R.string.cell_status_synthetic_backend)
        else -> unknown
    }))
    if (archive != null) {
        CellularHistoryStatusLine(cellularConversionStatus(archive.conversionState, archive.recordCount, archive.undecodedRecords),
            archive.undecodedRecords ?: 0)
        CoverageLine(stringResource(R.string.cell_coverage_parser_meta,
            archive.parserVersion ?: unknown, archive.committedLinkType?.toString() ?: unknown))
        CellularDiagnostics {
            val backend = when (archive.backend) { 1 -> "vendor_dci"; 2 -> "fake"; else -> "unknown" }
            "backend=$backend\nconversion=${archive.conversionState}"
        }
        CoverageLine(verificationText(archive.appVerification, archive.desktopVerification))
    } else if (captureId == null) {
        CoverageLine(stringResource(R.string.cell_coverage_reference_environment))
    }
    if (captureId != null && archive == null) {
        CellularStatusLine(if (failed) CellularStatus(R.string.cell_raw_failed, StatusTone.Abnormal)
            else CellularStatus(R.string.cell_raw_loading, StatusTone.Processing))
    } else {
        if (archive?.schemaVersion == 4) {
            for ((group, sources) in archive.sources.groupBy { it.source.rat to it.source.layer }) {
                HorizontalDivider()
                Text(stringResource(R.string.cell_coverage_source_group, group.first, group.second),
                    style = MaterialTheme.typography.labelLarge)
                for (source in sources) key(source.source.numericSourceId) { CoverageSource(source, archive.conversionState) }
            }
        } else {
            val rows = archive?.rows ?: cellularCoverageRows(selected, subscriptions)
            for ((item, group) in rows.groupBy { it.definition.item }) {
                HorizontalDivider()
                Text(stringResource(R.string.cell_coverage_family, stringResource(cellularFullItemLabel(item)), item.id),
                    style = MaterialTheme.typography.labelLarge)
                CoverageLine(stringResource(when (item) {
                    CellularFullItem.Lte -> R.string.cell_full_lte_decode
                    CellularFullItem.Eps -> R.string.cell_full_eps_decode
                    CellularFullItem.Ims -> R.string.cell_full_ims_decode
                    CellularFullItem.Nr -> R.string.cell_full_nr_decode
                    CellularFullItem.FiveGs -> R.string.cell_full_fivegs_decode
                }))
                for (row in group) {
                    if (archive != null && row.subscription == CoverageSubscription.NotSelected) continue
                    key(row.definition.code) {
                        CoverageCode(row, showObservation = archive != null || selected.isNotEmpty(),
                            showReference = archive == null, conversionState = archive?.conversionState)
                    }
                }
                if (archive != null && group.all { it.subscription == CoverageSubscription.NotSelected }) {
                    CoverageLine(stringResource(R.string.cell_coverage_not_selected))
                }
            }
        }
    }
}

@Composable
private fun CoverageSource(source: RawSourceCoverage, conversionState: String) {
    val snapshot = source.source
    val subscription = source.subscription
    val status = cellularSubscription(subscription?.status).presentation()
    Column {
        CoverageLine(stringResource(if (snapshot.selected) R.string.cell_coverage_selected_origin
            else R.string.cell_coverage_dependency_origin))
        CoverageLine(stringResource(R.string.cell_coverage_source_identity,
            snapshot.name, snapshot.subscriptionId, "%04X".format(snapshot.code), snapshot.contentKinds.joinToString()))
        CellularStatusLine(stringResource(R.string.cell_coverage_source_subscription, stringResource(status.label)), status.tone)
        CoverageLine(stringResource(R.string.cell_coverage_source_counts,
            cellularCount(source.targetReceived), cellularCount(source.archived),
            cellularCount(source.convertedRecords), cellularCount(source.frameCount)))
        if (subscription?.status == 1 && source.targetReceived == 0L) CoverageLine(stringResource(R.string.cell_coverage_silent))
        source.recordStatuses?.takeIf { it.isNotEmpty() }?.let { statuses ->
            CoverageLine(stringResource(R.string.cell_coverage_record_statuses,
                coverageStatusCounts(statuses)))
        } ?: CoverageConversionWithoutResults(conversionState, source.archived)
        source.contentStatuses?.toSortedMap()?.forEach { (kind, statuses) ->
            if (statuses.isNotEmpty()) CoverageLine(stringResource(R.string.cell_coverage_content_statuses,
                "$kind (${coverageStatusCounts(statuses.mapKeys { it.key.wire })})"))
        }
        if (subscription != null || !source.recordStatuses.isNullOrEmpty() || !source.contentStatuses.isNullOrEmpty()) {
            CellularDiagnostics {
                buildList {
                    if (subscription != null) add("status=${subscription.status} result=${subscription.result}")
                    source.recordStatuses?.forEach { (wire, count) -> add("$wire: $count") }
                    source.contentStatuses?.forEach { (kind, values) ->
                        values.forEach { (status, count) -> add("$kind ${status.wire}: $count") }
                    }
                }.joinToString("\n")
            }
        }
    }
}

@Composable
private fun CoverageCode(row: CellularCoverageRow, showObservation: Boolean, showReference: Boolean, conversionState: String?) {
    val definition = row.definition
    Column {
        Text(stringResource(R.string.cell_coverage_layout, "0x%04X".format(definition.code), definition.layoutVersion,
            stringResource(when (definition.direction) {
                CoverageDirection.Uplink -> R.string.cell_coverage_uplink
                CoverageDirection.Downlink -> R.string.cell_coverage_downlink
                CoverageDirection.ByChannel -> R.string.cell_coverage_by_channel
                CoverageDirection.Unknown -> R.string.cell_history_unknown
            })), style = MaterialTheme.typography.labelMedium)
        CoverageLine(stringResource(R.string.cell_coverage_shape, definition.channels, definition.linkTypes.joinToString(" / ")))
        if (showObservation) {
            val subscription = row.subscription.presentation()
            CellularStatusLine(stringResource(R.string.cell_coverage_subscription, stringResource(subscription.label)), subscription.tone)
            CoverageLine(stringResource(R.string.cell_coverage_counts, cellularCount(row.targetReceived), cellularCount(row.archived)))
            if (row.subscription == CoverageSubscription.Subscribed && row.targetReceived == 0L) {
                CoverageLine(stringResource(R.string.cell_coverage_silent))
            }
            val results = row.conversion.orEmpty()
            if (results.isNotEmpty()) {
                CoverageLine(stringResource(R.string.cell_coverage_conversion, coverageStatusCounts(results.mapKeys { it.key.wire })))
            } else CoverageConversionWithoutResults(conversionState, row.archived)
            if (row.subscriptionResult != null || results.isNotEmpty()) CellularDiagnostics {
                buildList {
                    row.subscriptionResult?.let { add("result=$it") }
                    results.forEach { (status, count) -> add("${status.wire}: $count") }
                }.joinToString("\n")
            }
        }
        if (showReference) {
            val ref = definition.reference
            if (ref != null) CoverageLine(stringResource(R.string.cell_coverage_reference, ref.scope))
            CoverageLine(verificationText(ref?.app ?: CoverageVerification.Unknown, ref?.desktop ?: CoverageVerification.Unknown))
        }
    }
}

@Composable
private fun CoverageConversionWithoutResults(conversionState: String?, archived: Long?) {
    val status = when {
        archived == 0L -> CellularStatus(R.string.cell_coverage_no_input)
        conversionState == "complete" -> CellularStatus(R.string.cell_status_record_unknown, StatusTone.Unknown)
        else -> cellularConversionStatus(conversionState, archived, null).presentation()
    }
    CellularStatusLine(stringResource(R.string.cell_coverage_conversion, stringResource(status.label)), status.tone)
}

@Composable
private fun coverageStatusCounts(statuses: Map<String, Long>): String = statuses.toSortedMap().map { (wire, count) ->
    stringResource(R.string.cell_status_count, stringResource(cellularRecordStatus(wire).label), cellularCount(count))
}.joinToString(" · ")

@Composable
private fun verificationText(app: CoverageVerification, desktop: CoverageVerification) =
    stringResource(R.string.cell_coverage_verification, verificationLabel(app), verificationLabel(desktop))

@Composable
private fun verificationLabel(verification: CoverageVerification) = stringResource(when (verification) {
    CoverageVerification.Unknown -> R.string.cell_history_unknown
    CoverageVerification.SyntheticPass -> R.string.cell_coverage_synthetic_pass
})

@Composable
private fun CoverageLine(text: String) = Text(text, style = MaterialTheme.typography.bodySmall)
