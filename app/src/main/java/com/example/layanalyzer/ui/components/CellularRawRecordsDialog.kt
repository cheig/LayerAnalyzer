package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.data.CellularRawRepository
import kotlinx.coroutines.*

internal data class CellularRawPage(
    val manifest: CellularRawManifest,
    val name: String,
    val records: List<FullLogRecord>,
    val statuses: Map<Long, Pair<RawRecordStatus, List<Long>>>,
    val partialRecordIds: Set<Long> = emptySet()
)

internal suspend fun loadCellularRawPage(repository: CellularRawRepository, captureId: String, after: Long): CellularRawPage =
    withContext(Dispatchers.IO) {
        val loading = currentCoroutineContext()
        repository.pageWithStatuses(captureId, after, cancelled = { !loading.isActive }).let { page ->
            CellularRawPage(page.manifest, page.name, page.records, page.statuses, page.partialRecordIds)
        }
    }

@Composable
internal fun CellularRawParsedFields(result: CellularParseResult, archivedStatus: String?) {
    var index by rememberSaveable(result.record.recordId) { mutableIntStateOf(0) }
    val entry = result.entries.getOrNull(index) ?: return
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.cell_raw_parsed_entry, index + 1, result.entries.size, entry.contentKind),
            style = MaterialTheme.typography.labelSmall)
        if (result.wireStatus == "partially_parsed") CellularStatusLine(cellularRecordStatus(result.wireStatus))
        CellularStatusLine(cellularRecordStatus(entry.status.wire))
        CellularDiagnostics {
            listOfNotNull(archivedStatus?.let { "archiveStatus=$it" },
                "recordStatus=${result.wireStatus}", "entryStatus=${entry.status.wire}").joinToString("\n")
        }
        Text(stringResource(R.string.cell_raw_parsed_range, entry.range.offset, entry.range.capturedLength,
            entry.range.declaredLength), style = MaterialTheme.typography.bodySmall)
        result.radioSource?.let { Text(stringResource(R.string.cell_raw_callback_radio, it), style = MaterialTheme.typography.bodySmall) }
        entry.detailFields(result.record.receivedBoottimeNanos).forEach { field ->
            val unit = field.unit?.let { " $it" }.orEmpty()
            Text("${field.name}: ${field.value}$unit", style = MaterialTheme.typography.bodySmall)
        }
        if (result.entries.size > 1) {
            Row {
                TextButton(enabled = index > 0, onClick = { index-- }) { Text(stringResource(R.string.cell_raw_previous_entry)) }
                TextButton(enabled = index < result.entries.lastIndex, onClick = { index++ }) { Text(stringResource(R.string.cell_raw_next_entry)) }
            }
        }
    }
}
