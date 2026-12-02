package com.example.layanalyzer.data

import com.example.layanalyzer.model.RecentCapture
import com.example.layanalyzer.model.mergeCaptureHistory
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext

/** Shared history observation for both home and full-history lists. */
internal fun observeCaptureHistory(
    recent: StateFlow<List<RecentCapture>>,
    changes: Flow<*>,
    resolveDisplayName: (RecentCapture) -> String? = { null },
    loadStored: suspend () -> List<RecentCapture>
): Flow<List<RecentCapture>> {
    val stored = combine(
        recent,
        changes,
        CaptureFileAccess.writingRevision
    ) { _, _, _ -> withContext(Dispatchers.IO) { loadStored() } }
    // Filter after merging both sources. Observe writers separately so a slow metadata
    // refresh cannot keep a newly active output in the previously displayed history.
    return combine(recent, stored, CaptureFileAccess.writingPaths) { remembered, persisted, writing ->
        val merged = mergeCaptureHistory(remembered, persisted)
        val visible = if (writing.isEmpty()) merged else merged.filterNot { row ->
            try {
                val path = File(row.localPath).canonicalFile.toPath()
                writing.any { path.startsWith(it.toPath()) }
            } catch (_: IOException) { true }
        }
        visible.map { row -> resolveDisplayName(row)?.let { row.copy(displayName = it) } ?: row }
    }.flowOn(Dispatchers.IO)
}
