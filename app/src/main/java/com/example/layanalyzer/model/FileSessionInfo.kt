// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.model

data class FileSessionInfo(
    val displayName: String,
    val sizeBytes: Long,
    val fileType: String,
    val frameCount: Int,
    val localPath: String,
    val encapsulation: String = "unknown",
    val cellularTimeline: Boolean = false
)

data class RecentCapture(
    val displayName: String,
    /** Logical bytes of the capture; for cellularRaw, every file in its owned session directory. */
    val sizeBytes: Long,
    val localPath: String,
    val openedAtMillis: Long,
    val frameCount: Int = 0,
    val hasSavedWorkspace: Boolean = false,
    val cellular: CellularHistoryInfo? = null,
    val cellularRaw: CellularRawHistoryInfo? = null
)

data class OpenProgress(
    val message: String,
    val framesIndexed: Int = 0,
    val bytesRead: Long = 0,
    val totalBytes: Long = 0
) {
    val progressFraction: Float?
        get() = if (totalBytes > 0L) (bytesRead.toFloat() / totalBytes).coerceIn(0f, 1f) else null
}
