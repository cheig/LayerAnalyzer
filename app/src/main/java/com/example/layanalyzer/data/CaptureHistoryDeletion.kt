package com.example.layanalyzer.data

import com.example.layanalyzer.capture.cellular.RawArchiveException
import com.example.layanalyzer.capture.cellular.RawFailure
import com.example.layanalyzer.capture.tls.TlsAssetErrorCode
import com.example.layanalyzer.capture.tls.TlsAssetException
import com.example.layanalyzer.model.CaptureHistoryDeleteFailure
import com.example.layanalyzer.model.CaptureHistoryDeleteResult
import com.example.layanalyzer.model.RecentCapture
import java.io.IOException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** Call on the I/O dispatcher. A failed record does not stop the rest of the confirmed batch. */
internal suspend fun deleteCaptureHistory(
    captures: List<RecentCapture>,
    currentPath: () -> String?,
    purge: (RecentCapture) -> Unit
): CaptureHistoryDeleteResult {
    val deleted = mutableSetOf<String>()
    val failures = mutableListOf<CaptureHistoryDeleteFailure>()
    for (capture in captures.distinctBy { it.localPath }) {
        currentCoroutineContext().ensureActive()
        if (capture.localPath == currentPath()) {
            failures += CaptureHistoryDeleteFailure(capture, inUse = true)
            continue
        }
        try {
            purge(capture)
            deleted += capture.localPath
        } catch (error: IOException) {
            val inUse = (error is TlsAssetException && error.code == TlsAssetErrorCode.IN_USE) ||
                (error is RawArchiveException && error.reason == RawFailure.InUse)
            failures += CaptureHistoryDeleteFailure(capture, inUse)
        }
    }
    return CaptureHistoryDeleteResult(deleted, failures)
}
