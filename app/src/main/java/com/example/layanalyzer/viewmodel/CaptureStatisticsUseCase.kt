// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.viewmodel

import com.example.layanalyzer.data.CaptureSessionCoordinator
import com.example.layanalyzer.data.ScanQueueProbe
import com.example.layanalyzer.data.VisibleRead
import com.example.layanalyzer.data.VisibleReadSnapshot
import com.example.layanalyzer.model.CaptureStatistics
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

internal typealias CaptureStatisticsUseCase = VisibleReadUseCase<Double, CaptureStatistics>

/** One UI-thread owner per operation; only its latest request can wait on the shared scan lane. */
internal class VisibleReadUseCase<P, R>(
    private val scope: CoroutineScope,
    private val coordinator: CaptureSessionCoordinator,
    private val analysisGeneration: () -> Long,
    private val usesScopedReads: (Long) -> Boolean = { false },
    private val queueProbe: ScanQueueProbe? = null,
    private val register: (VisibleReadSnapshot) -> VisibleRead<P, R>
) {
    private class Request<P, R>(
        val parameter: P, val snapshot: VisibleReadSnapshot, var commit: (Result<R>) -> Unit,
        var read: VisibleRead<P, R>?
    ) {
        lateinit var job: Job
    }

    private var active: Request<P, R>? = null

    fun cancel() {
        val request = active ?: return
        active = null
        if (!request.job.isCompleted) request.read?.cancel()
        request.job.cancel()
    }

    fun refresh(parameter: P, onStart: () -> Unit = {}, commit: (Result<R>) -> Unit) {
        val snapshot = coordinator.visibleReadSnapshot() ?: return cancel()
        val scoped = usesScopedReads(snapshot.session.sessionHandle)
        val previous = active
        if (scoped && previous != null && !previous.job.isCompleted && !previous.job.isCancelled &&
            previous.snapshot == snapshot && previous.parameter == parameter) {
            previous.commit = commit // Same owner's request, not an additional result subscriber.
            return
        }
        cancel()
        val legacyGeneration = if (scoped) null else analysisGeneration()
        val legacyRead = if (scoped) null else runCatching { register(snapshot) }.getOrElse {
            coordinator.commitVisibleRead(snapshot) { commit(Result.failure(it)) }
            return
        }
        val request = Request(parameter, snapshot, commit, legacyRead)
        val job = scope.launch(start = CoroutineStart.LAZY) {
            val result = runCatching {
                if (legacyRead != null) legacyRead.read(parameter) else coordinator.withVisibleScanSlot(snapshot, queueProbe) {
                    val read = register(snapshot)
                    request.read = read
                    try { read.read(parameter) } finally {
                        request.read = null
                        read.finish()
                    }
                }
            }
            if (active === request) {
                active = null
                if (isActive && result.exceptionOrNull() !is CancellationException &&
                    (legacyGeneration == null || legacyGeneration == analysisGeneration())) {
                    coordinator.commitVisibleRead(snapshot) { request.commit(result) }
                }
            }
        }
        // Legacy still registers eagerly, even for a lazy launch cancelled before entry.
        if (legacyRead != null) job.invokeOnCompletion { legacyRead.finish() }
        request.job = job
        active = request
        try { onStart() } catch (e: Throwable) { job.cancel(); throw e }
        job.start()
    }
}
