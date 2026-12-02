package com.example.layanalyzer.capture.cellular

import java.io.IOException

internal data class CellularV5SessionResult(
    val received: Long,
    val deliveryFailed: Long,
    val counters: CellularV5Counters?,
    val end: CellularV5End?,
    val transportComplete: Boolean,
    val helperExited: Boolean,
    val startSent: Boolean,
    val invalidReady: Boolean,
    val storageFailed: Boolean
) {
    val unsafe get() = !helperExited || (startSent && (!transportComplete || end?.cleanupConfirmed != true))
}

internal class CellularV5Session(
    private val transport: CellularFullTransport,
    private val request: CellularSubscriptionRequest,
    private val expectedBackend: Int,
    private val nowMillis: () -> Long,
    private val pause: () -> Unit,
    private val stopRequested: () -> FullStopReason?,
    private val onReady: () -> Unit = {},
    private val onCapability: (CellularV5Capability) -> Unit = {},
    private val onReceived: (CellularV5LogRecord) -> Unit = {}
) {
    fun run(onRecord: (CellularV5LogRecord) -> Unit): CellularV5SessionResult {
        val ipc = CellularIpcV5(request, expectedBackend)
        var deadline = nowMillis() + 30_000
        var stopping = false
        var startSent = false
        var transportComplete = false
        var readAny = false
        var invalidReady = false
        var deliveryFailed = 0L
        var sinkFailure: CellularV5StopReason? = null
        val exited: Boolean

        fun stop(reason: CellularV5StopReason) {
            stopping = true
            deadline = nowMillis() + STOP_MILLIS
            try {
                if (ipc.ready != null && ipc.end == null) transport.writeControl(ipc.stop(reason))
            } finally {
                transport.closeControl()
            }
        }

        fun store(block: () -> Unit) {
            try { block() } catch (error: IOException) {
                sinkFailure = if (error is RawArchiveException && error.reason == RawFailure.Quota)
                    CellularV5StopReason.Quota else CellularV5StopReason.StorageError
            }
        }

        fun requested() = sinkFailure ?: stopRequested()?.let { CellularV5StopReason.valueOf(it.name) }
        try {
            val buffer = ByteArray(65536)
            while (true) {
                val now = nowMillis()
                val reason = requested()
                if (!stopping && (reason != null || now >= deadline)) stop(reason ?: CellularV5StopReason.AppShutdown)
                if (stopping && now >= deadline) break
                val available = transport.available()
                if (available > 0) {
                    val length = transport.read(buffer, minOf(buffer.size, available))
                    if (length <= 0) throw InvalidIpc()
                    readAny = true
                    ipc.feed(buffer, length) { frame ->
                        when (frame) {
                            is CellularV5Ready -> if (!stopping) {
                                if (requested() == null) store(onReady)
                                val beforeStart = requested()
                                if (beforeStart != null) stop(beforeStart)
                                else {
                                    val start = ipc.start()
                                    startSent = true
                                    transport.writeControl(start)
                                    // Match the helper's single setup watchdog, not a timer per source.
                                    deadline = nowMillis() + 121_000
                                }
                            }
                            is CellularV5Capability -> {
                                if (sinkFailure == null) store { onCapability(frame) }
                                if (!stopping) deadline = nowMillis() + request.catalogLimits.captureMaxSeconds * 1000L + 1_000
                            }
                            is CellularV5LogRecord -> {
                                onReceived(frame)
                                if (sinkFailure == null) store { onRecord(frame) }
                                if (sinkFailure != null) deliveryFailed++
                            }
                            is CellularV5End -> if (!stopping) {
                                stopping = true
                                deadline = nowMillis() + STOP_MILLIS
                                transport.closeControl()
                            }
                            else -> Unit
                        }
                    }
                } else if (!transport.alive) {
                    if (transport.available() > 0) continue
                    ipc.finish(transport.exitCode())
                    transportComplete = true
                    break
                } else pause()
            }
        } catch (error: IOException) {
            invalidReady = readAny && !stopping && ipc.ready == null && error is InvalidIpc
            if (!stopping) runCatching { stop(CellularV5StopReason.InvalidIpc) }
        } finally {
            val remaining = if (stopping) (deadline - nowMillis()).coerceIn(0, STOP_MILLIS) else STOP_MILLIS
            exited = runCatching { transport.close(remaining) }.getOrDefault(false)
        }
        return CellularV5SessionResult(ipc.receivedRecords, deliveryFailed,
            ipc.trustedCounters.takeIf { transportComplete && exited }, ipc.end, transportComplete, exited,
            startSent, invalidReady, sinkFailure != null)
    }

    private companion object { const val STOP_MILLIS = 10_000L }
}
