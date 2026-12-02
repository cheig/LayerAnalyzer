package com.example.layanalyzer.capture.cellular

import java.io.IOException
import java.util.concurrent.TimeUnit

internal interface CellularFullTransport {
    val alive: Boolean
    fun available(): Int
    fun read(bytes: ByteArray, length: Int): Int
    fun writeControl(bytes: ByteArray)
    fun closeControl()
    fun exitCode(): Int
    fun close(graceMillis: Long): Boolean
}

internal class ProcessCellularFullTransport(private val process: Process) : CellularFullTransport {
    override val alive get() = process.isAlive
    override fun available() = process.inputStream.available()
    override fun read(bytes: ByteArray, length: Int) = process.inputStream.read(bytes, 0, length)
    override fun writeControl(bytes: ByteArray) {
        process.outputStream.write(bytes)
        process.outputStream.flush()
    }
    override fun closeControl() = process.outputStream.close()
    override fun exitCode() = process.exitValue()
    override fun close(graceMillis: Long): Boolean {
        runCatching { closeControl() }
        val exited = process.waitFor(graceMillis, TimeUnit.MILLISECONDS)
        if (!exited) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
        }
        runCatching { process.inputStream.close() }
        return exited
    }
}

internal data class CellularFullResult(
    val received: Long, val deliveryFailed: Long, val capability: FullCapability?,
    val helperFinal: FullCounters?, val end: FullEnd?, val transportComplete: Boolean,
    val helperExited: Boolean, val startSent: Boolean = false
) {
    val unsafe get() = !transportComplete || !helperExited || end?.cleanupConfirmed != true
}

internal class CellularFullSession(
    private val transport: CellularFullTransport,
    private val selection: CellularFullSelection,
    private val expectedBackend: Int,
    private val nowMillis: () -> Long,
    private val boottimeNanos: () -> Long,
    private val pause: () -> Unit,
    private val stopRequested: () -> FullStopReason?,
    private val onAnchor: (Long) -> Unit = {},
    private val onCapability: (FullCapability) -> Unit = {}
) {
    fun run(onRecord: (FullLogRecord) -> Unit): CellularFullResult {
        val ipc = CellularFullIpc(selection, expectedBackend)
        var deadline = nowMillis() + 30_000
        var stopping = false
        var deadlineExpired = false
        var transportComplete = false
        var deliveryFailed = 0L
        var startSent = false
        var sinkFailed = false
        var sinkStopReason = FullStopReason.StorageError
        val exited: Boolean
        fun stop(reason: FullStopReason) {
            stopping = true
            deadline = nowMillis() + 10_000
            try {
                if (ipc.ready != null && ipc.end == null) transport.writeControl(ipc.stop(reason))
            } finally {
                transport.closeControl()
            }
        }
        try {
            val buffer = ByteArray(8192)
            while (true) {
                val time = nowMillis()
                val reason = if (sinkFailed) sinkStopReason else stopRequested()
                if (!stopping && (reason != null || time >= deadline)) stop(reason ?: FullStopReason.AppShutdown)
                if (stopping && time >= deadline) { deadlineExpired = true; break }
                val available = transport.available()
                if (available > 0) {
                    val length = transport.read(buffer, minOf(buffer.size, available))
                    if (length <= 0) throw InvalidIpc()
                    ipc.feed(buffer, length) { frame ->
                        when (frame) {
                            is FullReady -> if (!stopping) {
                                val requested = stopRequested()
                                if (requested != null) stop(requested)
                                else {
                                    val anchor = boottimeNanos()
                                    onAnchor(anchor)
                                    // Creating the archive can block on I/O. Honor a stop that
                                    // arrived meanwhile before allowing any subscription.
                                    val afterAnchor = stopRequested()
                                    if (afterAnchor != null) stop(afterAnchor)
                                    else {
                                        startSent = true
                                        transport.writeControl(ipc.start(anchor))
                                        deadline = nowMillis() + 16_000
                                    }
                                }
                            }
                            is FullCapability -> {
                                onCapability(frame)
                                if (!stopping) deadline = nowMillis() + 1_801_000
                            }
                            is FullLogRecord -> {
                                if (!sinkFailed) try { onRecord(frame) } catch (error: IOException) {
                                    sinkFailed = true
                                    sinkStopReason = if (error is RawArchiveException && error.reason == RawFailure.Quota)
                                        FullStopReason.Quota else FullStopReason.StorageError
                                }
                                if (sinkFailed) deliveryFailed++
                            }
                            is FullEnd -> if (!stopping) {
                                stopping = true
                                deadline = nowMillis() + 10_000
                                transport.closeControl()
                            }
                            else -> Unit
                        }
                    }
                } else if (!transport.alive) {
                    // The helper may write its final frames between available() and exit observation.
                    if (transport.available() > 0) continue
                    ipc.finish(transport.exitCode())
                    transportComplete = true
                    break
                } else pause()
            }
        } catch (_: IOException) {
            runCatching { if (!stopping) stop(FullStopReason.InvalidIpc) }
        } finally {
            val remaining = if (deadlineExpired) 0L else if (stopping) (deadline - nowMillis()).coerceIn(0, 10_000) else 10_000L
            exited = runCatching { transport.close(remaining) }.getOrDefault(false)
        }
        return CellularFullResult(ipc.received, deliveryFailed, ipc.capability,
            ipc.trustedCounters.takeIf { transportComplete && exited }, ipc.end, transportComplete, exited, startSent)
    }
}
