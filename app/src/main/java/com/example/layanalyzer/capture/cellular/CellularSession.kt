package com.example.layanalyzer.capture.cellular

import java.io.IOException
import java.util.concurrent.TimeUnit

internal enum class ProbeState(val active: Boolean = false) {
    Idle, Authorizing(true), Registering(true), Subscribed(true), PartialSubscribed(true),
    Received(true), Stopping(true), Stopped, PartialStopped, NoBroadcast, Cancelled,
    Unavailable, Busy, NotificationBlocked, SizeLimit, NotAuthorized, Failed, PipeFailed, ParentExited, Interrupted, CleanupFailed, SaveFailed
}

internal class CellularRunToken {
    @Volatile var stopping = false
}

/** Start/stop ownership lasts through process cleanup, including a cancelled authorization. */
internal class CellularRunGate {
    private var current: CellularRunToken? = null
    var disabled = false
        private set

    @Synchronized fun begin(): CellularRunToken? {
        if (current != null || disabled) return null
        return CellularRunToken().also { current = it }
    }

    @Synchronized fun stop(): Boolean {
        val token = current ?: return false
        token.stopping = true
        return true
    }

    @Synchronized fun finish(token: CellularRunToken, unsafe: Boolean) {
        check(current === token)
        disabled = disabled || unsafe
        current = null
    }
}

internal interface CellularTransport {
    val alive: Boolean
    fun available(): Int
    fun read(bytes: ByteArray, length: Int): Int
    fun start(profile: CellularProfile)
    fun stop(ready: Boolean)
    fun exitCode(): Int
    fun close(): Boolean
}

internal class ProcessCellularTransport(private val process: Process) : CellularTransport {
    override val alive get() = process.isAlive
    override fun available() = process.inputStream.available()
    override fun read(bytes: ByteArray, length: Int) = process.inputStream.read(bytes, 0, length)
    override fun start(profile: CellularProfile) {
        process.outputStream.write(profile.mask)
        process.outputStream.flush()
    }

    override fun stop(ready: Boolean) {
        try {
            if (ready) {
                process.outputStream.write(0)
                process.outputStream.flush()
            }
        } finally {
            // EOF is also the independent parent-death/cancel signal to the helper.
            process.outputStream.close()
        }
    }

    override fun exitCode() = process.exitValue()
    override fun close(): Boolean {
        runCatching { process.outputStream.close() }
        runCatching { process.inputStream.close() }
        if (!process.waitFor(10, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
            return false
        }
        return true
    }
}

internal data class CellularSessionResult(
    val state: ProbeState,
    val capability: Capability?,
    val counters: CellularCounters?,
    val unsafe: Boolean,
    val persisted: Long = 0,
    val persistedSip: Long = 0
)

/** No Android dependency: the same deadline and parser paths run against a fake transport. */
internal class CellularSession(
    private val transport: CellularTransport,
    private val selection: CellularSelection,
    private val token: CellularRunToken,
    private val now: () -> Long,
    private val pause: () -> Unit,
    private val progress: (ProbeState) -> Unit,
    private val onCapability: (Capability) -> Unit = {},
    private val onSummary: (SipSummary) -> Unit = {}
) {
    fun run(output: CellularOutput? = null): CellularSessionResult {
        var saveFailed = false
        var sizeLimit = false
        // Keep draining IPC and checking End even if the disk fills. Storage failure is
        // not a broken helper pipe, and must not mask a separate cleanup failure.
        var persisted = 0L
        val result: CellularSessionResult
        fun save(append: () -> Unit) {
            if (!saveFailed) try {
                append()
            } catch (e: InvalidIpc) {
                throw e
            } catch (e: IOException) {
                sizeLimit = e is CellularSizeLimit
                saveFailed = true
                token.stopping = true
            }
        }
        try {
            result = monitor(
                subscribed = { cap -> onCapability(cap); save { output?.subscribed(cap) } },
                onRrc = { nanos, pdu -> save { output?.append(nanos, pdu) } },
                onSip = { nanos, summary ->
                    save { output?.append(nanos, summary) }
                }
            )
            try { persisted = output?.finish(result, saveFailed) ?: 0L } catch (_: IOException) { saveFailed = true }
        } finally {
            try { output?.close() } catch (_: IOException) { saveFailed = true }
        }
        return result.copy(persisted = persisted, persistedSip = if (persisted > 0) output!!.sipFrames else 0L,
            state = when {
                result.unsafe -> result.state
                sizeLimit && persisted > 0 -> ProbeState.SizeLimit
                saveFailed -> ProbeState.SaveFailed
                else -> result.state
            })
    }

    private fun monitor(subscribed: (Capability) -> Unit, onRrc: (Long, ByteArray) -> Unit, onSip: (Long, SipSummary) -> Unit): CellularSessionResult {
        val ipc = CellularIpc(selection.profile)
        var started = false
        var closed = false
        var nextPreview = 0L
        var previewPending = false
        var deadline = now() + 30_000
        var state: ProbeState
        val processClosed: Boolean
        try {
            val buffer = ByteArray(8192)
            while (true) {
                val time = now()
                if (previewPending && time >= nextPreview) {
                    ipc.lastSummary?.let(onSummary)
                    nextPreview = time + 500
                    previewPending = false
                }
                if (!closed && (token.stopping || time >= deadline)) {
                    closed = true
                    deadline = time + 10_000
                    progress(ProbeState.Stopping)
                    transport.stop(ipc.ready)
                } else if (closed && time >= deadline) {
                    state = ProbeState.CleanupFailed
                    break
                }
                val available = transport.available()
                if (available > 0) {
                    val n = transport.read(buffer, minOf(buffer.size, available))
                    if (n <= 0) throw InvalidIpc()
                    ipc.feed(buffer, n) { type, payload ->
                        when (type) {
                            1 -> if (!closed && !token.stopping) {
                                started = true
                                transport.start(selection.profile)
                                progress(ProbeState.Registering)
                                deadline = now() + 16_000
                            }
                            2 -> {
                                val capability = requireNotNull(ipc.capability)
                                subscribed(capability)
                                if (!closed && capability.active != 0) {
                                    progress(if (capability.partial) ProbeState.PartialSubscribed else ProbeState.Subscribed)
                                    deadline = now() + 30 * 60_000L
                                }
                            }
                            3, 4 -> {
                                if (type == 3) onRrc(ipc.lastTimestamp, payload.copyOfRange(8, payload.size))
                                else {
                                    onSip(ipc.lastTimestamp, requireNotNull(ipc.lastSummary))
                                    previewPending = true
                                }
                                if (!closed && ipc.packets == 1L && ipc.capability?.partial != true) progress(ProbeState.Received)
                            }
                            7 -> {
                                if (!closed) {
                                    closed = true
                                    deadline = now() + 10_000
                                }
                            }
                        }
                    }
                } else if (!transport.alive) {
                    if (!ipc.ready) {
                        state = if (token.stopping) ProbeState.Cancelled else ProbeState.NotAuthorized
                    } else {
                        ipc.finish()
                        val end = requireNotNull(ipc.end)
                        val expectedExit = if (end.clean) end.reason.ordinal else 24
                        state = when {
                            !end.clean || transport.exitCode() != expectedExit -> ProbeState.CleanupFailed
                            end.reason == CellularEndReason.ParentEof -> ProbeState.ParentExited
                            end.reason == CellularEndReason.Signal -> ProbeState.Interrupted
                            end.reason in setOf(CellularEndReason.BackendError, CellularEndReason.BadControl) -> ProbeState.Failed
                            end.reason == CellularEndReason.OutputError -> ProbeState.PipeFailed
                            !started || ipc.capability == null -> if (token.stopping) ProbeState.Cancelled else ProbeState.Failed
                            ipc.capability?.partial == true -> ProbeState.PartialStopped
                            ipc.packets > 0 || (ipc.counters?.received ?: 0) > 0 -> ProbeState.Stopped
                            else -> ProbeState.NoBroadcast
                        }
                    }
                    break
                } else {
                    pause()
                }
            }
        } catch (_: InvalidIpc) {
            state = ProbeState.PipeFailed
        } catch (_: IOException) {
            state = if (started || ipc.ready) ProbeState.PipeFailed else ProbeState.NotAuthorized
        } finally {
            processClosed = runCatching { transport.close() }.getOrDefault(false)
        }
        if (previewPending) ipc.lastSummary?.let(onSummary)
        if (!processClosed) state = ProbeState.CleanupFailed
        val unsafe = started && (!processClosed || ipc.end?.clean != true || state == ProbeState.CleanupFailed || state == ProbeState.PipeFailed)
        return CellularSessionResult(state, ipc.capability, ipc.counters, unsafe)
    }
}
