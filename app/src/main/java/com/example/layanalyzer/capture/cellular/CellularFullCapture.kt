package com.example.layanalyzer.capture.cellular

import android.content.Context
import android.os.Build
import android.os.SystemClock
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.data.CellularRawWriter
import java.io.File
import java.util.UUID
import kotlin.concurrent.thread
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal enum class FullCapturePhase(val active: Boolean = false) {
    Idle, Authorizing(true), Subscribing(true), Capturing(true), PartialSubscriptions(true), Stopping(true), Archiving(true), Converting(true),
    Ready, Partial, Denied, RootUnavailable, DeviceUnsupported, NotificationBlocked, Busy, Unavailable, IncompatibleHelper, SaveFailed, CleanupUnknown;

    val processing get() = this == Stopping || this == Archiving || this == Converting
}

internal data class LiveSourceTotals(val received: Long = 0, val archived: Long? = 0)

internal data class FullCaptureProgress(
    val phase: FullCapturePhase = FullCapturePhase.Idle,
    val received: Long = 0, val archived: Long = 0,
    val capability: CellularV5Capability? = null, val manifest: CellularRawManifest? = null,
    val request: CellularSubscriptionRequest? = null,
    val sourceTotals: Map<Int, LiveSourceTotals> = emptyMap(),
    val conversionProcessed: Long? = null,
    // A refused start is not a new capture. Keep the last run's result and counters intact.
    val startRefusal: FullCapturePhase? = null
) {
    fun withStartRefusal(reason: FullCapturePhase, captureDisabled: Boolean): FullCaptureProgress =
        if (phase.active || captureDisabled) this else copy(startRefusal = reason)
}

internal object CellularFullCapture {
    val consent = CellularFullConsent(SystemClock::elapsedRealtime)
    private val gate = CellularRunGate()
    private val mutable = MutableStateFlow(FullCaptureProgress())
    val progress = mutable.asStateFlow()

    @Synchronized fun refused(reason: FullCapturePhase = FullCapturePhase.Unavailable) {
        mutable.value = mutable.value.withStartRefusal(reason, captureDisabled = gate.disabled)
    }

    @Synchronized fun start(context: Context, request: CellularSubscriptionRequest, finished: () -> Unit): Boolean {
        val catalog = CellularSubscriptionCatalog.bundled
        if (request.catalogVersion != catalog.version || request.catalogSha256 != catalog.sha256 ||
            !InstalledProbe.availableSubscriptionIds.containsAll(request.numericSourceIds)) {
            refused()
            return false
        }
        val token = gate.begin() ?: return false
        val previous = mutable.value
        try {
            val app = context.applicationContext
            // Acquire before handing work to the thread, and keep ownership there
            // through stop/drain, archive, conversion and failure recovery. Service
            // destruction only requests stop; it must not release this worker's lock.
            val wakeLock = AndroidCellularWakeLock.acquireCapture(app, request.catalogLimits.captureMaxSeconds)
            try {
                val repository = CellularRawRepository(app.noBackupFilesDir, File(app.filesDir, "captures"))
                CellularLiveCapture.reset()
                mutable.value = FullCaptureProgress(FullCapturePhase.Authorizing, request = request)
                thread(name = "cellular-full-capture") {
                    try { wakeLock.use { runCapture(app, request, token, repository) } }
                    finally { finished() }
                }
            } catch (error: Throwable) {
                try { wakeLock.close() } catch (cleanup: Throwable) { error.addSuppressed(cleanup) }
                throw error
            }
        } catch (error: Throwable) {
            gate.finish(token, false)
            mutable.value = previous.withStartRefusal(FullCapturePhase.Unavailable, captureDisabled = gate.disabled)
            throw error
        }
        return true
    }

    private fun runCapture(app: Context, request: CellularSubscriptionRequest,
                           token: CellularRunToken, repository: CellularRawRepository) {
        var unsafe = false
        var writer: CellularRawWriter? = null
        var manifest: CellularRawManifest? = null
        var received = 0L
        var archived = 0L
        var capability: CellularV5Capability? = null
        var phase = FullCapturePhase.Denied
        val sourceReceived = LongArray(request.numericSourceIds.size)
        val sourceArchived = LongArray(request.numericSourceIds.size)
        val sourceIndices = request.numericSourceIds.withIndex().associate { it.value to it.index }
        fun snapshot(p: FullCapturePhase): FullCaptureProgress {
            val archiveCountsKnown = p.active || sourceArchived.sum() == archived
            return FullCaptureProgress(p, received, archived, capability, manifest, request,
                sourceIndices.mapValues { (_, i) -> LiveSourceTotals(sourceReceived[i], sourceArchived[i].takeIf { archiveCountsKnown }) })
        }
        try {
            val executable = InstalledProbe.executable(app)
            val su = CellularRootChecker.findSuExecutable()
            if (su == null) {
                phase = FullCapturePhase.RootUnavailable
            } else if (!token.stopping) {
                val command = "exec /system/bin/env -i PATH=/system/bin LD_LIBRARY_PATH=/vendor/lib64 " +
                    "/system/bin/linker64 '$executable' full-v5"
                val process = ProcessBuilder(su, "-c", command)
                    .redirectError(File("/dev/null")).start()
                unsafe = true
                var updated = 0L
                val result = CellularV5Session(ProcessCellularFullTransport(process), request, 1,
                    nowMillis = SystemClock::elapsedRealtime, pause = { Thread.sleep(25) }, stopRequested = {
                        writer?.stopReason ?: FullStopReason.User.takeIf { token.stopping }
                    }, onReady = {
                        val initial = cellularRawManifestForV5("cell-full-${UUID.randomUUID()}", 1, request,
                            RawClock(System.currentTimeMillis(), SystemClock.elapsedRealtimeNanos()),
                            RawDeviceMetadata(firmware = Build.VERSION.INCREMENTAL, source = "android_build"))
                        writer = repository.create(initial)
                        CellularLiveCapture.start(app, initial.captureId, initial.clock, snapshots = initial.subscriptionSnapshot)
                        update(token, snapshot(FullCapturePhase.Subscribing))
                    }, onCapability = {
                        capability = it
                        writer!!.capability(it)
                        update(token, snapshot(capturePhase(it)))
                    }, onReceived = {
                        received++
                        sourceReceived[sourceIndices.getValue(it.numericSourceId)]++
                    }).run {
                    val record = FullLogRecord(it.recordId, it.receivedBoottimeNanos, it.code, it.flags,
                        it.backend, it.radioSource, it.callbackBytes, it.numericSourceId)
                    writer!!.append(record)
                    archived++
                    sourceArchived[sourceIndices.getValue(it.numericSourceId)]++
                    CellularLiveCapture.offer(record)
                    val now = SystemClock.elapsedRealtime()
                    if (now - updated >= 300) {
                        updated = now
                        update(token, snapshot(capturePhase(capability!!)))
                    }
                }
                CellularLiveCapture.finish()
                unsafe = result.unsafe
                received = result.received
                if (writer != null) mutable.value = snapshot(FullCapturePhase.Archiving)
                val saved = writer?.finishV5(received, result.deliveryFailed, result.counters,
                    result.end, result.transportComplete, result.helperExited)
                manifest = saved
                phase = when {
                    unsafe -> FullCapturePhase.CleanupUnknown
                    result.invalidReady -> FullCapturePhase.IncompatibleHelper
                    result.storageFailed || saved?.finalized == false -> FullCapturePhase.SaveFailed
                    result.end?.reason == 4 && (saved == null || saved.archived == 0L) -> FullCapturePhase.DeviceUnsupported
                    saved == null -> FullCapturePhase.Denied
                    else -> FullCapturePhase.Partial
                }
                if (saved?.finalized == true) {
                    val converting = snapshot(FullCapturePhase.Converting)
                    mutable.value = converting.copy(conversionProcessed = 0)
                    var lastProgress = SystemClock.elapsedRealtime()
                    val converted = try {
                        CellularLteConversion(repository).convert(saved.captureId, onProgress = { processed ->
                            val now = SystemClock.elapsedRealtime()
                            if (processed == null || now - lastProgress >= 250) {
                                lastProgress = now
                                mutable.value = converting.copy(conversionProcessed = processed)
                            }
                        })
                    } catch (_: java.io.IOException) { repository.read(saved.captureId) }
                    manifest = converted
                    if (phase == FullCapturePhase.Partial && converted.complete && converted.conversionComplete)
                        phase = FullCapturePhase.Ready
                }
            }
        } catch (error: Exception) {
            android.util.Log.w("CellularFullCapture", "蜂窝抓包运行失败", error)
            phase = if (unsafe) FullCapturePhase.CleanupUnknown else if (writer != null)
                FullCapturePhase.SaveFailed else FullCapturePhase.Denied
        } finally {
            try {
                CellularLiveCapture.finish()
                runCatching { writer?.close() }
                val id = writer?.manifest?.captureId
                if (id != null && manifest == null) manifest = runCatching { repository.recover(id) }.getOrNull()
                archived = manifest?.archived ?: 0
            } finally {
                synchronized(this) {
                    gate.finish(token, unsafe)
                    mutable.value = snapshot(phase)
                }
            }
        }
    }

    @Synchronized fun stop() {
        val phase = mutable.value.phase
        if (phase.active && !phase.processing && gate.stop()) mutable.value = mutable.value.copy(phase = FullCapturePhase.Stopping)
    }

    @Synchronized private fun update(token: CellularRunToken, progress: FullCaptureProgress) {
        mutable.value = if (token.stopping) progress.copy(phase = FullCapturePhase.Stopping) else progress
    }

    private fun capturePhase(capability: CellularV5Capability) = when {
        capability.subscriptions.all { it.status == 1 } -> FullCapturePhase.Capturing
        capability.subscriptions.any { it.status == 1 } -> FullCapturePhase.PartialSubscriptions
        else -> FullCapturePhase.Subscribing
    }
}
