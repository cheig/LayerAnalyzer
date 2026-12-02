package com.example.layanalyzer.capture.cellular

import java.io.Closeable

/** Short renewable platform leases, with a fixed overall deadline for one operation. */
internal class CellularWakeLock private constructor(
    private val backend: Backend,
    private val nowMillis: () -> Long,
    private val startedAt: Long,
    private val maxDurationMillis: Long
) : Closeable {
    internal interface Backend {
        val isHeld: Boolean
        fun acquire(timeoutMillis: Long)
        fun release()
    }

    private var closed = false
    private var renewal: Closeable? = null

    @Synchronized private fun scheduleRenewal(schedule: (Long, () -> Unit) -> Closeable) {
        if (closed) return
        val timer = schedule(RENEW_EVERY_MILLIS, this::renew)
        // Also handle a synchronous callback or expiry during scheduler setup.
        if (closed) timer.close() else renewal = timer
    }

    @Synchronized private fun renew() {
        if (closed) return
        val remaining = maxDurationMillis - (nowMillis() - startedAt).coerceAtLeast(0)
        if (remaining <= 0) {
            close()
            return
        }
        try {
            backend.acquire(minOf(LEASE_MILLIS, remaining))
        } catch (error: Throwable) {
            try { close() } catch (cleanup: Throwable) { error.addSuppressed(cleanup) }
            throw error
        }
    }

    @Synchronized override fun close() {
        if (closed) return
        closed = true
        try { renewal?.close() } finally {
            renewal = null
            // Non-reference-counting makes timeout racing this check safe as well.
            if (backend.isHeld) backend.release()
        }
    }

    companion object {
        const val LEASE_MILLIS = 10 * 60_000L
        const val RENEW_EVERY_MILLIS = 5 * 60_000L

        fun acquire(backend: Backend, maxDurationMillis: Long, nowMillis: () -> Long,
                    scheduleRenewal: (Long, () -> Unit) -> Closeable): CellularWakeLock {
            require(maxDurationMillis > 0)
            val lease = CellularWakeLock(backend, nowMillis, nowMillis(), maxDurationMillis)
            try {
                lease.renew()
                lease.scheduleRenewal(scheduleRenewal)
                return lease
            } catch (error: Throwable) {
                try { lease.close() } catch (cleanup: Throwable) { error.addSuppressed(cleanup) }
                throw error
            }
        }
    }
}

internal object CellularWakeLocks {
    const val CAPTURE_TAG = "LayerAnalyzer:CellularCapture"
    const val CONVERSION_TAG = "LayerAnalyzer:CellularConversion"
    // Large archives perform multiple scans and verification can exceed conversion
    // time. Renew throughout the synchronous operation, never from progress callbacks.
    const val CONVERSION_TIMEOUT_MILLIS = 2 * 60 * 60_000L
    private const val SETUP_AND_STOP_MILLIS = 5 * 60_000L

    fun captureTimeoutMillis(captureMaxSeconds: Int): Long {
        require(captureMaxSeconds > 0)
        // Catalog currently caps capture at 30 minutes. Include authorization,
        // subscription, drain, archive, conversion and failure recovery in one lease.
        return captureMaxSeconds * 1000L + SETUP_AND_STOP_MILLIS + CONVERSION_TIMEOUT_MILLIS
    }
}
