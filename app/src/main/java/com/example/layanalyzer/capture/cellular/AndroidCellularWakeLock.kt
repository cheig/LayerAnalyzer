package com.example.layanalyzer.capture.cellular

import android.content.Context
import android.os.PowerManager
import android.os.SystemClock
import java.io.Closeable
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal object AndroidCellularWakeLock {
    private val renewals by lazy {
        ScheduledThreadPoolExecutor(1) { task ->
            Thread(task, "cellular-wake-renewal").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
    }

    fun conversionFactory(context: Context): () -> Closeable {
        val app = context.applicationContext
        return {
            // A cached UID can have its partial lock disabled or be frozen. Wait for
            // foreground confirmation before acquiring CPU protection or doing any IO.
            val foreground = CellularConversionService.acquire(app)
            try {
                val wake = acquire(app, CellularWakeLocks.CONVERSION_TAG, CellularWakeLocks.CONVERSION_TIMEOUT_MILLIS)
                val closed = AtomicBoolean()
                Closeable {
                    if (closed.compareAndSet(false, true)) {
                        try { wake.close() } finally { foreground.close() }
                    }
                }
            } catch (error: Throwable) {
                try { foreground.close() } catch (cleanup: Throwable) { error.addSuppressed(cleanup) }
                throw error
            }
        }
    }

    fun acquireCapture(context: Context, captureMaxSeconds: Int): Closeable =
        acquire(context.applicationContext, CellularWakeLocks.CAPTURE_TAG,
            CellularWakeLocks.captureTimeoutMillis(captureMaxSeconds))

    private fun acquire(context: Context, tag: String, maxDurationMillis: Long): Closeable {
        val power = requireNotNull(context.getSystemService(PowerManager::class.java))
        // No screen flags: the display remains free to turn off. Each operation has
        // its own lock so a concurrent reparse cannot release a capture's lease.
        val lock = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, tag).apply {
            setReferenceCounted(false)
        }
        val backend = object : CellularWakeLock.Backend {
            override val isHeld get() = lock.isHeld
            override fun acquire(timeoutMillis: Long) = lock.acquire(timeoutMillis)
            override fun release() = lock.release()
        }
        return CellularWakeLock.acquire(backend, maxDurationMillis, SystemClock::elapsedRealtime) { period, action ->
            val future = renewals.scheduleAtFixedRate({ action() }, period, period, TimeUnit.MILLISECONDS)
            Closeable { future.cancel(false) }
        }
    }
}
