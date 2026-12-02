package com.example.layanalyzer.capture.cellular

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import com.example.layanalyzer.MainActivity
import com.example.layanalyzer.R
import java.io.Closeable
import java.io.IOException

/** Keeps context-backed conversion/verification scopes out of the cached UID state. */
internal class CellularConversionService : Service() {
    private var latestStart = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStart = startId
        current = this
        val ticketId = intent?.getLongExtra(EXTRA_TICKET, 0) ?: 0
        try {
            // Even an expired ticket must satisfy startForegroundService's contract
            // before stopping. A late callback must never resurrect a released ticket.
            val notification = notification()
            if (Build.VERSION.SDK_INT >= 29) {
                startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
            } else {
                startForeground(NOTIFICATION, notification)
            }
            tickets.foreground(ticketId)
        } catch (error: Exception) {
            tickets.failed(ticketId, IOException("Cellular conversion foreground service unavailable", error))
        }
        stopWhenIdle()
        return START_NOT_STICKY
    }

    private fun stopWhenIdle() {
        if (current !== this) return
        tickets.stopIfIdle {
            // All service lifecycle calls run on main. A concurrently registered
            // ticket keeps this service alive until its own start command confirms it.
            current = null
            try { stopForeground(STOP_FOREGROUND_REMOVE) }
            finally { stopSelfResult(latestStart) }
        }
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL,
            getString(R.string.cell_full_converting), NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, NOTIFICATION, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle(getString(R.string.cell_title))
            .setContentText(getString(R.string.cell_full_converting))
            .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
            .setProgress(0, 0, true).build()
    }

    override fun onDestroy() {
        if (current === this) {
            current = null
            tickets.failPending(IOException("Cellular conversion foreground service destroyed"))
        }
        super.onDestroy()
    }

    companion object {
        private const val CHANNEL = "cellular_conversion"
        private const val NOTIFICATION = 6017
        private const val EXTRA_TICKET = "cellular.conversion.ticket"
        private const val START_TIMEOUT_MILLIS = 15_000L
        private val tickets = CellularConversionTickets()
        private val main = Handler(Looper.getMainLooper())
        // Access only from the main looper, including close requests posted by workers.
        private var current: CellularConversionService? = null

        fun acquire(context: Context): Closeable {
            if (Looper.myLooper() == Looper.getMainLooper())
                throw IOException("Cellular conversion foreground lease requires a worker thread")
            val ticket = tickets.register()
            val expiry = Runnable {
                tickets.release(ticket.id)
                current?.stopWhenIdle()
            }
            val lease = Closeable {
                tickets.release(ticket.id)
                main.removeCallbacks(expiry)
                main.post { current?.stopWhenIdle() }
            }
            try {
                if (!main.postDelayed(expiry, CellularWakeLocks.CONVERSION_TIMEOUT_MILLIS))
                    throw IOException("Cellular conversion foreground lease scheduler unavailable")
                val component = context.applicationContext.startForegroundService(
                    Intent(context.applicationContext, CellularConversionService::class.java)
                        .putExtra(EXTRA_TICKET, ticket.id))
                if (component == null) throw IOException("Cellular conversion foreground service missing")
                ticket.awaitForeground(START_TIMEOUT_MILLIS)
                return lease
            } catch (error: Throwable) {
                try { lease.close() } catch (cleanup: Throwable) { error.addSuppressed(cleanup) }
                throw error
            }
        }
    }
}
