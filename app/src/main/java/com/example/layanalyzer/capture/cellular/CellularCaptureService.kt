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
import androidx.core.app.ServiceCompat
import com.example.layanalyzer.MainActivity
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.CaptureOwnership
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

/** Only an explicit foreground user action can start this non-exported, non-sticky service. */
internal class CellularCaptureService : Service() {
    private var running = false
    private var latestStart = 0
    private val main = Handler(Looper.getMainLooper())
    private var notificationJob: Job? = null
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStart = startId
        if (intent?.action != FULL_START) {
            if (running && intent?.action == STOP) CellularFullCapture.stop()
            else if (!running) stopSelfResult(startId)
            return START_NOT_STICKY
        }
        val fullRequest = CellularFullCapture.consent.consumeSubscriptions(intent.getStringExtra(CONSENT_TOKEN))
        try {
            // Android 14+ 要求在任何提前返回分支前先完成 startForeground，否则触发超时崩溃。
            ServiceCompat.startForeground(
                this,
                NOTIFICATION,
                notification(),
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                } else {
                    0
                }
            )
            if (running) return START_NOT_STICKY
            if (fullRequest == null || !InstalledProbe.available) {
                CellularFullCapture.refused()
                finishService()
                return START_NOT_STICKY
            }
            val notifications = getSystemService(NotificationManager::class.java)
            if (!notifications.areNotificationsEnabled() || notifications.getNotificationChannel(CHANNEL)?.importance == NotificationManager.IMPORTANCE_NONE) {
                CellularFullCapture.refused(FullCapturePhase.NotificationBlocked)
                finishService()
                return START_NOT_STICKY
            }
            if (!CaptureOwnership.acquire(this)) {
                CellularFullCapture.refused(FullCapturePhase.Busy)
                finishService()
            } else {
                running = CellularFullCapture.start(this, fullRequest) {
                    main.post {
                        running = false
                        CaptureOwnership.release(this)
                        finishService()
                    }
                }
                if (running) {
                    notificationJob = CoroutineScope(Dispatchers.Main.immediate).launch {
                        CellularFullCapture.progress.map { it.phase }.distinctUntilChanged().collect { phase ->
                            if (running && phase.active) notifications.notify(NOTIFICATION, notification(phase))
                        }
                    }
                } else { CaptureOwnership.release(this); finishService() }
            }
        } catch (error: Exception) {
            android.util.Log.w("CellularCaptureService", "启动蜂窝前台服务失败", error)
            if (!running) {
                CaptureOwnership.release(this)
                CellularFullCapture.refused()
                finishService()
            }
        }
        return START_NOT_STICKY
    }

    private fun finishService() {
        notificationJob?.cancel()
        notificationJob = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelfResult(latestStart)
    }

    private fun notification(phase: FullCapturePhase = FullCapturePhase.Authorizing): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.cell_title), NotificationManager.IMPORTANCE_LOW))
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val stop = PendingIntent.getService(this, NOTIFICATION, Intent(this, javaClass).setAction(STOP), flags)
        val open = PendingIntent.getActivity(this, NOTIFICATION, Intent(this, MainActivity::class.java), flags)
        val text = when (phase) {
            FullCapturePhase.Stopping -> R.string.cell_stopping
            FullCapturePhase.Archiving -> R.string.cell_full_archiving
            FullCapturePhase.Converting -> R.string.cell_full_converting
            else -> R.string.cell_notification
        }
        val builder = Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.ic_menu_info_details)
            .setContentTitle(getString(R.string.cell_title)).setContentText(getString(text))
            .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
        if (phase.processing) builder.setProgress(0, 0, true)
        else builder.addAction(Notification.Action.Builder(null, getString(R.string.stop), stop).build())
        return builder.build()
    }

    override fun onDestroy() {
        notificationJob?.cancel()
        // The full-capture worker owns its bounded wake lease until archive and
        // conversion cleanup finish, even when this service is destroyed first.
        if (running) CellularFullCapture.stop()
        CellularFullCapture.consent.cancel()
        super.onDestroy()
    }

    companion object {
        private const val CHANNEL = "cellular_capture"
        private const val NOTIFICATION = 6016
        private const val STOP = "cellular.stop"
        private const val FULL_START = "cellular.full.start"
        private const val CONSENT_TOKEN = "cellular.full.consent"
        fun startFull(context: Context, token: String) {
            try {
                context.startForegroundService(Intent(context, CellularCaptureService::class.java)
                    .setAction(FULL_START).putExtra(CONSENT_TOKEN, token))
            } catch (_: RuntimeException) {
                CellularFullCapture.consent.cancel()
                CellularFullCapture.refused()
            }
        }
    }
}
