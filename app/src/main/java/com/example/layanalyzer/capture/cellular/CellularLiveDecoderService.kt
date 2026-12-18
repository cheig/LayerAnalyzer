package com.example.layanalyzer.capture.cellular

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import com.example.layanalyzer.NativeEngine
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.model.NativeReferenceIdentity
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Bound, non-exported and unprivileged. Every native operation runs on the worker thread. */
class CellularLiveDecoderService : Service() {
    private lateinit var thread: HandlerThread
    private lateinit var handler: Handler
    private lateinit var messenger: Messenger
    private val main = Handler(Looper.getMainLooper())
    private var destroyed = false

    override fun onCreate() {
        super.onCreate()
        thread = HandlerThread("cellular-live-dissection").apply { start() }
        handler = Handler(thread.looper)
        messenger = Messenger(Handler(Looper.getMainLooper()) { message ->
            if (message.sendingUid == Process.myUid() && message.replyTo != null) {
                if (destroyed) {
                    sendReply(message.data, message.replyTo, unavailableBundle())
                } else if (message.what == CellularLiveWire.SUMMARIES || message.what == CellularLiveWire.DETAILS) {
                    enqueue(message.what, message.data, message.replyTo)
                }
            }
            true
        })
    }

    override fun onBind(intent: Intent): IBinder = messenger.binder

    private fun unavailableBundle() = Bundle().apply { putString("error", "decoder_unavailable") }

    private fun sendReply(request: Bundle, to: Messenger, response: Bundle) {
        response.putLong("requestId", request.getLong("requestId"))
        response.putLong("generation", request.getLong("generation", -1))
        runCatching { to.send(Message.obtain(null, CellularLiveWire.RESPONSE).apply { data = response }) }
    }

    private fun enqueue(kind: Int, request: Bundle, to: Messenger) {
        if (outstanding.get() >= 2) {
            sendReply(request, to, unavailableBundle())
            return
        }
        outstanding.incrementAndGet()
        val age = android.os.SystemClock.elapsedRealtime()
        if (!handler.post {
            // A stuck native call cannot be cancelled on the worker. This process only owns preview files.
            val active = AtomicBoolean(true)
            val watchdog = Runnable { if (active.compareAndSet(true, false)) Process.killProcess(Process.myPid()) }
            try {
                val remaining = NATIVE_TIMEOUT_MS - (android.os.SystemClock.elapsedRealtime() - age)
                if (remaining <= 0) { sendReply(request, to, Bundle().apply { putString("error", "timeout") }); return@post }
                main.postDelayed(watchdog, remaining)
                val response = try { CellularLiveNativeDecoder.decode(this, kind, request) }
                    catch (error: Exception) {
                        android.util.Log.w("CellularLiveDecoder", "实时解码失败", error)
                        unavailableBundle()
                    }
                if (active.compareAndSet(true, false)) sendReply(request, to, response)
            } finally {
                active.set(false)
                main.removeCallbacks(watchdog)
                outstanding.decrementAndGet()
            }
        }) {
            outstanding.decrementAndGet()
            sendReply(request, to, unavailableBundle())
        }
    }

    override fun onDestroy() {
        // epan_init is process-lifetime initialization; epan_cleanup followed by
        // reinitialization hangs in Wireshark 4.0. Each request already releases
        // its file scope. Android may reclaim this unbound, cached process.
        destroyed = true
        thread.quitSafely()
        super.onDestroy()
    }

    private companion object {
        const val NATIVE_TIMEOUT_MS = 9_000L
        val outstanding = AtomicInteger()
    }
}

/** One process-lifetime core, with serialized requests across service recreations. */
private object CellularLiveNativeDecoder {
    private var initialized = false

    @Suppress("DEPRECATION")
    @Synchronized fun decode(context: Context, kind: Int, request: Bundle): Bundle {
        val frames = request.getParcelableArrayList<Bundle>("frames") ?: error("invalid_request")
        require(frames.size in 1..CellularLiveWire.MAX_BATCH_RECORDS)
        require(kind != CellularLiveWire.DETAILS || frames.size == 1)
        val generation = request.getLong("generation", -1)
        val pdus = frames.map {
            CellularLivePdu(it.getLong("recordId"), it.getLong("timestampMicros"),
                it.getByteArray("frame") ?: error("invalid_request"), generation)
        }
        require(CellularLiveWire.valid(pdus))
        val directory = File(context.noBackupFilesDir, "cellular-live-decode")
        check(directory.isDirectory || directory.mkdirs())
        if (!initialized) {
            // Main startup installs these assets before the capture screen is available.
            // The child process never restores sessions or cleans main-process artifacts.
            check(File(context.filesDir, "wireshark-data/.asset-version").isFile)
            directory.listFiles()?.filter { it.isFile && it.name.startsWith("decode-") && it.extension == "pcap" }
                ?.forEach { check(it.delete()) }
            initialized = NativeEngine.initEngine(context.filesDir.absolutePath)
            check(initialized)
        }
        val file = File.createTempFile("decode-", ".pcap", directory)
        var handle = 0L
        try {
            RawPcapWriter(file.outputStream().buffered()).use { writer ->
                writer.writeHeader(RawPcapWriter.LinkType.WiresharkUpperPdu)
                pdus.forEach { writer.writePacketMicros(it.timestampMicros, it.frame, it.frame.size) }
            }
            handle = NativeEngine.openFile(file.absolutePath, null)
            check(handle != 0L && NativeEngine.getFrameCount(handle) == pdus.size)
            if (kind == CellularLiveWire.DETAILS) {
                val tree = NativeEngine.getPacketDetails(handle, 0)
                check(tree != "{}")
                return Bundle().apply {
                    if (tree.length > CellularLiveWire.MAX_DETAIL_CHARS) putString("error", "detail_limit")
                    else {
                        val identity = NativeReferenceIdentity.current()
                        putString("tree", tree)
                        putString("nativeVersion", identity.version)
                        putString("nativeBuildId", identity.buildId)
                    }
                }
            }
            val summaries = NativeEngine.getPacketSummaries(handle, 0, pdus.size)
            check(summaries.size == pdus.size)
            return Bundle().apply {
                putParcelableArrayList("items", ArrayList(summaries.mapIndexed { index, summary -> Bundle().apply {
                    putLong("recordId", pdus[index].recordId)
                    putString("protocol", summary.protocol.take(128))
                    putString("info", summary.info.take(2048))
                } }))
            }
        } finally {
            try { if (handle != 0L) NativeEngine.closeFile(handle) } finally { check(file.delete()) }
        }
    }

}
