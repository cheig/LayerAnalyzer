package com.example.layanalyzer.capture.cellular

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import com.example.layanalyzer.model.NativeReferenceIdentity
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

internal class CellularLiveDecoderException(val reason: CellularLiveError) : IOException(reason.name)
internal data class CellularLiveDetail(val tree: String, val nativeIdentity: NativeReferenceIdentity)

/** The remote process owns its own Wireshark file scope; no main-process session is touched. */
internal class CellularLiveDecoderClient(context: Context) : CellularLiveDecoder {
    private val context = context.applicationContext
    private val connected = CompletableDeferred<Messenger>()
    private val requests = ConcurrentHashMap<Long, CompletableDeferred<Bundle>>()
    private val sequence = AtomicLong()
    private var bound = false // Main thread only.
    @Volatile private var closed = false
    @Volatile private var lost = false
    private val replies = Messenger(Handler(Looper.getMainLooper()) { message ->
        if (message.what == CellularLiveWire.RESPONSE) {
            val data = message.data
            requests.remove(data.getLong("requestId"))?.complete(data)
        }
        true
    })
    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            if (!closed && !lost) connected.complete(Messenger(binder))
        }
        override fun onServiceDisconnected(name: ComponentName) = disconnected()
        override fun onBindingDied(name: ComponentName) = disconnected()
        override fun onNullBinding(name: ComponentName) = disconnected()
    }

    private fun disconnected() {
        lost = true
        val error = CellularLiveDecoderException(CellularLiveError.DecoderUnavailable)
        connected.completeExceptionally(error)
        requests.values.forEach { it.completeExceptionally(error) }
        requests.clear()
    }

    @Suppress("DEPRECATION")
    override suspend fun summaries(pdus: List<CellularLivePdu>): List<CellularLiveSummary> {
        val data = request(CellularLiveWire.SUMMARIES, pdus)
        val items = data.getParcelableArrayList<Bundle>("items") ?: throw unavailable()
        check(items.size == pdus.size)
        return items.map { CellularLiveSummary(it.getLong("recordId"), it.getString("protocol").orEmpty(), it.getString("info").orEmpty()) }
    }

    override suspend fun details(pdu: CellularLivePdu): String = detailsWithIdentity(pdu).tree

    suspend fun detailsWithIdentity(pdu: CellularLivePdu): CellularLiveDetail {
        val data = request(CellularLiveWire.DETAILS, listOf(pdu))
        val tree = data.getString("tree") ?: throw unavailable()
        return CellularLiveDetail(tree, NativeReferenceIdentity(data.getString("nativeVersion"), data.getString("nativeBuildId")))
    }

    private fun unavailable() = CellularLiveDecoderException(CellularLiveError.DecoderUnavailable)

    private suspend fun request(kind: Int, pdus: List<CellularLivePdu>): Bundle = try {
        withTimeout(CellularLiveWire.REQUEST_TIMEOUT_MS) { transact(kind, pdus) }
    } catch (_: TimeoutCancellationException) {
        currentCoroutineContext().ensureActive()
        throw CellularLiveDecoderException(CellularLiveError.DecoderTimeout)
    }

    private suspend fun transact(kind: Int, pdus: List<CellularLivePdu>): Bundle {
        require(CellularLiveWire.valid(pdus))
        withContext(Dispatchers.Main.immediate) {
            if (closed || lost) throw unavailable()
            if (!bound) {
                bound = context.bindService(Intent(context, CellularLiveDecoderService::class.java), connection, Context.BIND_AUTO_CREATE)
                if (!bound) {
                    runCatching { context.unbindService(connection) }
                    throw unavailable()
                }
            }
        }
        val remote = connected.await()
        val id = sequence.incrementAndGet()
        val generation = pdus.first().generation
        val reply = CompletableDeferred<Bundle>()
        try {
            withContext(Dispatchers.Main.immediate) {
                if (closed || lost) throw unavailable()
                requests[id] = reply
            }
            val data = Bundle().apply {
                putLong("requestId", id)
                putLong("generation", generation)
                putParcelableArrayList("frames", ArrayList(pdus.map { pdu -> Bundle().apply {
                    putLong("recordId", pdu.recordId)
                    putLong("timestampMicros", pdu.timestampMicros)
                    putByteArray("frame", pdu.frame)
                } }))
            }
            withContext(Dispatchers.IO) {
                remote.send(Message.obtain(null, kind).apply { this.data = data; replyTo = replies })
            }
            return reply.await().also {
                if (it.getLong("generation", -1) != generation) throw unavailable()
                if (it.containsKey("error")) throw CellularLiveDecoderException(
                    when (it.getString("error")) {
                        "detail_limit" -> CellularLiveError.DetailLimit
                        "timeout" -> CellularLiveError.DecoderTimeout
                        else -> CellularLiveError.DecoderUnavailable
                    })
            }
        } finally { requests.remove(id) }
    }

    override suspend fun close() = withContext(NonCancellable + Dispatchers.Main.immediate) {
        closed = true
        disconnected()
        val wasBound = bound
        bound = false
        if (wasBound) {
            runCatching { context.unbindService(connection) }
        }
    }
}
