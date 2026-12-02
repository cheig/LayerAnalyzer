package com.example.layanalyzer.capture.cellular

import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Pending starts count as users too, so an older close cannot stop a newer start. */
internal class CellularConversionTickets {
    internal class Ticket(val id: Long) {
        internal val ready = CountDownLatch(1)
        @Volatile internal var failure: IOException? = null

        fun awaitForeground(timeoutMillis: Long) {
            try {
                if (!ready.await(timeoutMillis, TimeUnit.MILLISECONDS))
                    throw IOException("Cellular conversion foreground service start timed out")
            } catch (error: InterruptedException) {
                Thread.currentThread().interrupt()
                throw IOException("Cellular conversion foreground service wait interrupted", error)
            }
            failure?.let { throw it }
        }
    }

    private var nextId = 0L
    private val users = mutableMapOf<Long, Ticket>()

    @Synchronized fun register(): Ticket = Ticket(++nextId).also { users[it.id] = it }

    /** Called only after startForeground returned successfully. */
    @Synchronized fun foreground(id: Long) { users[id]?.ready?.countDown() }

    @Synchronized fun failed(id: Long, error: IOException) {
        users.remove(id)?.let { it.failure = error; it.ready.countDown() }
    }

    @Synchronized fun release(id: Long) {
        failed(id, IOException("Cellular conversion foreground lease closed"))
    }

    @Synchronized fun failPending(error: IOException) {
        users.values.filter { it.ready.count != 0L }.map { it.id }.forEach { failed(it, error) }
    }

    /** The empty check and the Service stop must be atomic with register(). */
    @Synchronized fun stopIfIdle(stop: () -> Unit): Boolean {
        if (users.isNotEmpty()) return false
        stop()
        return true
    }
}
