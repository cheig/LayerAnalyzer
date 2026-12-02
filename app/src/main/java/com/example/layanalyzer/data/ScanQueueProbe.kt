// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.data

import android.util.Log
import com.example.layanalyzer.BuildConfig
import java.util.concurrent.atomic.AtomicLong

/** Admission only: no capture, request, exception, JNI ticket or result enters the log API. */
internal class ScanQueueProbe(
    private val operation: Operation,
    private val clock: () -> Long = System::nanoTime,
    private val emit: (String) -> Unit = { Log.d("LA-ScanQueue", it) }
) {
    enum class Operation { Statistics, Expert }
    enum class Status { admitted, cancelled_wait, stale_wait }

    fun nowNs(): Long = clock()

    fun record(status: Status, waitNs: Long) {
        emit("op=$operation op_id=${ids.incrementAndGet()} status=$status queue_wait_us=${waitNs / 1000}")
    }

    companion object {
        private val ids = AtomicLong()
        fun forUi(operation: Operation): ScanQueueProbe? =
            if (BuildConfig.SCAN_QUEUE_PROBE) ScanQueueProbe(operation) else null
    }
}
