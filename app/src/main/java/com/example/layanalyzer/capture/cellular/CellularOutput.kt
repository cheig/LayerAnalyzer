package com.example.layanalyzer.capture.cellular

import java.io.Closeable

internal interface CellularOutput : Closeable {
    val sipFrames: Long
    fun subscribed(capability: Capability)
    fun append(receivedNanos: Long, pdu: ByteArray)
    fun append(receivedNanos: Long, summary: SipSummary)
    fun finish(result: CellularSessionResult, storageFailed: Boolean): Long
}
