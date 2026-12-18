package com.example.layanalyzer.capture

import com.example.layanalyzer.capture.tls.TlsLiveSecretSink
import com.example.layanalyzer.data.SessionPcapng
import java.io.File
import java.util.concurrent.atomic.AtomicReference

/** The descriptor leases pin only the retained segments, never the writer lock during copy. */
internal class LiveReadSnapshot(
    private val writer: RotatingPcapWriter,
    private val secrets: TlsLiveSecretSink?
) {
    fun copyTo(output: File, checkCurrent: () -> Unit) {
        val sequence = secrets?.snapshot()?.persisted ?: 0L
        val leases = writer.snapshot()
        try {
            require(leases.any { it.second.frameCount > 0 })
            output.outputStream().buffered().use { stream ->
                val pcapng = SessionPcapng(stream)
                pcapng.keys { secrets?.copySnapshot(sequence, it) }
                for ((input, segment) in leases) {
                    require(pcapng.packets(input, segment.byteLength, checkCurrent) == segment.frameCount)
                }
            }
            checkCurrent()
        } finally {
            leases.forEach { runCatching { it.first.close() } }
        }
    }

    companion object { val active = AtomicReference<LiveReadSnapshot?>() }
}
