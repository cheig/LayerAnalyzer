package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.RotatingPcapWriter
import com.example.layanalyzer.data.CaptureArtifactRepository
import com.example.layanalyzer.data.CaptureFileAccess
import com.example.layanalyzer.model.*
import java.io.File
import java.io.IOException
import java.util.UUID

internal class CellularSizeLimit : IOException("Capture size limit")

/** Single worker owns the lease through the final manifest swap. No disk access before an eligible frame. */
internal class CellularArtifactOutput(
    private val repository: CaptureArtifactRepository,
    profile: CellularProfile,
    private val saveSip: Boolean,
    private val wall: Long,
    private val monotonic: Long,
    private val segmentLimit: Long = 8L * 1024 * 1024,
    private val quota: Long = 64L * 1024 * 1024
) : CellularOutput {
    val id = "cell-${if (saveSip) "summary" else "lte"}-$wall-${UUID.randomUUID()}"
    private var manifest = CaptureArtifactManifest(id, CellularManifestInfo.SCHEMA, CaptureMode.CellularSignaling,
        PacketVantage.ModemDiag, cellular = CellularManifestInfo(when (profile) {
            CellularProfile.Lte -> "lte"; CellularProfile.Ims -> "ims"; CellularProfile.Both -> "lte_ims"
        }, emptyList(), saveSip))
    private var writer: RotatingPcapWriter? = null
    private var lease: AutoCloseable? = null
    private var bytes = 0L
    private var segmentBytes = 0L
    private var frames = 0L
    private var skipped = 0L
    override var sipFrames = 0L; private set

    override fun subscribed(capability: Capability) {
        val codes = buildList {
            if (capability.active and 1 != 0) add(0xB0C0)
            if (capability.active and 2 != 0) add(0x156E)
        }
        manifest = manifest.copy(cellular = manifest.cellular!!.copy(subscribedCodes = codes))
    }

    override fun append(receivedNanos: Long, pdu: ByteArray) = write(receivedNanos, LteRrcFrame.encode(LteBroadcast.BcchDlSch, pdu))
    override fun append(receivedNanos: Long, summary: SipSummary) {
        if (!saveSip) { skipped++; return }
        write(receivedNanos, summary.encode())
        sipFrames++
    }

    private fun journal(file: File) {
        manifest = manifest.copy(segments = manifest.segments + CaptureSegmentRef(file.name, frames + 1, 0))
        repository.writeUnfinalized(manifest)
    }

    private fun write(nanos: Long, frame: ByteArray) {
        if (nanos < monotonic) throw InvalidIpc()
        val record = frame.size + 16L
        val newSegment = segmentBytes == 0L || segmentBytes + record > segmentLimit
        val header = if (newSegment) 24L else 0L
        if (bytes + header + record > quota) throw CellularSizeLimit()
        val out = writer ?: run {
            if (!repository.canFitCapture(quota)) throw IOException("Capture storage quota")
            val dir = repository.captureDirectory(id)
            lease = CaptureFileAccess.retain(dir)
            val first = File(dir, "$id.pcap")
            journal(first)
            RotatingPcapWriter(first, segmentLimit, onSegmentStarted = ::journal).also { writer = it }
        }
        out.writePacket(wall + (nanos - monotonic) / 1_000_000, frame, frame.size)
        segmentBytes = (if (newSegment) 24L else segmentBytes) + record
        bytes += header + record
        frames++
    }

    override fun finish(result: CellularSessionResult, storageFailed: Boolean): Long {
        val out = writer ?: return 0
        out.close() // A flush failure leaves only the unfinalized recovery journal.
        var first = 1L
        val refs = out.segmentInfo().map { segment ->
            CaptureSegmentRef(segment.file.name, first, segment.frameCount, segment.byteLength).also { first += it.frameCount }
        }
        val c = result.counters
        val drops = c?.let { it.queueDropped + it.writeFailed + it.cancelledQueued } ?: 0L
        val clean = result.state == ProbeState.Stopped && !storageFailed
        val interrupted = storageFailed || result.state !in setOf(ProbeState.Stopped, ProbeState.PartialStopped)
        val counters = c?.let { mapOf("received" to it.received, "rejectedVersionOrLength" to it.rejected,
            "excludedByProfile" to it.excluded, "imsUnclassified" to it.imsUnclassified,
            "queueDropped" to it.queueDropped, "writeFailed" to it.writeFailed, "cancelledQueued" to it.cancelledQueued,
            "emitted" to it.emitted, "imsReceived" to it.imsReceived, "privacySkipped" to skipped,
            "storageSkipped" to (it.emitted - frames - skipped), "persistedSip" to sipFrames) }
        val finished = manifest.copy(segments = refs, packetDrops = drops, interrupted = interrupted,
            cellular = manifest.cellular!!.copy(counters = counters), complete = clean && drops == 0L)
        if (finished.complete) repository.commit(finished) else {
            // Parse the on-disk tail: writePacket can fail after a partial record reached the file.
            val repaired = repository.recoverPackets(finished)
            repository.storeRecovered(repaired.copy(finalized = true, interrupted = interrupted, finalizedAtMillis = System.currentTimeMillis()))
            return repaired.segments.sumOf { it.frameCount }
        }
        return frames
    }

    override fun close() {
        try { writer?.close() } finally { lease?.close() }
    }
}
