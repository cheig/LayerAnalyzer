package com.example.layanalyzer.data

import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.*
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.file.Files

internal const val CELLULAR_CONVERSION_PROGRESS_BATCH = 256L

internal class CellularLteConversion(
    private val repository: CellularRawRepository,
    private val segmentLimit: Long = CellularRawLimits.SEGMENT,
    private val createParser: (CellularRawManifest) -> CellularRecordParser = {
        CellularRecordParser(if (it.schemaVersion == 4) it.subscriptionSnapshot else null)
    }
) {
    /** Reports completed record batches, then null while the candidate is verified before commit. */
    fun convert(id: String, onProgress: (Long?) -> Unit = {}, cancelled: () -> Boolean = { false }): CellularRawManifest = rawIo {
        try {
            repository.acquireConversionWakeLock().use { convertAwake(id, onProgress, cancelled) }
        } finally {
            // Publish after all staging cleanup, including failed/cancelled conversions.
            CellularRawRepository.changed()
        }
    }

    private fun convertAwake(id: String, onProgress: (Long?) -> Unit, cancelled: () -> Boolean): CellularRawManifest = rawIo {
        CaptureFileAccess.idle(listOf(repository.directory(id))) {
            val original = repository.read(id)
            rawRequire(original.finalized && segmentLimit in 65575..CellularRawLimits.SEGMENT)
            repository.cleanupOrphanDerivativesWhileIdle(original)
            if (original.schemaVersion == 4) return@idle CellularV2Conversion(repository, segmentLimit)
                .convert(original, createParser(original), onProgress, cancelled)
            val format = Format.forSelection(original.selectedItems)
            val files = CaptureFiles.children(repository.directory(id))
            val generation = (files.mapNotNull { Regex("(?:decoded-|record-frame-index-)([0-9]{4}).*")
                .matchEntire(it.name)?.groupValues?.get(1)?.toInt() }.maxOrNull() ?: 0) + 1
            rawRequire(generation <= 9999 && original.rawSegments.size < CellularRawLimits.REFERENCES, RawFailure.Quota)
            val suffix = generation.toString().padStart(4, '0')
            val artifactId = "decoded-$suffix"
            val indexFile = repository.asset(id, "record-frame-index-$suffix.jsonl")
            val created = mutableListOf<File>()
            fun temporary(file: File): File {
                val temp = CaptureFiles.child(file.parentFile!!, "${file.name}.partial")
                rawRequire(!file.exists() && !temp.exists(), RawFailure.Binding)
                rawRequire(temp.createNewFile(), RawFailure.Io)
                created += temp
                return temp
            }
            fun checkCancelled() { rawRequire(!cancelled(), RawFailure.Cancelled) }
            var budget = 0L
            fun budget(bytes: Long) {
                if (bytes > budget) {
                    budget = maxOf(65536L, bytes)
                    repository.checkBudget(id, budget)
                }
                budget -= bytes
            }
            val segments = mutableListOf<RawDecodedSegment>()
            var stream: FileOutputStream? = null
            var writer: RawPcapWriter? = null
            var currentTemp: File? = null
            var currentFile: File? = null
            var segmentBytes = 24L
            var segmentFrames = 0L
            var frames = 0L
            var processed = 0L
            var rawDamaged = false
            fun commitFile(temp: File, file: File) {
                repository.io.move(temp, file)
                created += file
            }
            fun closeSegment() {
                val output = stream ?: return
                try { repository.io.syncManifest(output) } finally {
                    try { writer!!.close() } finally { stream = null; writer = null }
                }
                val temp = currentTemp!!; val file = currentFile!!
                rawRequire(temp.length() == segmentBytes, RawFailure.Corrupt)
                commitFile(temp, file)
                segments += RawDecodedSegment(file.name, frames - segmentFrames + 1, segmentFrames,
                    segmentBytes, LacdArchive.sha256(file))
            }
            try {
                checkCancelled()
                if (!original.conversionComplete) repository.store(original.copy(conversion = RawConversion(
                    "running", format.parserVersion, original.archived)))
                budget(512)
                val indexTemp = temporary(indexFile)
                val parser = createParser(original)
                FileOutputStream(indexTemp).use { index ->
                    index.write(indexHeader(original, format))
                    repository.scanRecords(original, onDamage = { rawDamaged = true }) { record ->
                        checkCancelled()
                        val entry = convertRecord(parser.parse(record), original.clock, format)
                        val nextFrame = if (entry.frame != null) frames + 1 else null
                        val line = indexLine(record.recordId, entry.status, artifactId, nextFrame)
                        budget(line.size.toLong() + (entry.frame?.size ?: 0) + 40)
                        if (entry.frame != null) {
                            if (writer != null && segmentBytes + 16 + entry.frame.size > segmentLimit) closeSegment()
                            if (writer == null) {
                                rawRequire(original.rawSegments.size + segments.size + 2 <= CellularRawLimits.REFERENCES, RawFailure.Quota)
                                currentFile = repository.asset(id, "$artifactId-${(segments.size + 1).toString().padStart(4, '0')}.pcap")
                                currentTemp = temporary(currentFile!!)
                                stream = FileOutputStream(currentTemp!!)
                                writer = RawPcapWriter(stream!!)
                                writer!!.writeHeader(format.linkType)
                                segmentBytes = 24; segmentFrames = 0
                            }
                            writer!!.writePacketMicros(entry.timestampMicros!!, entry.frame, entry.frame.size)
                            segmentBytes += 16 + entry.frame.size; segmentFrames++; frames++
                        }
                        index.write(line)
                        processed++
                        if (processed % CELLULAR_CONVERSION_PROGRESS_BATCH == 0L) onProgress(processed)
                    }
                    repository.io.syncManifest(index)
                }
                onProgress(null) // Candidate validation and manifest commit are still pending.
                closeSegment()
                rawRequire(processed == original.archived, RawFailure.Corrupt)
                commitFile(indexTemp, indexFile)
                repository.io.syncDirectory(repository.directory(id))
                val result = original.copy(
                    decodedArtifacts = if (segments.isEmpty()) emptyList() else listOf(RawDecodedArtifact(
                        artifactId, format.representation, format.linkType.wire, 65535, segments)),
                    conversion = RawConversion("complete", format.parserVersion, processed, processed, frames, frames, frames),
                    conversionIndex = RawConversionIndex(indexFile.name, indexFile.length(), LacdArchive.sha256(indexFile)),
                    undecodedRecords = processed - frames)
                verify(original, result, format, cancelled) { rawDamaged = true }
                checkCancelled()
                repository.store(result)
                // Match v4: the previous generation, including its merged cache, stays
                // available through validation and manifest sync. Retry cleanup on failure.
                runCatching { repository.cleanupOrphanDerivativesWhileIdle(result) }
                result
            } catch (error: Exception) {
                runCatching { writer?.close() }; writer = null; stream = null
                // A failed directory sync may follow a successful manifest rename: never unlink its assets.
                val live = runCatching { repository.read(id) }.getOrNull()
                if (live != null && live.conversionIndex?.file != indexFile.name) {
                    created.forEach { file -> runCatching { Files.deleteIfExists(file.toPath()) } }
                    if (!original.conversionComplete || rawDamaged) runCatching {
                        val retained = if (rawDamaged) original.copy(rawComplete = false) else original
                        repository.store(if (original.conversionComplete) retained else retained.copy(conversion = RawConversion(
                            if ((error as? RawArchiveException)?.reason == RawFailure.Cancelled) "cancelled" else "failed",
                            format.parserVersion, original.archived)))
                    }
                }
                throw error
            } finally { runCatching { writer?.close() } }
        }
    }

    private enum class Format(val parserVersion: String, val representation: String, val linkType: RawPcapWriter.LinkType) {
        Lte("lte-rrc-101-v2", "synthetic_ipv4_udp_gsmtap", RawPcapWriter.LinkType.Raw),
        Mixed(CellularUpperPdu.PARSER_VERSION, "upper_pdu", RawPcapWriter.LinkType.WiresharkUpperPdu);

        companion object {
            fun forSelection(items: List<CellularFullItem>) = if (items.all { it == CellularFullItem.Lte }) Lte else Mixed
        }
    }

    private data class Entry(val status: RawRecordStatus, val frame: ByteArray? = null, val timestampMicros: Long? = null)
    private fun convertRecord(result: CellularParseResult, clock: RawClock, format: Format): Entry {
        if (result.status != RawRecordStatus.Converted) return Entry(result.status)
        val frame = result.singleEncapsulatedPdu()?.frame(result.record, gsmtap = format == Format.Lte)
            ?: return Entry(RawRecordStatus.ResourceLimit)
        val time = LteRrcRecord.timestampMicros(clock, result.record.receivedBoottimeNanos) ?: return Entry(RawRecordStatus.ResourceLimit)
        return Entry(RawRecordStatus.Converted, frame, time)
    }

    private fun indexHeader(m: CellularRawManifest, format: Format) =
        "{\"schemaVersion\":1,\"captureId\":\"${m.captureId}\",\"parserVersion\":\"${format.parserVersion}\",\"inputRecordCount\":${m.archived}}\n".toByteArray(Charsets.UTF_8)

    private fun indexLine(id: Long, status: RawRecordStatus, artifactId: String, frame: Long?): ByteArray {
        val pdus = if (frame == null) "" else "{\"pduId\":$frame,\"frames\":[{\"artifactId\":\"$artifactId\",\"frame\":$frame}]}"
        return "{\"recordId\":$id,\"status\":\"${status.indexWire}\",\"pdus\":[$pdus]}\n".toByteArray(Charsets.UTF_8)
    }

    private fun verify(original: CellularRawManifest, result: CellularRawManifest, format: Format,
                       cancelled: () -> Boolean, onDamage: () -> Unit) {
        CellularRawManifestCodec.encode(result)
        val artifact = result.decodedArtifacts.singleOrNull()
        val segments = artifact?.segments.orEmpty()
        var segmentIndex = 0
        var frameInSegment = 0L
        var frames = 0L
        var pcap: RandomAccessFile? = null
        val parser = createParser(original)
        fun equal(input: RandomAccessFile, expected: ByteArray) {
            val actual = ByteArray(expected.size); input.readFully(actual)
            rawRequire(actual.contentEquals(expected), RawFailure.Corrupt)
        }
        try {
            RandomAccessFile(repository.asset(result.captureId, result.conversionIndex!!.file), "r").use { index ->
                equal(index, indexHeader(original, format))
                repository.scanRecords(original, onDamage = onDamage) { record ->
                    rawRequire(!cancelled(), RawFailure.Cancelled)
                    val entry = convertRecord(parser.parse(record), original.clock, format)
                    val next = if (entry.frame == null) null else frames + 1
                    equal(index, indexLine(record.recordId, entry.status, artifact?.id.orEmpty(), next))
                    if (entry.frame != null) {
                        if (pcap == null) {
                            val s = segments[segmentIndex]
                            val file = repository.asset(result.captureId, s.file)
                            rawRequire(file.length() == s.lengthBytes && LacdArchive.sha256(file) == s.sha256, RawFailure.Corrupt)
                            pcap = RandomAccessFile(file, "r")
                            val header = ByteArrayOutputStream().also { RawPcapWriter(it).writeHeader(format.linkType) }.toByteArray()
                            equal(pcap!!, header)
                        }
                        val packet = ByteArrayOutputStream().also {
                            RawPcapWriter(it).writePacketMicros(entry.timestampMicros!!, entry.frame, entry.frame.size)
                        }.toByteArray()
                        equal(pcap!!, packet)
                        frames++; frameInSegment++
                        if (frameInSegment == segments[segmentIndex].frameCount) {
                            rawRequire(pcap!!.filePointer == pcap!!.length(), RawFailure.Corrupt)
                            pcap!!.close(); pcap = null; segmentIndex++; frameInSegment = 0
                        }
                    }
                }
                rawRequire(index.filePointer == index.length() && frames == result.conversion.frameCount &&
                    segmentIndex == segments.size && pcap == null, RawFailure.Corrupt)
            }
            val index = repository.asset(result.captureId, result.conversionIndex.file)
            rawRequire(index.length() == result.conversionIndex.lengthBytes &&
                LacdArchive.sha256(index) == result.conversionIndex.sha256, RawFailure.Corrupt)
        } finally { pcap?.close() }
    }
}
