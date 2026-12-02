package com.example.layanalyzer.data

import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.io.OutputStream
import java.nio.file.Files
import java.util.zip.GZIPOutputStream

internal const val CELLULAR_INDEX_V2_MAX_ROW = 4 * 1024 * 1024

/** Streams a new v4 derivative generation while the caller holds the exclusive session lease. */
internal class CellularV2Conversion(private val repository: CellularRawRepository, private val segmentLimit: Long) {
    fun convert(original: CellularRawManifest, parser: CellularRecordParser,
                onProgress: (Long?) -> Unit, cancelled: () -> Boolean): CellularRawManifest {
        val id = original.captureId
        val dir = repository.directory(id)
        val generationPattern = Regex("(?:decoded-|record-frame-index-|structured-)([0-9]{4}).*")
        val generation = (CaptureFiles.children(dir).mapNotNull { generationPattern.matchEntire(it.name)?.groupValues?.get(1)?.toInt() }
            .maxOrNull() ?: 0) + 1
        rawRequire(generation <= 9999 && original.rawSegments.size < CellularRawLimits.REFERENCES, RawFailure.Quota)
        val suffix = generation.toString().padStart(4, '0')
        val artifactId = "decoded-$suffix"
        val indexName = "record-frame-index-$suffix.jsonl"
        val structuredName = "structured-$suffix.jsonl.gz"
        val staged = mutableListOf<File>()
        val segments = mutableListOf<RawDecodedSegment>()
        val link = RawPcapWriter.LinkType.WiresharkUpperPdu
        var pcap: FileOutputStream? = null
        var writer: RawPcapWriter? = null
        var pcapTemp: File? = null
        var segmentBytes = 0L
        var segmentFrames = 0L
        var structured: FileOutputStream? = null
        var structuredOutput: BufferedOutputStream? = null
        var structuredGzip: GZIPOutputStream? = null
        var structuredBytes = 0L
        var structuredTemp: File? = null
        var records = 0L
        var converted = 0L
        var subrecords = 0L
        var pdus = 0L
        var frames = 0L
        var structuredRecords = 0L
        var structuredRows = 0L
        var budget = 0L
        var rawDamaged = false
        fun checkCancelled() = rawRequire(!cancelled(), RawFailure.Cancelled)
        fun charge(bytes: Int) {
            if (bytes > budget) {
                // Checking quota walks the entire capture directory. Reserve in larger chunks,
                // falling back to the exact write size near a limit.
                val minimum = bytes.toLong() + 2 * OUTPUT_BUFFER
                budget = maxOf(minimum, 4L * 1024 * 1024)
                try { repository.checkBudget(id, budget, replacing = original) }
                catch (e: RawArchiveException) {
                    if (e.reason != RawFailure.Quota) throw e
                    budget = minimum
                    repository.checkBudget(id, budget, replacing = original)
                }
            }
            budget -= bytes
        }
        fun stage(name: String): File {
            rawRequire(original.rawSegments.size + staged.size < CellularRawLimits.REFERENCES, RawFailure.Quota)
            val file = CaptureFiles.child(dir, "$name.partial")
            rawRequire(!repository.asset(id, name).exists() && file.createNewFile(), RawFailure.Binding)
            staged += file
            return file
        }
        fun closePcap() {
            val stream = pcap ?: return
            try { repository.io.syncManifest(stream) } finally {
                try { writer!!.close() } finally { writer = null; pcap = null }
            }
            val file = checkNotNull(pcapTemp)
            rawRequire(file.length() == segmentBytes, RawFailure.Corrupt)
            segments += RawDecodedSegment(file.name.removeSuffix(".partial"), frames - segmentFrames + 1,
                segmentFrames, segmentBytes, LacdArchive.sha256(file))
        }
        fun writeFrame(time: Long, frame: ByteArray): JSONObject {
            charge(frame.size + 40)
            if (writer != null && segmentBytes + 16 + frame.size > segmentLimit) closePcap()
            if (writer == null) {
                val file = stage("$artifactId-${(segments.size + 1).toString().padStart(4, '0')}.pcap")
                pcapTemp = file
                pcap = FileOutputStream(file)
                writer = RawPcapWriter(pcap!!).also { it.writeHeader(link) }
                segmentBytes = 24; segmentFrames = 0
            }
            writer!!.writePacketMicros(time, frame, frame.size)
            segmentBytes += 16 + frame.size
            segmentFrames++
            return JSONObject().put("artifactId", artifactId).put("frame", ++frames)
        }
        fun writeStructured(record: FullLogRecord, subrecord: Int, entry: CellularParsedEntry): JSONObject {
            val line = cellularStructuredRow(record, subrecord, entry).line()
            rawRequire(line.size <= CELLULAR_STRUCTURED_MAX_ROW, RawFailure.Quota)
            structuredBytes += line.size
            rawRequire(structuredBytes <= CELLULAR_STRUCTURED_MAX_BYTES, RawFailure.Quota)
            if (structured == null) {
                structuredTemp = stage(structuredName)
                structured = FileOutputStream(structuredTemp!!)
                // Charge actual compressed writes. Repeated field names and context otherwise
                // dwarf the raw capture and exhaust the session quota on long statistics runs.
                val charged = object : OutputStream() {
                    override fun write(value: Int) { charge(1); structured!!.write(value) }
                    override fun write(bytes: ByteArray, offset: Int, length: Int) {
                        charge(length); structured!!.write(bytes, offset, length)
                    }
                }
                structuredGzip = GZIPOutputStream(charged, OUTPUT_BUFFER)
                structuredOutput = structuredGzip!!.buffered(OUTPUT_BUFFER)
            }
            structuredOutput!!.write(line)
            return JSONObject().put("file", structuredName).put("row", ++structuredRows)
        }
        try {
            checkCancelled()
            charge(HEADER_SIZE)
            val index = stage(indexName)
            FileOutputStream(index).buffered(OUTPUT_BUFFER).use { output ->
                output.write(ByteArray(HEADER_SIZE)) // Aggregate counts are known after the single parse pass.
                repository.scanRecords(original, onDamage = { rawDamaged = true }) { record ->
                    checkCancelled()
                    val result = parser.parse(record)
                    val time = LteRrcRecord.timestampMicros(original.clock, record.receivedBoottimeNanos)
                    val entries = JSONArray()
                    var hasStructured = false
                    result.entries.forEachIndexed { subrecord, entry ->
                        checkCancelled()
                        val pduRows = JSONArray()
                        entry.pdus.forEachIndexed { ordinal, pdu ->
                            val frame = if (entry.status == RawRecordStatus.Converted && time != null) pdu.frame(record) else null
                            val links = JSONArray()
                            if (frame != null) links.put(writeFrame(time!!, frame))
                            pduRows.put(JSONObject().put("pduId", "${record.recordId}:$subrecord:$ordinal").putRange(pdu.range)
                                .put("completeness", pdu.completeness.wire).put("recordRefs", JSONArray(
                                    pdu.reassembled?.recordRefs ?: listOf(record.recordId)))
                                .put("frames", links))
                        }
                        val structuredRef = entry.fields.takeIf { it.isNotEmpty() }?.let {
                            hasStructured = true
                            writeStructured(record, subrecord, entry)
                        }
                        entries.put(JSONObject().put("subrecordIndex", subrecord).put("contentKind", entry.contentKind)
                            .putRange(entry.range).put("directionBasis", entry.directionBasis)
                            .putNullable("configurationGeneration", entry.configuration?.generation)
                            .putNullable("reassemblyId", entry.reassemblyId ?: entry.pdus.firstNotNullOfOrNull { it.reassembled?.id })
                            .put("recordRefs", JSONArray(entry.recordRefs(record.recordId))).put("status", entry.status.indexWire)
                            .put("pdus", pduRows).putNullable("structuredRef", structuredRef))
                        pdus += entry.pdus.size
                    }
                    val line = JSONObject().put("recordId", record.recordId).put("numericSourceId", checkNotNull(record.numericSourceId))
                        .put("code", record.code).put("status", result.indexWireStatus).put("subrecords", entries).line()
                    rawRequire(line.size <= CELLULAR_INDEX_V2_MAX_ROW, RawFailure.Quota)
                    charge(line.size)
                    output.write(line)
                    records++
                    if (records % CELLULAR_CONVERSION_PROGRESS_BATCH == 0L) onProgress(records)
                    if (result.status == RawRecordStatus.Converted) converted++
                    subrecords += result.entries.size
                    if (hasStructured) structuredRecords++
                }
            }
            onProgress(null) // Index and raw replay verification are still pending.
            parser.finish()
            closePcap()
            structured?.let { output ->
                try {
                    structuredOutput!!.flush()
                    structuredGzip!!.finish()
                    structuredGzip!!.close()
                    structuredGzip = null
                    repository.io.syncManifest(output)
                }
                finally { output.close(); structuredOutput = null; structured = null }
            }
            rawRequire(records == original.archived, RawFailure.Corrupt)
            val version = CellularRecordParser.VERSION
            val header = JSONObject().put("schemaVersion", 2).put("captureId", id).put("parserVersion", version)
                .put("inputRecordCount", records).put("subrecordCount", subrecords).put("pduCount", pdus)
                .put("structuredRecordCount", structuredRecords).put("frameCount", frames)
                .toString().padEnd(HEADER_SIZE - 1, ' ').plus('\n').toByteArray(Charsets.UTF_8)
            check(header.size == HEADER_SIZE)
            RandomAccessFile(index, "rw").use { it.write(header) }
            val result = original.copy(
                conversion = RawConversion("complete", version, records, records, converted, pdus, frames, subrecords, structuredRecords),
                conversionIndex = RawConversionIndex(indexName, index.length(), LacdArchive.sha256(index), RAW_INDEX_V2),
                decodedArtifacts = if (segments.isEmpty()) emptyList() else listOf(RawDecodedArtifact(
                    artifactId, "upper_pdu", link.wire, 65535, segments)),
                structuredArtifacts = listOfNotNull(structuredTemp?.let { RawStructuredArtifact(
                    structuredName, structuredRows, it.length(), LacdArchive.sha256(it)) }),
                parserVersions = mapOf("record_parser" to version), reassemblyPolicy = "verified_sequence_v1",
                undecodedRecords = records - converted
            )
            repository.commitV2ConversionWhileIdle(result, cancelled)
            return result
        } catch (error: Exception) {
            if (rawDamaged) runCatching { repository.store(original.copy(rawComplete = false)) }
            throw error
        } finally {
            runCatching { pcap?.close() }
            runCatching { structuredGzip?.close() }
            runCatching { structured?.close() }
            staged.forEach { runCatching { Files.deleteIfExists(it.toPath()) } }
        }
    }

    private fun JSONObject.putRange(range: CellularByteRange) = put("byteOffset", range.offset)
        .put("declaredLength", range.declaredLength).put("capturedLength", range.capturedLength)
    private fun JSONObject.putNullable(key: String, value: Any?) = put(key, value ?: JSONObject.NULL)
    private fun JSONObject.line() = (toString() + '\n').toByteArray(Charsets.UTF_8)

    private companion object {
        const val HEADER_SIZE = 512
        const val OUTPUT_BUFFER = 32 * 1024
    }
}
