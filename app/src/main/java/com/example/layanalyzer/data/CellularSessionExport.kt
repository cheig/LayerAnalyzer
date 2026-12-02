package com.example.layanalyzer.data

import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.OutputStream

internal enum class CellularSignalFormat { UpperPdu, Gsmtap, Mixed }

/** Derive a new view without changing any files or counts in the original session. */
internal class CellularSessionExport(private val repository: CellularRawRepository) {
    fun classifications(id: String, cancelled: () -> Boolean = { false }): List<CellularLiveClassification> =
        replay(id, CellularMessageFilter.selectAll(), cancelled) { _, visit ->
            val found = linkedMapOf<String, CellularLiveClassification>()
            visit { record, source, _, entry ->
                if (found.size < CellularMessageFilter.MAX_DYNAMIC_MESSAGES) {
                    val classification = CellularMessageFilter.classify(record, source, entry)
                    found.putIfAbsent(classification.typePath, classification)
                }
            }
            found.values.toList()
        }

    fun signal(id: String, format: CellularSignalFormat, filter: CellularMessageFilter, output: OutputStream,
               cancelled: () -> Boolean = { false }): Long = replay(id, filter, cancelled) { manifest, visit ->
        val classic = RawPcapWriter(output)
        var count = 0L
        var bytesWritten = 24L
        fun frames(emit: (CellularTimeline.ModemFrame) -> Unit) = visit { record, _, subrecord, entry ->
            val time = LteRrcRecord.timestampMicros(manifest.clock, record.receivedBoottimeNanos)
            if (entry.status == RawRecordStatus.Converted && time != null) {
                entry.pdus.forEachIndexed { ordinal, pdu ->
                    checkTransferCancelled(cancelled)
                    val gsmtap = if (format != CellularSignalFormat.UpperPdu) pdu.frame(record, gsmtap = true) else null
                    val bytes = gsmtap ?: if (format != CellularSignalFormat.Gsmtap) pdu.frame(record) else null
                    if (bytes != null) {
                        val link = if (gsmtap != null) RawPcapWriter.LinkType.Raw else RawPcapWriter.LinkType.WiresharkUpperPdu
                        val range = pdu.range
                        val refs = pdu.reassembled?.recordRefs ?: listOf(record.recordId)
                        val context = "capture=${manifest.captureId}; record=${record.recordId}; subrecord=$subrecord; pdu=$ordinal; " +
                            "code=${record.code}; record_refs=${refs.joinToString(",")}; direction_basis=${entry.directionBasis}; " +
                            "callback_offset=${range.offset}; captured_pdu_bytes=${range.capturedLength}; " +
                            "declared_pdu_bytes=${range.declaredLength}; completeness=${pdu.completeness.wire}"
                        emit(CellularTimeline.ModemFrame(link.wire, time, bytes, context))
                        count++
                    }
                }
            }
        }
        if (format == CellularSignalFormat.Mixed) CellularTimeline.writeModemExport(output, ::frames)
        else {
            val link = if (format == CellularSignalFormat.Gsmtap) RawPcapWriter.LinkType.Raw else RawPcapWriter.LinkType.WiresharkUpperPdu
            classic.writeHeader(link)
            frames { frame ->
                bytesWritten += 16 + frame.bytes.size
                rawRequire(bytesWritten <= CellularRawLimits.SESSION, RawFailure.Quota)
                classic.writePacketMicros(frame.micros, frame.bytes, frame.bytes.size)
            }
        }
        count
    }

    fun structured(id: String, filter: CellularMessageFilter, output: OutputStream,
                   cancelled: () -> Boolean = { false }): Long = replay(id, filter, cancelled) { manifest, visit ->
        var rows = 0L
        var bytes = 0L
        visit { record, source, subrecord, entry ->
            if (entry.fields.isNotEmpty()) {
                val line = cellularStructuredRow(record, subrecord, entry)
                    .put("captureId", manifest.captureId).put("subscriptionId", source?.subscriptionId ?: JSONObject.NULL)
                    .put("code", record.code).put("status", entry.status.wire)
                    .put("recordRefs", JSONArray(entry.recordRefs(record.recordId)))
                    .put("byteOffset", entry.range.offset).put("capturedLength", entry.range.capturedLength)
                    .put("declaredLength", entry.range.declaredLength)
                    .toString().plus('\n').toByteArray(Charsets.UTF_8)
                bytes += line.size
                rawRequire(bytes <= CellularRawLimits.SESSION, RawFailure.Quota)
                output.write(line)
                rows++
            }
        }
        rows
    }

    private fun <T> replay(id: String, filter: CellularMessageFilter, cancelled: () -> Boolean,
                           export: (CellularRawManifest, (ReplayEntry) -> Unit) -> T): T = rawIo {
        CaptureFileAccess.retain(repository.directory(id)).use {
            checkTransferCancelled(cancelled)
            val manifest = repository.read(id)
            rawRequire(manifest.finalized)
            val parser = CellularRecordParser(manifest.subscriptionSnapshot.takeIf { manifest.schemaVersion == 4 })
            val result = export(manifest) { consume ->
                repository.scanRecords(manifest) { record ->
                    checkTransferCancelled(cancelled)
                    val parsed = parser.parse(record)
                    parsed.entries.forEachIndexed { index, entry ->
                        if (filter.keys.isEmpty() || filter.matches(CellularMessageFilter.classify(record, parsed.source, entry)))
                            consume(record, parsed.source, index, entry)
                    }
                }
            }
            checkTransferCancelled(cancelled)
            result
        }
    }
}

private typealias ReplayEntry = (FullLogRecord, RawSubscriptionSnapshot?, Int, CellularParsedEntry) -> Unit

internal fun checkTransferCancelled(cancelled: () -> Boolean) = rawRequire(!cancelled(), RawFailure.Cancelled)

internal fun cellularStructuredRow(record: FullLogRecord, subrecord: Int, entry: CellularParsedEntry): JSONObject {
    val fields = JSONArray()
    entry.detailFields(record.receivedBoottimeNanos).forEach { field ->
        fields.put(JSONObject().put("name", field.name).put("value", field.value).put("unit", field.unit ?: JSONObject.NULL))
    }
    return JSONObject().put("schemaVersion", 1).put("recordId", record.recordId).put("subrecordIndex", subrecord)
        .put("contentKind", entry.contentKind).put("fields", fields)
}
