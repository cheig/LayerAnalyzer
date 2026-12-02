package com.example.layanalyzer.data

import com.example.layanalyzer.capture.cellular.*
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/** ZIP transport for finalized sessions. The original v3/v4 manifest is copied byte for byte. */
internal class CellularSessionBundle(
    private val repository: CellularRawRepository,
    private val structuredExpandedLimit: Long = CELLULAR_STRUCTURED_MAX_BYTES
) {
    fun export(id: String, output: OutputStream, includeMixed: Boolean = false,
               cancelled: () -> Boolean = { false }) = rawIo {
        CaptureFileAccess.retain(repository.directory(id)).use {
            checkTransferCancelled(cancelled)
            val manifest = repository.read(id)
            repository.validateTransfer(manifest, structuredExpandedLimit, cancelled)
            val manifestFile = repository.asset(id, MANIFEST)
            val refs = manifest.references()
            withWorkspace { work ->
                val mixed = CaptureFiles.child(work, MIXED)
                val frames = if (includeMixed) mixed.outputStream().buffered().use {
                    CellularSessionExport(repository).signal(id, CellularSignalFormat.Mixed, CellularMessageFilter.selectAll(), it, cancelled)
                } else 0L
                val readable = if (frames == 0L) JSONObject.NULL else JSONObject().put("file", MIXED)
                    .put("lengthBytes", mixed.length()).put("sha256", LacdArchive.sha256(mixed)).put("frameCount", frames)
                val header = JSONObject().put("schemaVersion", 1).put("captureId", id)
                    .put("manifestSha256", LacdArchive.sha256(manifestFile)).put("readable", readable)
                ZipOutputStream(output).use { zip ->
                    fun add(name: String, input: InputStream, bytes: Long) = input.use {
                        zip.putNextEntry(ZipEntry(name))
                        rawRequire(copyBounded(it, zip, bytes, cancelled) == bytes, RawFailure.Corrupt)
                        zip.closeEntry()
                    }
                    val metadata = header.toString().toByteArray(Charsets.UTF_8)
                    add(HEADER, metadata.inputStream(), metadata.size.toLong())
                    add(MANIFEST, manifestFile.inputStream(), manifestFile.length())
                    refs.forEach { (name, length) -> add(name, repository.asset(id, name).inputStream(), length) }
                    if (frames > 0) add(MIXED, mixed.inputStream(), mixed.length())
                    checkTransferCancelled(cancelled)
                }
            }
        }
    }

    fun import(input: InputStream, cancelled: () -> Boolean = { false }): CellularRawManifest = rawIo {
        withWorkspace { work ->
            val zip = CaptureFiles.child(work, "input.zip")
            zip.outputStream().buffered().use { copyBounded(input, it, ZIP_LIMIT, cancelled) }
            val staging = CellularRawRepository(work, CaptureFiles.child(work, "unused"), repository.io)
            val verified = try {
                ZipFile(zip).use { archive ->
                    rawRequire(archive.size() in 2..CellularRawLimits.REFERENCES + 3)
                    val entries = linkedMapOf<String, ZipEntry>()
                    for (entry in archive.entries()) {
                        rawRequire(!entry.isDirectory && entry.name.length in 1..64 && entries.put(entry.name, entry) == null)
                    }
                    val meta = java.io.ByteArrayOutputStream()
                    archive.copy(entries[HEADER], meta, HEADER_LIMIT, cancelled)
                    val header = StrictRawJson(meta.toString("UTF-8")).read() as? JSONObject
                        ?: throw RawArchiveException(RawFailure.InvalidFormat)
                    rawRequire(header.keys().asSequence().toSet() == setOf("schemaVersion", "captureId", "manifestSha256", "readable"))
                    rawRequire(header.get("schemaVersion") == 1L, RawFailure.UnsupportedVersion)
                    val id = header.get("captureId") as? String ?: throw RawArchiveException(RawFailure.InvalidFormat)
                    rawRequire(RAW_CAPTURE_ID.matches(id))
                    rawRequire(!repository.directory(id).exists(), RawFailure.Binding)
                    val stageDir = staging.directory(id)
                    Files.createDirectories(stageDir.toPath())
                    fun extract(name: String, target: File, max: Long, exact: Long? = null) {
                        FileOutputStream(target).use { file ->
                            val buffered = file.buffered()
                            archive.copy(entries[name], buffered, max, cancelled, exact)
                            buffered.flush()
                            repository.io.syncManifest(file)
                        }
                    }
                    val manifestFile = staging.asset(id, MANIFEST)
                    extract(MANIFEST, manifestFile, CellularRawLimits.MANIFEST.toLong())
                    rawRequire(LacdArchive.sha256(manifestFile) == header.get("manifestSha256"), RawFailure.Binding)
                    val m = staging.read(id)
                    rawRequire(m.finalized && m.conversion.state != "running")
                    val refs = m.references()
                    val readable = if (header.isNull("readable")) null else header.getJSONObject("readable")
                    val names = refs.mapTo(mutableSetOf(HEADER, MANIFEST)) { it.first }
                    if (readable != null) names += MIXED
                    rawRequire(entries.keys == names, RawFailure.Binding)
                    repository.checkBudget(null, refs.sumOf { it.second } + manifestFile.length())
                    refs.forEach { (name, length) -> extract(name, staging.asset(id, name), length, length) }
                    staging.validateTransfer(m, structuredExpandedLimit, cancelled)
                    if (readable != null) {
                        rawRequire(readable.keys().asSequence().toSet() == setOf("file", "lengthBytes", "sha256", "frameCount") &&
                            readable.get("file") == MIXED)
                        val length = readable.get("lengthBytes") as? Long ?: throw RawArchiveException(RawFailure.InvalidFormat)
                        val frames = readable.get("frameCount") as? Long ?: throw RawArchiveException(RawFailure.InvalidFormat)
                        rawRequire(length in 1..CellularRawLimits.SESSION && frames in 1..Int.MAX_VALUE.toLong())
                        val file = CaptureFiles.child(work, MIXED)
                        extract(MIXED, file, length, length)
                        rawRequire(LacdArchive.sha256(file) == readable.get("sha256"), RawFailure.Corrupt)
                        CellularTimeline.validateModemExport(file, frames, null, null) { checkTransferCancelled(cancelled) }
                    }
                    m
                }
            } catch (e: RawArchiveException) { throw e }
            catch (_: IOException) { throw RawArchiveException(RawFailure.Corrupt) }
            catch (_: org.json.JSONException) { throw RawArchiveException(RawFailure.InvalidFormat) }
            repository.installImported(verified, staging.directory(verified.captureId), cancelled)
            verified
        }
    }

    private fun CellularRawManifest.references(): List<Pair<String, Long>> = rawSegments.map { it.file to it.lengthBytes } +
        decodedArtifacts.flatMap { it.segments.map { segment -> segment.file to segment.lengthBytes } } +
        listOfNotNull(conversionIndex?.let { it.file to it.lengthBytes }) + structuredArtifacts.map { it.file to it.lengthBytes }

    private fun <T> withWorkspace(action: (File) -> T): T {
        val work = Files.createTempDirectory(repository.root.parentFile!!.toPath(), "cellular-transfer-").toFile()
        try { return action(work) } finally { runCatching { CaptureFiles.deleteTree(work) } }
    }

    private fun ZipFile.copy(entry: ZipEntry?, out: OutputStream, max: Long, cancelled: () -> Boolean, exact: Long? = null) {
        rawRequire(entry != null, RawFailure.Binding)
        val item = checkNotNull(entry)
        rawRequire(item.size in 1..max && (exact == null || item.size == exact), RawFailure.Corrupt)
        val crc = CRC32()
        val bytes = getInputStream(item).use { copyBounded(it, out, item.size, cancelled, crc) }
        rawRequire(bytes == item.size && crc.value == item.crc, RawFailure.Corrupt)
    }

    private fun copyBounded(input: InputStream, output: OutputStream, limit: Long, cancelled: () -> Boolean, crc: CRC32? = null): Long {
        val buffer = ByteArray(65536)
        var total = 0L
        while (true) {
            checkTransferCancelled(cancelled)
            val n = input.read(buffer)
            if (n < 0) return total
            rawRequire(n > 0 && n <= limit - total, RawFailure.Quota)
            output.write(buffer, 0, n)
            crc?.update(buffer, 0, n)
            total += n
        }
    }

    private companion object {
        const val HEADER = "session.json"
        const val MANIFEST = "manifest.json"
        const val MIXED = "readable.pcapng"
        const val HEADER_LIMIT = 4096L
        const val ZIP_LIMIT = 2L * CellularRawLimits.SESSION + 2 * CellularRawLimits.MANIFEST
    }
}

/** A structured row belongs to exactly one indexed subrecord, in file order. */
internal class CellularStructuredBindings(
    private val repository: CellularRawRepository,
    private val manifest: CellularRawManifest,
    expandedLimit: Long = CELLULAR_STRUCTURED_MAX_BYTES,
    private val cancelled: () -> Boolean = { false }
) : AutoCloseable {
    private data class Cursor(val input: BufferedReader, var row: Long = 0) {
        val lines = BoundedCellularLines(input, CELLULAR_STRUCTURED_MAX_ROW)
    }
    private val cursors = mutableMapOf<String, Cursor>()
    private val budget = CellularStructuredBudget(expandedLimit)

    fun accept(name: String, row: Long, record: Long, subrecord: Int, kind: String) {
        checkTransferCancelled(cancelled)
        val cursor = cursors.getOrPut(name) {
            Cursor(repository.io.structuredReader(repository.asset(manifest.captureId, name), budget, cancelled))
        }
        rawRequire(row == ++cursor.row, RawFailure.Binding)
        val line = cursor.lines.next() ?: throw RawArchiveException(RawFailure.Corrupt)
        val value = JSONObject(line)
        rawRequire(value.keys().asSequence().toSet() == setOf("schemaVersion", "recordId", "subrecordIndex", "contentKind", "fields") &&
            value.get("schemaVersion") == 1 && (value.get("recordId") as? Number)?.toLong() == record &&
            value.get("subrecordIndex") == subrecord && value.get("contentKind") == kind &&
            value.getJSONArray("fields").length() in 1..134, RawFailure.Binding)
    }

    fun finish() {
        manifest.structuredArtifacts.forEach {
            checkTransferCancelled(cancelled)
            val cursor = cursors[it.file]
            rawRequire(cursor != null && cursor.row == it.entryCount && cursor.lines.next() == null, RawFailure.Binding)
        }
    }

    override fun close() { cursors.values.forEach { runCatching { it.input.close() } } }
}
