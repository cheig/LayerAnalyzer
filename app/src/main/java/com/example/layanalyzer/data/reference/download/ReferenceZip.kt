package com.example.layanalyzer.data.reference.download

import java.io.File
import java.io.InputStream
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipException
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

internal data class ReferenceZipLimits(val entryBytes: Long, val totalBytes: Long, val entries: Int)

/** Checks central and local records and drains every entry through the same expansion limits. */
internal fun visitReferenceZip(
    archive: File,
    limits: ReferenceZipLimits,
    checkActive: () -> Unit,
    visit: (ZipEntry, InputStream) -> Unit
) {
    val central = ZipFile(archive).use { zip ->
        if (zip.size() !in 1..limits.entries) throw ZipException("Invalid reference ZIP entry count")
        val names = HashSet<String>()
        val entries = LinkedHashMap<String, ZipEntry>()
        var total = 0L
        val enumeration = zip.entries()
        while (enumeration.hasMoreElements()) {
            val entry = enumeration.nextElement()
            val fileName = entry.name.removeSuffix("/")
            if (!isReferenceZipPath(fileName) || !names.add(fileName.lowercase(Locale.ROOT)) ||
                entry.size !in 0..limits.entryBytes || (entry.isDirectory && entry.size != 0L)
            ) throw ZipException("Unsafe reference ZIP entry")
            total += entry.size
            if (total > limits.totalBytes) throw ZipException("Reference ZIP expansion exceeds its limit")
            entries[entry.name] = entry
        }
        entries
    }
    ZipInputStream(archive.inputStream().buffered()).use { zip ->
        val scratch = ByteArray(DEFAULT_BUFFER_SIZE)
        while (true) {
            checkActive()
            val entry = zip.nextEntry ?: break
            val expected = central.remove(entry.name) ?: throw ZipException("Unlisted or duplicate ZIP entry")
            var produced = 0L
            val content = object : InputStream() {
                override fun read(): Int {
                    checkActive()
                    return zip.read().also { if (it >= 0) count(1) }
                }

                override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
                    checkActive()
                    return zip.read(bytes, offset, length).also { if (it > 0) count(it) }
                }

                private fun count(bytes: Int) {
                    produced += bytes
                    if (produced > expected.size) throw ZipException("Reference ZIP entry exceeds its declared size")
                }
            }
            visit(expected, content)
            while (content.read(scratch) >= 0) Unit
            if (produced != expected.size || entry.size != expected.size || entry.crc != expected.crc ||
                entry.compressedSize != expected.compressedSize || entry.method != expected.method
            ) throw ZipException("Reference ZIP entry disagrees with its central directory")
            zip.closeEntry()
        }
    }
    if (central.isNotEmpty()) throw ZipException("Missing reference ZIP entries")
}

internal fun isReferenceZipPath(path: String): Boolean = path.length in 1..512 &&
    path.none { it == '\\' || it == ':' || it.isISOControl() } &&
    path.split('/').all { it.isNotEmpty() && it != "." && it != ".." }
