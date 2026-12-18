package com.example.layanalyzer.data.reference.storage

import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.download.finishSha256
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

internal val REFERENCE_READER_KEY = Regex("[a-zA-Z0-9][a-zA-Z0-9._-]{0,239}")

internal data class ReferenceReaderSection(
    val fileKey: String,
    val id: String,
    val title: String,
    val level: Int,
    val htmlSha256: String,
    val textSha256: String
)

/** One installed copy, held while the UI can open sections or read their media. */
internal class ReferenceReadingLease(
    val identity: ReferenceIndexIdentity,
    val format: String,
    val mode: ReferenceOpenMode,
    internal val directory: File,
    val source: File?,
    val sections: List<ReferenceReaderSection>,
    val anchorSections: Map<String, String>,
    private val release: () -> Unit
) : Closeable {
    private val closed = AtomicBoolean()
    private val sectionsByKey = sections.associateBy { it.fileKey }
    private val sectionsById = sections.groupBy { it.id }

    fun section(fileKey: String) = sectionsByKey[fileKey]
    fun uniqueSection(sectionId: String) = sectionsById[sectionId]?.singleOrNull()

    suspend fun read(fileKey: String, maxBytes: Long = MAX_SLICE_BYTES): String? = withContext(Dispatchers.IO) {
        val section = sectionsByKey[fileKey] ?: return@withContext null
        if (closed.get() || !REFERENCE_READER_KEY.matches(section.fileKey)) return@withContext null
        val text = format == "rfc_txt"
        val file = File(directory, "sections/${section.fileKey}.${if (text) "txt" else "html"}")
        try {
            if (!Files.isRegularFile(file.toPath(), NOFOLLOW_LINKS) ||
                file.length() !in 1..minOf(maxBytes, MAX_SLICE_BYTES)
            ) return@withContext null
            val bytes = file.readBytes()
            currentCoroutineContext().ensureActive()
            val expected = if (text) section.textSha256 else section.htmlSha256
            val digest = MessageDigest.getInstance("SHA-256").apply { update(bytes) }
            if (digest.finishSha256() != expected) null
            else bytes.toString(Charsets.UTF_8)
        } catch (_: IOException) {
            null
        }
    }

    fun media(name: String): File? {
        if (closed.get() || !REFERENCE_READER_KEY.matches(name)) return null
        val file = File(directory, "media/$name")
        return file.takeIf { Files.isRegularFile(it.toPath(), NOFOLLOW_LINKS) }
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) release()
    }

    private companion object {
        const val MAX_SLICE_BYTES = 32L * 1024 * 1024
    }
}
