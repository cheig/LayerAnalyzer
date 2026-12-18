package com.example.layanalyzer.data.reference.sections

import android.util.Xml
import com.example.layanalyzer.data.reference.download.isReferenceZipPath
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.nio.file.Files
import java.util.Locale
import java.util.zip.ZipFile
import org.xmlpull.v1.XmlPullParser
import org.xmlpull.v1.XmlPullParser.*

internal const val WORD_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
internal const val OFFICE_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
internal const val DRAWING_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
internal const val VML_NS = "urn:schemas-microsoft-com:vml"
private const val PACKAGE_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"

internal class DocxXml(input: InputStream, private val checkActive: () -> Unit) {
    private val parser = Xml.newPullParser().apply {
        setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, true)
        setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false)
        setInput(input, null)
    }

    fun attribute(name: String, ns: String? = null): String? = parser.getAttributeValue(ns, name)
    fun element(ns: String, name: String): Boolean = parser.namespace == ns && parser.name == name
    fun word(name: String): Boolean = element(WORD_NS, name)
    val depth: Int get() = parser.depth

    fun skipElement() {
        val targetDepth = parser.depth
        while (advance() != END_TAG || parser.depth != targetDepth) {
            if (parser.eventType == END_DOCUMENT) throw IOException("Unexpected end of DOCX XML part")
        }
    }

    fun root(ns: String, name: String) {
        while (true) {
            when (advance()) {
                START_TAG -> if (element(ns, name)) return else throw IOException("Unexpected DOCX XML part")
                END_DOCUMENT -> throw IOException("Missing DOCX XML root")
            }
        }
    }

    fun scan(visit: DocxXml.() -> Unit) {
        val depth = parser.depth
        while (true) {
            when (advance()) {
                START_TAG -> visit()
                END_TAG -> if (parser.depth == depth) return
                END_DOCUMENT -> throw IOException("Unexpected end of DOCX XML part")
            }
        }
    }

    fun appendText(destination: StringBuilder) {
        while (true) {
            when (advance()) {
                TEXT, CDSECT, ENTITY_REF, IGNORABLE_WHITESPACE -> {
                    destination.append(parser.text ?: throw IOException("Unresolved DOCX XML entity"))
                    if (destination.length > MAX_DOCX_PARAGRAPH_CHARS) throw IOException("DOCX text node exceeds its limit")
                }
                END_TAG -> return
                START_TAG, END_DOCUMENT -> throw IOException("Invalid DOCX text node")
            }
        }
    }

    fun finish() {
        while (advance() != END_DOCUMENT) {
            if (parser.eventType == START_TAG) throw IOException("Unexpected second DOCX XML root")
        }
    }

    private fun advance(): Int {
        checkActive()
        val event = parser.nextToken()
        if (event == DOCDECL || parser.depth > 128) throw IOException("Unsupported DOCX XML declarations or depth")
        return event
    }
}

internal const val MAX_DOCX_PARAGRAPH_CHARS = 512 * 1024

internal data class DocxImage(val path: String, val localName: String?, val vector: Boolean)

internal class DocxPackage private constructor(
    val relations: Map<String, DocxImage?>,
    val footnotes: Map<String, String>
) {
    val mediaByPath = relations.values.filterNotNull().filter { it.localName != null }.associateBy { it.path }

    fun writeMedia(image: DocxImage, input: InputStream, directory: File) {
        val name = checkNotNull(image.localName)
        val prefix = ByteArray(8)
        var used = 0
        while (used < prefix.size) {
            val count = input.read(prefix, used, prefix.size - used)
            if (count < 0) break
            used += count
        }
        val valid = when (name.substringAfterLast('.')) {
            "png" -> used == 8 && prefix.contentEquals(byteArrayOf(0x89.toByte(), 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a))
            "jpeg" -> used >= 3 && prefix[0] == 0xff.toByte() && prefix[1] == 0xd8.toByte() && prefix[2] == 0xff.toByte()
            "gif" -> used >= 6 && String(prefix, 0, 6, Charsets.US_ASCII) in setOf("GIF87a", "GIF89a")
            else -> false
        }
        if (!valid) throw IOException("Embedded DOCX image does not match its declared format")
        val media = File(directory, "media")
        Files.createDirectories(media.toPath())
        File(media, name).outputStream().use { output ->
            output.write(prefix, 0, used)
            input.copyTo(output)
        }
    }

    companion object {
        private const val MAX_AUXILIARY_BYTES = 2L * 1024 * 1024
        private const val MAX_IMAGE_BYTES = 16L * 1024 * 1024
        private const val MAX_RELATIONS = 4096
        private val footnoteId = Regex("[0-9]{1,10}")

        fun read(file: File, checkActive: () -> Unit): DocxPackage = ZipFile(file).use { zip ->
            if (zip.size() !in 1..MAX_RELATIONS) throw IOException("Invalid DOCX entry count")
            val images = HashMap<String, DocxImage>()
            val relations = HashMap<String, DocxImage?>()
            readPart(zip, "word/_rels/document.xml.rels", checkActive) {
                root(PACKAGE_REL_NS, "Relationships")
                scan {
                    if (element(PACKAGE_REL_NS, "Relationship") && attribute("Type") == "$OFFICE_REL_NS/image") {
                        val id = attribute("Id") ?: throw IOException("DOCX image relationship has no ID")
                        if (id.length !in 1..128 || relations.size >= MAX_RELATIONS || relations.containsKey(id)) {
                            throw IOException("Invalid or duplicate DOCX relationship")
                        }
                        val path = if (attribute("TargetMode") == "External") null else mediaPath(attribute("Target"))
                        val entry = path?.let(zip::getEntry)
                        relations[id] = if (entry == null || entry.size !in 1..MAX_IMAGE_BYTES) null else {
                            images.getOrPut(entry.name) {
                                val extension = entry.name.substringAfterLast('.').lowercase(Locale.ROOT)
                                val output = when (extension) {
                                    "png", "gif" -> "image-${images.size + 1}.$extension"
                                    "jpg", "jpeg" -> "image-${images.size + 1}.jpeg"
                                    else -> null
                                }
                                DocxImage(entry.name, output, extension == "wmf" || extension == "emf")
                            }
                        }
                    }
                }
            }
            val notes = HashMap<String, String>()
            var noteChars = 0
            readPart(zip, "word/footnotes.xml", checkActive) {
                root(WORD_NS, "footnotes")
                scan {
                    if (word("footnote")) {
                        val id = attribute("id", WORD_NS)
                        val text = StringBuilder()
                        scan {
                            if (word("p") && text.isNotEmpty()) text.append('\n')
                            if (word("t")) appendText(text)
                            if (word("br") || word("tab")) text.append(' ')
                        }
                        if (id != null && footnoteId.matches(id)) {
                            noteChars += text.length
                            if (noteChars > MAX_AUXILIARY_BYTES || notes.size >= MAX_RELATIONS ||
                                notes.putIfAbsent(id, text.toString()) != null
                            ) throw IOException("Invalid or excessive DOCX footnotes")
                        }
                    }
                }
            }
            DocxPackage(relations, notes)
        }

        private fun readPart(zip: ZipFile, name: String, checkActive: () -> Unit, parse: DocxXml.() -> Unit) {
            val entry = zip.getEntry(name) ?: return
            if (entry.size !in 1..MAX_AUXILIARY_BYTES) throw IOException("DOCX XML part exceeds its limit")
            zip.getInputStream(entry).use { input ->
                // Read at most the declared number of bytes before the complete ZIP validation pass.
                val limited = object : InputStream() {
                    private var remaining = entry.size
                    override fun read(): Int {
                        if (remaining == 0L) return -1
                        return input.read().also { if (it >= 0) remaining-- }
                    }
                    override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
                        if (length == 0) return 0
                        if (remaining == 0L) return -1
                        return input.read(bytes, offset, minOf(length.toLong(), remaining).toInt())
                            .also { if (it > 0) remaining -= it }
                    }
                }
                DocxXml(limited, checkActive).apply { parse(); finish() }
            }
        }

        private fun mediaPath(target: String?): String? {
            if (target == null || target.length > 512) return null
            val uri = runCatching { URI(target) }.getOrNull() ?: return null
            if (uri.isAbsolute || uri.rawAuthority != null || uri.rawQuery != null || uri.rawFragment != null) return null
            val rawPath = uri.path ?: return null
            val path = if (rawPath.startsWith('/')) rawPath.removePrefix("/") else "word/$rawPath"
            return path.takeIf { it.startsWith("word/media/") && isReferenceZipPath(it) }
        }
    }
}
