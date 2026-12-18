package com.example.layanalyzer.data.reference.download

import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.DigestOutputStream
import java.security.MessageDigest

/** Produces the exact bytes named by artifactSha256, under a fixed filename inside staging. */
internal class ReferenceArtifactVerifier {
    fun verify(
        document: ReferenceDocumentArtifact,
        downloaded: File,
        transportSha256: String,
        rawDirectory: File,
        checkActive: () -> Unit
    ): File {
        val descriptor = document.download
        if (downloaded.length() != descriptor.downloadBytes.toLong() || transportSha256 != descriptor.downloadSha256 ||
            !REFERENCE_SHA256.matches(transportSha256)
        ) throw IOException("Reference transport identity mismatch")
        if (descriptor.contentSha256 != document.identity.artifactSha256 ||
            !REFERENCE_SHA256.matches(descriptor.contentSha256) || descriptor.contentBytes !in 1..MAX_ARTIFACT_BYTES
        ) throw IOException("Invalid reference body identity")

        val extension = when (document.format) {
            "3gpp_docx_zip" -> "docx"
            "legacy_doc_zip" -> "doc"
            "rfc_html" -> "html"
            "rfc_txt" -> "txt"
            "pdf" -> "pdf"
            else -> throw IOException("Unsupported reference body format")
        }
        Files.createDirectories(rawDirectory.toPath())
        val body = File(rawDirectory, "source.$extension")
        checkActive()
        var created = false
        try {
            if (extension == "docx" || extension == "doc") {
                val member = document.archiveMember
                if (descriptor.compression != "zip" || member == null || !isReferenceZipPath(member) ||
                    !member.endsWith(".$extension", ignoreCase = true)
                ) throw IOException("Invalid reference archive member")
                val hash = MessageDigest.getInstance("SHA-256")
                visitReferenceZip(downloaded, ARCHIVE_LIMITS, checkActive) { entry, content ->
                    if (entry.isDirectory) return@visitReferenceZip
                    if (entry.name != member || entry.size != descriptor.contentBytes.toLong()) {
                        throw IOException("Unexpected reference archive member")
                    }
                    val output = Files.newOutputStream(body.toPath(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
                    created = true
                    DigestOutputStream(output, hash).use { content.copyTo(it) }
                }
                if (!created || hash.finishSha256() != descriptor.contentSha256) {
                    throw IOException("Reference artifact checksum mismatch")
                }
            } else {
                if (descriptor.compression != "none" || document.archiveMember != null ||
                    descriptor.contentBytes != descriptor.downloadBytes || descriptor.contentSha256 != transportSha256
                ) throw IOException("Reference artifact does not match its transport")
                Files.move(downloaded.toPath(), body.toPath())
                created = true
            }
            validateSignature(body, extension)
            return body
        } catch (failure: Exception) {
            if (created) runCatching { Files.deleteIfExists(body.toPath()) }.exceptionOrNull()?.let(failure::addSuppressed)
            throw failure
        }
    }

    private fun validateSignature(body: File, extension: String) {
        val prefix = body.inputStream().use { input ->
            val buffer = ByteArray(4096)
            var used = 0
            while (used < buffer.size) {
                val read = input.read(buffer, used, buffer.size - used)
                if (read < 0) break
                used += read
            }
            buffer.copyOf(used)
        }
        val valid = when (extension) {
            "docx" -> prefix.take(4) == listOf<Byte>(0x50, 0x4b, 0x03, 0x04)
            "doc" -> prefix.take(8) == listOf(0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1).map(Int::toByte)
            "pdf" -> prefix.toString(Charsets.US_ASCII).startsWith("%PDF-")
            else -> {
                val text = prefix.toString(Charsets.UTF_8).trimStart('\uFEFF').trimStart()
                val html = text.startsWith("<!doctype html", ignoreCase = true) || text.startsWith("<html", ignoreCase = true)
                if (extension == "html") html else text.isNotBlank() && !text.startsWith('<') && '\u0000' !in text
            }
        }
        if (!valid) throw IOException("Unexpected reference body format")
    }

    private companion object {
        const val MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
        val ARCHIVE_LIMITS = ReferenceZipLimits(MAX_ARTIFACT_BYTES.toLong(), MAX_ARTIFACT_BYTES.toLong(), 256)
    }
}

internal val REFERENCE_SHA256 = Regex("[0-9a-f]{64}")
internal fun MessageDigest.finishSha256(): String = digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
