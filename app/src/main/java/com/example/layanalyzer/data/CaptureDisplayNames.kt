package com.example.layanalyzer.data

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.security.MessageDigest
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal const val CAPTURE_NAME_LIMIT = 80

internal fun normalizedCaptureName(name: String): String? =
    name.trim().takeIf { it.length in 1..CAPTURE_NAME_LIMIT && it.none(Char::isISOControl) }

/** Local labels live outside packet files, manifests and all transferable capture assets. */
internal class CaptureDisplayNames(private val capturesRoot: File, privateDir: File) {
    private val artifacts = CaptureArtifactRepository(capturesRoot)
    private val directory = CaptureFiles.child(privateDir, "capture-display-names")

    fun read(file: File): String? = try {
        val sidecar = filesFor(identityFor(file).key).first()
        if (sidecar.isFile && sidecar.length() in 1..CAPTURE_NAME_LIMIT * 4L)
            normalizedCaptureName(sidecar.readText()) else null
    } catch (_: IOException) { null }

    fun rename(file: File, requestedName: String) {
        val name = normalizedCaptureName(requestedName) ?: throw IOException("Invalid capture name")
        val identity = identityFor(file)
        CaptureFileAccess.idle(listOf(identity.owner)) {
            val source = identity.source
            if (!CaptureFiles.child(source.parentFile!!, source.name).isFile)
                throw IOException("Capture no longer exists")
            val (target, temp) = filesFor(identity.key)
            if (!directory.mkdirs() && !directory.isDirectory) throw IOException("Capture names unavailable")
            try {
                FileOutputStream(temp).use { output ->
                    output.write(name.toByteArray(Charsets.UTF_8))
                    output.fd.sync()
                }
                Files.move(temp.toPath(), target.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
            } finally { temp.delete() }
            synchronized(changes) { changes.value++ }
        }
    }

    fun ownedFiles(captureId: String, legacyName: String?): List<File> =
        filesFor(if (legacyName == null) artifactKey(captureId) else flatKey(legacyName))

    private data class Identity(val owner: File, val source: File, val key: String)

    private fun identityFor(file: File): Identity {
        val path = file.absoluteFile
        val parent = path.parentFile ?: throw IOException("Not a capture path")
        if (parent.canonicalFile == capturesRoot.canonicalFile) {
            val owned = CaptureFiles.child(capturesRoot, path.name)
            return Identity(owned, owned, flatKey(owned.name))
        }
        val id = artifacts.captureIdForAnalysisFile(path) ?: throw IOException("Not an analysis capture")
        return Identity(artifacts.captureDirectory(id), artifacts.manifestFile(id), artifactKey(id))
    }

    private fun filesFor(key: String): List<File> {
        val hash = MessageDigest.getInstance("SHA-256").digest(key.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 255) }
        return listOf(CaptureFiles.child(directory, "$hash.txt"), CaptureFiles.child(directory, "$hash.tmp"))
    }

    private fun flatKey(name: String) = "flat:$name"
    private fun artifactKey(id: String) = "artifact:$id"

    companion object {
        private val changes = MutableStateFlow(0L)
        val revision = changes.asStateFlow()
    }
}
