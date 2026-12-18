package com.example.layanalyzer.data.reference.download

import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ReferenceArtifactVerifierTest {
    @get:Rule val directory = TemporaryFolder()
    private val raw get() = File(directory.root, "raw")
    private val zipped = zip("word/document.xml" to "fixture".toByteArray())

    @Test
    fun verifiesDistinctTransportAndDeclaredMemberBeforeExposingRawDocx() {
        val transfer = zip("folder/" to byteArrayOf(), "folder/fixture.docx" to zipped)
        val doc = document(transfer, zipped, "folder/fixture.docx")
        val download = directory.newFile().apply { writeBytes(transfer) }
        val result = ReferenceArtifactVerifier().verify(doc, download, hash(transfer), raw) {}
        assertEquals("source.docx", result.name)
        assertArrayEquals(zipped, result.readBytes())
        assertTrue(download.isFile)
    }

    @Test
    fun hashOrIdentityMismatchNeverLeavesRawContent() {
        val transfer = zip("fixture.docx" to zipped)
        val doc = document(transfer, zipped, "fixture.docx")
        val download = directory.newFile().apply { writeBytes(transfer) }
        rejects(doc, download, "0".repeat(64))
        val wrongBodyHash = "1".repeat(64)
        rejects(doc.copy(identity = doc.identity.copy(artifactSha256 = wrongBodyHash),
            download = doc.download.copy(contentSha256 = wrongBodyHash)), download, hash(transfer))
        rejects(doc.copy(archiveMember = "wrong.docx"), download, hash(transfer))
        rejects(doc.copy(download = doc.download.copy(contentBytes = zipped.size - 1)), download, hash(transfer))
    }

    @Test
    fun rejectsUnsafeDuplicateOrTruncatedZipEvenWhenTransportHashMatches() {
        val complete = zip("fixture.docx" to zipped)
        val candidates = listOf(
            zip("../outside.docx" to zipped),
            zip("C:/outside.docx" to zipped),
            zip("folder\\fixture.docx" to zipped),
            zip("fixture.docx" to zipped, "FIXTURE.DOCX" to zipped),
            zip("fixture.docx" to zipped, "another.docx" to zipped),
            complete.copyOf(complete.size - 22),
            complete.clone().apply { this[46] = (this[46].toInt() xor 1).toByte() }
        )
        for (transfer in candidates) {
            val download = directory.newFile().apply { writeBytes(transfer) }
            rejects(document(transfer, zipped, "fixture.docx"), download, hash(transfer))
        }
        assertFalse(File(directory.root, "outside.docx").exists())
    }

    @Test
    fun zipReadRejectsOversizedEntriesAndTotalExpansionBeforeVisiting() {
        val archive = directory.newFile().apply { writeBytes(zip("a" to ByteArray(41), "b" to ByteArray(36))) }
        for (limits in listOf(ReferenceZipLimits(40, 100, 10), ReferenceZipLimits(50, 70, 10), ReferenceZipLimits(50, 90, 1))) {
            assertTrue(runCatching { visitReferenceZip(archive, limits, {}) { _, _ -> error("entry visited") } }
                .exceptionOrNull() is IOException)
        }
    }

    @Test
    fun plainArtifactRequiresIdenticalBytesAndRejectsHtmlUnderTextFormat() {
        val bad = "<html>Failure</html>".toByteArray()
        val errorPage = directory.newFile().apply { writeBytes(bad) }
        rejects(document(bad, bad, null), errorPage, hash(bad))
        val text = "Synthetic specification".toByteArray()
        val download = directory.newFile().apply { writeBytes(text) }
        val doc = document(text, text, null)
        val result = ReferenceArtifactVerifier().verify(doc, download, hash(text), raw) {}
        assertArrayEquals(text, result.readBytes())
        assertFalse(download.exists())
    }

    private fun rejects(document: ReferenceDocumentArtifact, download: File, digest: String) {
        val result = runCatching { ReferenceArtifactVerifier().verify(document, download, digest, raw) {} }
        assertTrue(result.exceptionOrNull() is IOException)
        assertTrue(raw.list().orEmpty().isEmpty())
    }

    private fun document(transfer: ByteArray, artifact: ByteArray, member: String?): ReferenceDocumentArtifact {
        val resource = ReferenceResource("https://www.3gpp.org/example", if (member == null) "none" else "zip",
            transfer.size, hash(transfer), artifact.size, hash(artifact))
        return ReferenceDocumentArtifact(ReferenceIndexIdentity("synthetic", hash(artifact), 1), "Fixture", "1", null,
            if (member == null) "rfc_txt" else "3gpp_docx_zip", "structure_only", "index_available", resource, resource, member)
    }

    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").apply { update(bytes) }.finishSha256()

    private fun zip(vararg entries: Pair<String, ByteArray>): ByteArray {
        val output = ByteArrayOutputStream()
        ZipOutputStream(output).use { zip ->
            for ((name, bytes) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return output.toByteArray()
    }
}
