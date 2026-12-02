package com.example.layanalyzer

import android.content.Context
import android.content.ContextWrapper
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.tls.*
import com.example.layanalyzer.data.*
import com.example.layanalyzer.model.*
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import javax.crypto.KeyGenerator
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

/** Real Android filesystem and production cleanup, confined to a fresh test directory. */
class CaptureScopeDeviceTest {
    @Test fun singleDeletionPreservesSameNamedStandaloneAssets() = verifyDeletion(batch = false)
    @Test fun batchDeletionPreservesSameNamedStandaloneAssets() = verifyDeletion(batch = true)

    private fun verifyDeletion(batch: Boolean) = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val temp = Files.createTempDirectory(context.cacheDir.toPath(), "capture-scope-").toFile()
        val preferencesName = "${temp.name}-workspaces"
        try {
            val files = File(temp, "files").apply { mkdirs() }
            val privateDir = File(temp, "private").apply { mkdirs() }
            val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            val secrets = TlsSecretStore(privateDir, AesGcmTlsWrappingKeyProvider { key })
            val artifacts = CaptureArtifactRepository(File(files, "captures"))
            val isolatedContext = object : ContextWrapper(context) {
                override fun getApplicationContext(): Context = this
                override fun getSharedPreferences(name: String, mode: Int) =
                    context.getSharedPreferences(preferencesName, mode)
            }
            val workspaces = AnalysisWorkspaceStore(isolatedContext)
            val lifecycle = CaptureArtifactLifecycle(files, privateDir, secrets) { _, _, fingerprints ->
                fingerprints.forEach(workspaces::clear)
            }
            val id = "synthetic-directory"
            val directory = artifacts.captureDirectory(id).apply { mkdirs() }
            val bytes = ByteArrayOutputStream().also { output ->
                RawPcapWriter(output).use { it.writeHeader(); it.writePacket(1234, byteArrayOf(1, 2, 3), 3) }
            }.toByteArray()
            val packet = File(directory, "packets.pcap").apply { writeBytes(bytes) }
            artifacts.commit(CaptureArtifactManifest(id, segments = listOf(CaptureSegmentRef("packets.pcap", 1, 1)), complete = true))
            val sibling = File(files, "captures/$id.pcap").apply { writeBytes(bytes) }
            val report = File(files, "captures/$id.pcap.report.json").apply { writeText("synthetic report") }
            val fingerprint = CaptureFingerprintCalculator().calculate(sibling)
            val workspace = AnalysisWorkspace(fingerprint, "synthetic sibling", bookmarks = setOf(1))
            workspaces.save(workspace)
            val parsed = KeyLogParser.parse(("CLIENT_RANDOM ${"ab".repeat(32)} ${"cd".repeat(48)}").byteInputStream()) as KeyLogParseResult.Success
            val ownedKey = secrets.importRecords(id, parsed)
            val siblingKey = secrets.importRecords(lifecycle.identityForFile(sibling), parsed)
            val ownedExport = File(lifecycle.exportDirectory(packet), "test.bin").apply { writeText("owned") }
            val siblingExport = File(lifecycle.exportDirectory(sibling), "test.bin").apply { writeText("sibling") }
            // An analysis/export lease must block both single and batch deletion.
            CaptureFileAccess.retain(packet).use {
                assertEquals(TlsAssetErrorCode.IN_USE,
                    assertThrows(TlsAssetException::class.java) { lifecycle.purgeFile(packet) }.code)
            }
            if (batch) {
                val capture = RecentCapture("synthetic", packet.length(), packet.path, 0, 1)
                val result = deleteCaptureHistory(listOf(capture, capture), { null }) {
                    lifecycle.purgeFile(File(it.localPath))
                }
                assertEquals(setOf(packet.path), result.deletedPaths)
                assertTrue(result.failures.isEmpty())
            } else lifecycle.purgeFile(packet)
            assertFalse(directory.exists())
            assertFalse(ownedExport.exists())
            assertNull(secrets.currentAsset(ownedKey.captureId))
            assertArrayEquals(bytes, sibling.readBytes())
            assertTrue(report.isFile && siblingExport.isFile)
            assertEquals(siblingKey, secrets.currentAsset(siblingKey.captureId))
            assertEquals(workspace, workspaces.load(fingerprint))
            assertTrue(lifecycle.cleanupEvents().single().completed)
        } finally {
            context.deleteSharedPreferences(preferencesName)
            temp.deleteRecursively()
        }
    }
}
