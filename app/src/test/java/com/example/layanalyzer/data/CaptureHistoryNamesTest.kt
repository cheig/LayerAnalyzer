package com.example.layanalyzer.data

import com.example.layanalyzer.model.CaptureArtifactManifest
import com.example.layanalyzer.model.RecentCapture
import java.io.File
import java.io.IOException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CaptureHistoryNamesTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun persistedNameOverridesRememberedTitleButDoesNotChangeCaptureBytesOrHistoryIdentity() = runBlocking {
        val root = temp.newFolder()
        val privateDir = temp.newFolder()
        val bytes = byteArrayOf(1, 2, 3)
        val packetFile = File(root, "import.pcapng").apply { writeBytes(bytes) }
        val original = RecentCapture("Original title", bytes.size.toLong(), packetFile.path, packetFile.lastModified() + 1, 9, true)
        val names = CaptureDisplayNames(root, privateDir)
        names.rename(packetFile, "  地铁 / LTE  ")
        assertThrows(IOException::class.java) { names.rename(packetFile, " ") }
        assertThrows(IOException::class.java) { names.rename(packetFile, "x".repeat(CAPTURE_NAME_LIMIT + 1)) }
        assertThrows(IOException::class.java) { names.rename(packetFile, "title\nwith newline") }
        val reopened = CaptureDisplayNames(root, privateDir)
        val rows = observeCaptureHistory(MutableStateFlow(listOf(original)), CaptureDisplayNames.revision,
            resolveDisplayName = { reopened.read(File(it.localPath)) }, loadStored = CaptureArtifactRepository(root)::history).first()
        assertEquals(listOf(original.copy(displayName = "地铁 / LTE")), rows)
        assertArrayEquals(bytes, packetFile.readBytes())
    }

    @Test fun manifestBackedNameExistsEvenWithoutAFlattenedAnalysisFileAndPreservesManifest() {
        val root = temp.newFolder()
        val privateDir = temp.newFolder()
        val artifacts = CaptureArtifactRepository(root)
        artifacts.commit(CaptureArtifactManifest("saved", complete = true))
        val file = artifacts.analysisFile("saved")
        val originalManifest = artifacts.manifestFile("saved").readBytes()
        val names = CaptureDisplayNames(root, privateDir)
        names.rename(file, "Field test")
        assertFalse(file.exists())
        assertEquals("Field test", CaptureDisplayNames(root, privateDir).read(file))
        assertArrayEquals(originalManifest, artifacts.manifestFile("saved").readBytes())
        assertThrows(IOException::class.java) { names.rename(File(root, "missing.pcap"), "Not saved") }
        val outside = File(temp.newFolder(), "outside.pcap").apply { writeText("outside") }
        assertThrows(IOException::class.java) { names.rename(outside, "Not owned") }
    }
}
