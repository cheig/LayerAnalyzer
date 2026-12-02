package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.capture.tls.AndroidTlsWrappingKeyProvider
import com.example.layanalyzer.capture.tls.TlsSecretStore
import com.example.layanalyzer.data.*
import java.io.File
import java.nio.file.Files
import org.junit.Assert.*
import org.junit.Test

/** Offline regression for both standard and rollback APKs. Never starts a service or calls su. */
class CellularOfflineExportTest {
    @Test fun mixedExportRemainsDecodableAfterSourceDeletion() {
        NativeTestSupport.awaitApplicationEngine()
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val root = Files.createTempDirectory(cache.toPath(), "cell-export-").toFile()
        val packets = PacketRepository()
        try {
            val files = File(root, "files").apply { check(mkdir()) }
            val noBackup = File(root, "noBackup").apply { check(mkdir()) }
            val artifacts = CaptureArtifactRepository(File(files, "captures"))
            val lifecycle = CaptureArtifactLifecycle(files, noBackup,
                TlsSecretStore(noBackup, AndroidTlsWrappingKeyProvider()))
            val pdu = ByteArray(15).apply { this[0] = 0x40; this[1] = 0x40 } // synthetic SIB1
            val available = CellularItem.available(vendorAcceptance = true, imsEnabled = true) // fake capabilities only
            val selection = requireNotNull(CellularSelection.resolve(listOf("lte_rrc_dl_broadcast", "ims_sip_call_event"), available))
            val wire = CellularTestWire()
            val fake = FakeCellularTransport()
            val token = CellularRunToken()
            fake.emit(wire.ready())
            fake.onStart = { profile ->
                assertEquals(3, profile.mask)
                fake.emit(wire.cap(profile.mask, 1001, 1001) + wire.rrc(pdu))
            }
            fake.onStop = {
                fake.emit(wire.sip(1) + wire.sip(200) + wire.counts(received = 3, emitted = 3, imsReceived = 2) + wire.end())
                fake.alive = false
            }
            val output = CellularArtifactOutput(artifacts, selection.profile, true, 1000, 0, segmentLimit = 160)
            val sessionResult = CellularSession(fake, selection, token, now = { 0L }, pause = { error("Missing fake response") },
                progress = { if (it == ProbeState.Received) token.stopping = true }).run(output)
            assertEquals(ProbeState.Stopped, sessionResult.state)
            assertEquals(3L, sessionResult.persisted)
            assertEquals(2L, sessionResult.persistedSip)
            val history = artifacts.cellularHistory().single()
            val info = requireNotNull(history.cellular)
            assertEquals(mapOf(CellularItem.LteBroadcast to 1L, CellularItem.ImsCallEvent to 2L), info.savedBySelectedItem)
            assertEquals(3, info.segments.size)
            val id = requireNotNull(artifacts.captureIdForAnalysisFile(File(history.localPath)))
            assertEquals(output.id, id)
            val merged = artifacts.openForAnalysis(id) as CaptureAnalysisSource.Merged
            val manifest = (artifacts.read(id) as CaptureArtifactState.Present).manifest
            assertEquals(listOf(1L, 1L, 1L), manifest.segments.map { it.frameCount })
            assertEquals(3, packets.openFile(merged.analysisFile.path).getOrThrow().frameCount)
            val ownedCopy = File(lifecycle.exportDirectory(merged.analysisFile), "mixed.pcap")
            packets.exportFilteredCapture(ownedCopy)
            packets.closeFile()
            // Model the user's separate copy, not the system picker interaction itself.
            val standalone = ownedCopy.copyTo(File(root, "standalone.pcap"))
            lifecycle.purge(id)
            assertFalse(ownedCopy.exists())
            assertFalse(artifacts.captureDirectory(id).exists())
            assertFalse(merged.analysisFile.exists())
            assertTrue(artifacts.cellularHistory().isEmpty())

            assertEquals(3, packets.openFile(standalone.path).getOrThrow().frameCount)
            val rrc = packets.getPacketBytes(1)
            assertArrayEquals(pdu, rrc.copyOfRange(44, rrc.size))
            // Compare the entire SIP payload to an independent oracle, not the encoder output.
            for ((index, line) in listOf("INVITE sip:summary.invalid SIP/2.0", "SIP/2.0 200 Summary").withIndex()) {
                val frame = packets.getPacketBytes(2L + index)
                assertEquals("$line\r\nX-LayerAnalyzer-Representation: summary\r\nContent-Length: 0\r\n\r\n",
                    frame.toString(Charsets.US_ASCII).substring(28))
            }
            for (filter in listOf("gsmtap.type == 0x0d && lte-rrc.systemInformationBlockType1_element",
                "sip.Method == \"INVITE\"", "sip.Status-Code == 200")) {
                val result = packets.applyDisplayFilter("($filter) && !_ws.malformed")
                assertTrue(result.error, result.success)
                assertEquals(filter, 1, result.filteredCount)
            }
        } finally {
            packets.closeFile()
            root.deleteRecursively()
        }
    }
}
