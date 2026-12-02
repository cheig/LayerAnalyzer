package com.example.layanalyzer.capture.cellular

import java.io.File
import org.junit.Assert.*
import org.junit.Assume.assumeNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder

class SipSummaryTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun pcapContainsOnlyFixedTemplateAndWhitelistedValue() {
        val methods = listOf("INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK", "UPDATE",
            "SUBSCRIBE", "NOTIFY", "INFO", "MESSAGE", "REFER", "PUBLISH")
        for (v in (1..methods.size) + (100..699)) {
            val frame = SipSummary.fromWire(v).encode()
            val line = if (v < 100) "${methods[v - 1]} sip:summary.invalid SIP/2.0" else "SIP/2.0 $v Summary"
            // Exact equality is stronger than searching for individual secrets.
            val expected = "$line\r\nX-LayerAnalyzer-Representation: summary\r\nContent-Length: 0\r\n\r\n"
            assertTrue(String(frame, 28, frame.size - 28, Charsets.US_ASCII) == expected)
        }
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopDecodesFiveIndependentEventsWithValidChecksums() {
        val tshark = System.getenv("CELLULAR_TSHARK")
        assumeNotNull(tshark)
        val repo = com.example.layanalyzer.data.CaptureArtifactRepository(temp.root)
        val id = CellularArtifactOutput(repo, CellularProfile.Ims, true, 1000L, 0L, segmentLimit = 180).use { capture ->
            capture.subscribed(Capability(2, 0, 1001))
            listOf(1, 180, 200, 2, 3).forEachIndexed { i, v -> capture.append(i.toLong(), SipSummary.fromWire(v)) }
            val counts = CellularCounters(5, 0, 0, 0, 0, 0, 0, 5, 5)
            assertEquals(5L, capture.finish(CellularSessionResult(ProbeState.Stopped, null, counts, false), false))
            capture.id
        }
        val file = (repo.openForAnalysis(id) as com.example.layanalyzer.data.CaptureAnalysisSource.Merged).analysisFile
        val process = ProcessBuilder(tshark, "-n", "-r", file.path, "-o", "ip.check_checksum:TRUE",
            "-o", "udp.check_checksum:TRUE", "-Y", "sip && !_ws.malformed && udp.port == 5060 && " +
            "ip.checksum.status == 1 && udp.checksum.status == 1", "-T", "fields", "-e", "sip.Method",
            "-e", "sip.Status-Code").start()
        val events = process.inputStream.bufferedReader().readLines().map(String::trim)
        assertEquals(0, process.waitFor())
        assertEquals(listOf("INVITE", "180", "200", "ACK", "BYE"), events)
    }
}
