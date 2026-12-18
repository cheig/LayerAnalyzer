package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.CellularUpperPdu
import com.example.layanalyzer.model.ConversationStat
import com.example.layanalyzer.model.FlowEvent
import com.example.layanalyzer.model.FlowGraph
import com.example.layanalyzer.model.FlowGraphState
import com.example.layanalyzer.model.FlowMode
import com.example.layanalyzer.model.FlowRequest
import com.example.layanalyzer.ui.components.FlowGraphScreen
import com.example.layanalyzer.ui.components.exportSummary
import com.example.layanalyzer.ui.components.flowSelection
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.io.File
import java.nio.ByteBuffer
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class FlowGraphTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Before fun engine() { NativeTestSupport.awaitApplicationEngine() }

    private fun trace(
        packets: List<ByteArray>,
        type: RawPcapWriter.LinkType = RawPcapWriter.LinkType.Raw,
        block: (Long) -> Unit
    ) {
        val directory = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val file = File.createTempFile("flow-", ".pcap", directory)
        try {
            RawPcapWriter(file.outputStream().buffered()).use { writer ->
                writer.writeHeader(type)
                packets.forEachIndexed { index, bytes ->
                    writer.writePacketMicros(1_700_000_000_000_000L + index * 12_500L, bytes, bytes.size)
                }
            }
            val handle = NativeEngine.openFile(file.absolutePath, null)
            assertTrue(handle > 0)
            try { block(handle) } finally { NativeEngine.closeFile(handle) }
        } finally { file.delete() }
    }

    @Test fun filteredScopeIsIndependentOfSelectionsAndLimits() {
        val first = authoredReferenceTcpFrame(0).apply { this[33] = 2 }
        val second = authoredReferenceTcpFrame(0).apply { this[33] = 4 }
        val other = authoredReferenceTcpFrame(0).apply { this[19] = 3 }
        trace(listOf(first, second, other)) { handle ->
            val result = JSONObject(NativeEngine.buildFlowGraph(handle, "tcp", 2, 3))
            assertTrue(result.toString(), result.getBoolean("nodesMerged"))
            assertEquals(2, result.getJSONArray("nodes").length())
            assertFalse(result.getBoolean("eventsTruncated"))
            val events = result.getJSONArray("events")
            assertEquals("SYN", events.getJSONObject(0).getString("summary"))
            assertEquals("error", events.getJSONObject(1).getString("severity"))
            val limited = JSONObject(NativeEngine.buildFlowGraph(handle, "all", maxEvents = 1))
            assertTrue(limited.getBoolean("eventsTruncated"))
            assertEquals(1, limited.getJSONArray("events").length())
            val filter = "frame.number == 3"
            assertTrue(JSONObject(NativeEngine.applyDisplayFilter(handle, filter)).getBoolean("success"))
            val pair = ConversationStat("TCP", "192.0.2.1", "198.51.100.2", 40000, 49000, 2, 80, 0.0, 0.1, 2, 0)
            for (selection in listOf("tcp.stream == 0", pair.flowSelection())) {
                val selected = JSONObject(NativeEngine.buildFlowGraph(handle, "tcp", selection = selection))
                assertEquals(selected.toString(), 2, selected.getJSONArray("events").length())
            }
            val visible = JSONObject(NativeEngine.buildFlowGraph(handle, "all")).getJSONArray("events")
            assertEquals(1, visible.length())
            assertEquals(3, visible.getJSONObject(0).getInt("frameNumber"))
            assertEquals(0.025, visible.getJSONObject(0).getDouble("relTimeSec"), 0.000001)
            val id = NativeEngine.registerFlowGraph(handle, filter)
            assertTrue(id > 0)
            try {
                NativeEngine.cancelFlowGraph(handle, id)
                assertTrue(JSONObject(NativeEngine.buildFlowGraph(handle, "all", id = id)).getBoolean("cancelled"))
            } finally { NativeEngine.finishFlowGraph(handle, id) }
        }
    }

    @Test fun dnsPairsAndLatency() {
        fun packet(response: Boolean): ByteArray {
            val data = ByteBuffer.allocate(47)
            data.put(0x45).put(0).putShort(47).putInt(0).put(64).put(17).putShort(0)
            val client = 0xc0000201.toInt()
            val server = 0xc6336402.toInt()
            data.putInt(if (response) server else client).putInt(if (response) client else server)
            data.putShort(if (response) 53 else 12345).putShort(if (response) 12345 else 53)
            data.putShort(27).putShort(0).putShort(42).putShort(if (response) 0x8180.toShort() else 0x0100)
            data.putShort(1).putInt(0).putShort(0).put(1).put(97).put(0).putShort(1).putShort(1)
            return data.array()
        }
        trace(listOf(packet(false), packet(true))) { handle ->
            val events = JSONObject(NativeEngine.buildFlowGraph(handle, "dns")).getJSONArray("events")
            assertEquals(events.toString(), 2, events.length())
            assertEquals(2, events.getJSONObject(0).getInt("peerFrame"))
            assertEquals(1, events.getJSONObject(1).getInt("peerFrame"))
            assertEquals(12.5, events.getJSONObject(1).getDouble("latencyMs"), 0.001)
        }
    }

    @Test fun cellularDirectionAndProtocol() {
        val message = CellularUpperPdu.Result.Pdu(
            "nr-rrc.bcch.bch", byteArrayOf(0, 0, 0), CellularUpperPdu.Direction.Downlink
        )
        trace(listOf(checkNotNull(CellularUpperPdu.frame(message))), RawPcapWriter.LinkType.WiresharkUpperPdu) { handle ->
            val graph = JSONObject(NativeEngine.buildFlowGraph(handle, "cellular"))
            assertEquals(graph.toString(), "RAN", graph.getJSONArray("nodes").getString(0))
            assertEquals("UE", graph.getJSONArray("nodes").getString(1))
            assertEquals("NR RRC", graph.getJSONArray("events").getJSONObject(0).getString("protocol"))
        }
    }

    @Test fun httpAndMultiplexedHeadersPairByStream() {
        fun tcp(payload: ByteArray, response: Boolean = false, clientPort: Short = 40000.toShort()): ByteArray {
            val bytes = authoredReferenceTcpFrame(payload.size)
            val header = ByteBuffer.wrap(bytes)
            header.putShort(20, clientPort).putShort(22, 80)
            if (response) {
                header.putInt(12, 0xc6336402.toInt()).putInt(16, 0xc0000201.toInt())
                header.putShort(20, 80).putShort(22, clientPort).putInt(24, 5001).putInt(28, 1001)
            }
            payload.copyInto(bytes, 40)
            return bytes
        }
        val request = tcp("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".toByteArray())
        val response = tcp("HTTP/1.1 204 No Content\r\n\r\n".toByteArray(), true)
        trace(listOf(request, response)) { handle ->
            val events = JSONObject(NativeEngine.buildFlowGraph(handle, "web")).getJSONArray("events")
            assertEquals(events.toString(), 2, events.length())
            assertEquals(2, events.getJSONObject(0).getInt("peerFrame"))
            assertEquals(1, events.getJSONObject(1).getInt("peerFrame"))
        }
        val preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray()
        val settings = byteArrayOf(0, 0, 0, 4, 0, 0, 0, 0, 0)
        fun headers(stream: Byte, vararg values: Byte) =
            byteArrayOf(0, 0, values.size.toByte(), 1, 5, 0, 0, 0, stream) + values
        val requests = preface + settings + headers(1, -126, -122, -124) + headers(3, -126, -122, -124)
        val responses = settings + headers(3, -120) + headers(1, -115)
        trace(listOf(tcp(requests, clientPort = 80), tcp(responses, true, clientPort = 80))) { handle ->
            val graph = JSONObject(NativeEngine.buildFlowGraph(handle, "web"))
            val events = graph.getJSONArray("events")
            if (events.length() != 4) {
                val details = NativeEngine.getPacketDetails(handle, 0)
                val fields = Regex("http2[.a-zA-Z0-9_-]*").findAll(details).map { it.value }.distinct().toList()
                fail("$events $fields " + NativeEngine.buildFlowGraph(handle, "all"))
            }
            assertTrue(events.getJSONObject(0).getString("summary").endsWith("[1]"))
            assertTrue(events.getJSONObject(2).getString("summary").endsWith("[3]"))
            assertEquals(2, events.getJSONObject(0).getInt("peerFrame"))
            assertEquals(2, events.getJSONObject(1).getInt("peerFrame"))
            assertEquals(1, events.getJSONObject(2).getInt("peerFrame"))
        }
    }

    @Test fun handshakeStage() {
        TlsPassiveFixture("tls13-h1").use { fixture ->
            val handle = NativeEngine.openFile(fixture.file("pcap").absolutePath, null)
            assertTrue(handle > 0)
            try {
                val graph = JSONObject(NativeEngine.buildFlowGraph(handle, "web"))
                val events = graph.getJSONArray("events")
                assertTrue(events.toString(), events.getJSONObject(0).getString("summary").contains("Client Hello"))
            } finally { NativeEngine.closeFile(handle) }
        }
    }

    @Test fun largeGraphStartsInListAndNavigatesFromBothModes() {
        val graph = FlowGraph(
            listOf("192.0.2.1", "198.51.100.2", "..."),
            List(201) { FlowEvent(it + 1L, it * 0.01, 0, 1, "DNS", "example.test", "none", null, null) },
            nodesMerged = true, eventsTruncated = true
        )
        val exported = graph.exportSummary(FlowMode.Dns)
        assertFalse(exported.contains("192.0.2.1"))
        assertFalse(exported.contains("example.test"))
        assertTrue(exported.contains("truncated"))
        var frame = 0L
        compose.setContent {
            LayerAnalyzerTheme {
                FlowGraphScreen(FlowGraphState(FlowRequest(FlowMode.Dns), graph), {}, { frame = it }, {})
            }
        }
        fun label(id: Int) = compose.onNodeWithText(compose.activity.getString(id))
        label(R.string.flow_merged).assertIsDisplayed()
        val direction = "192.0.2.1 → 198.51.100.2 | DNS · example.test"
        compose.onNodeWithText("0.000000s | $direction | #1").performClick()
        compose.runOnIdle { assertEquals(1L, frame) }
        label(R.string.voip_detail_flow_diagram).performClick()
        label(R.string.flow_time).performScrollTo().performClick()
        compose.onNodeWithContentDescription("0.010000s | $direction | #2").performClick()
        compose.runOnIdle { assertEquals(2L, frame) }
    }
}
