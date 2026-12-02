package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.*
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.CellularUpperPdu
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.ui.components.CompactPacketRow
import com.example.layanalyzer.ui.components.ProtocolTreeView
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.io.File
import java.io.FileInputStream
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ExternalResource

/** Production packet rows and protocol tree fed by the actual JNI/repository projection. */
class CellularProtocolSummaryUiTest {
    @get:Rule(order = 0) val foreground = object : ExternalResource() {
        override fun before() {
            val runner = InstrumentationRegistry.getInstrumentation()
            runner.uiAutomation.executeShellCommand("am start -W -n ${runner.targetContext.packageName}/androidx.activity.ComponentActivity").use {
                val output = FileInputStream(it.fileDescriptor).bufferedReader().readText()
                check("Error:" !in output && "Exception" !in output) { output }
            }
        }
    }
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun nativeLteNrAndUnknownRowsAgreeWithProtocolTrees() {
        NativeTestSupport.awaitApplicationEngine()
        val repository = PacketRepository()
        val file = File.createTempFile("f05-ui-", ".pcap", compose.activity.cacheDir)
        try {
            RawPcapWriter(file.outputStream()).use { writer ->
                writer.writeHeader(RawPcapWriter.LinkType.WiresharkUpperPdu)
                listOf(
                    "lte-rrc.pcch" to byteArrayOf(0),
                    "nr-rrc.bcch.bch" to byteArrayOf(0, 0, 0),
                    "data" to "Paging LTE NR".toByteArray()
                ).forEach { (dissector, pdu) ->
                    val frame = requireNotNull(CellularUpperPdu.frame(CellularUpperPdu.Result.Pdu(dissector, pdu)))
                    writer.writePacket(0, frame, frame.size)
                }
            }
            repository.openFile(file.path).getOrThrow()
            val summaries = repository.getPacketSummaries(0, 3)
            val trees = summaries.map { requireNotNull(repository.getPacketDetails(it.frameNumber)) }
            compose.setContent {
                LayerAnalyzerTheme {
                    Surface(Modifier.fillMaxSize()) {
                        var selected by remember { mutableIntStateOf(0) }
                        Column {
                            Text("F05 · 合成协议摘要", Modifier.padding(16.dp), style = MaterialTheme.typography.titleMedium)
                            summaries.forEachIndexed { index, summary ->
                                CompactPacketRow(packet = summary, isSelected = selected == index) { selected = index }
                            }
                            ProtocolTreeView(root = trees[selected], modifier = Modifier.weight(1f),
                                selectedNode = null, onFieldSelected = {}, onApplyFieldAsFilter = {})
                        }
                    }
                }
            }
            compose.onNodeWithText("LTE RRC").assertIsDisplayed()
            compose.onNodeWithText("NR RRC").assertIsDisplayed()
            compose.onNodeWithText("Unknown").assertIsDisplayed()
            compose.onNodeWithText("LTE Radio Resource Control (RRC) protocol", substring = true).assertIsDisplayed()
            CellularUiScreenshots.capture("54-f05-lte-summary")
            compose.onNodeWithText("NR RRC").performClick()
            // Wireshark may repeat the protocol name in a nested channel node.
            compose.onAllNodesWithText("NR Radio Resource Control (RRC) protocol", substring = true)
                .onFirst().assertIsDisplayed()
            CellularUiScreenshots.capture("54-f05-nr-summary")
        } finally {
            repository.closeFile()
            check(file.delete())
        }
    }
}
