package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.example.layanalyzer.model.PacketSummary
import com.example.layanalyzer.ui.components.CompactPacketRow
import com.example.layanalyzer.ui.components.PacketSummaryBand
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class PacketEndpointsUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private val signaling = PacketSummary(
        frameNumber = 1, time = "0.000", source = "", destination = "",
        protocol = "LTE RRC", length = 42, info = "Paging (1 PagingRecord)"
    )
    private val ipv4 = PacketSummary(
        frameNumber = 2, time = "0.125", source = "192.0.2.1", destination = "192.0.2.2",
        protocol = "TCP", length = 60, sourcePort = 12345, destinationPort = 443, info = "Synthetic TCP"
    )
    private val ipv6 = ipv4.copy(
        frameNumber = 3, source = "2001:db8::1", destination = "2001:db8::2",
        protocol = "UDP", sourcePort = 12345, destinationPort = 53, info = "Synthetic IPv6"
    )

    @Test fun emptyEndpointsDoNotRenderAnArrowOrReserveAListLine() {
        showPackets(signaling, ipv4)
        val row = rowTag(signaling)
        assertTextIn(row, signaling.info)
        assertNoArrowIn(row)
        assertTrue(
            "The endpoint-free packet row should take less vertical space",
            rowHeight(signaling) < rowHeight(ipv4)
        )
        compose.onNodeWithText(signaling.info).performClick()
        assertTextIn("summary", signaling.protocol)
        assertTextIn("summary", signaling.info)
        assertNoArrowIn("summary")
        CellularUiScreenshots.capture("u07-empty-endpoints")
    }

    @Test fun ipv4AndIpv6PortsStillAppearInTheListAndDetail() {
        showPackets(ipv4, ipv6)
        listOf(
            Triple(ipv4, "192.0.2.1:12345", "192.0.2.2:443"),
            Triple(ipv6, "[2001:db8::1]:12345", "[2001:db8::2]:53")
        ).forEach { (packet, source, destination) ->
            assertTextIn(rowTag(packet), source)
            assertTextIn(rowTag(packet), " -> ")
            assertTextIn(rowTag(packet), destination)
            compose.onNode(hasText(packet.info) and hasAnyAncestor(hasTestTag(rowTag(packet)))).performClick()
            assertTextIn("summary", "$source  ->  $destination")
        }
        CellularUiScreenshots.capture("u07-network-endpoints")
    }

    private fun showPackets(vararg packets: PacketSummary) {
        compose.setContent {
            LayerAnalyzerTheme {
                Surface(Modifier.fillMaxSize()) {
                    var selected by remember { mutableStateOf<PacketSummary?>(null) }
                    Column {
                        packets.forEach { packet ->
                            Box(Modifier.testTag(rowTag(packet))) {
                                CompactPacketRow(packet, isSelected = selected == packet) { selected = packet }
                            }
                        }
                        selected?.let {
                            Box(Modifier.testTag("summary")) { PacketSummaryBand(it, severity = "none") }
                        }
                    }
                }
            }
        }
    }

    private fun rowTag(packet: PacketSummary) = "row-${packet.frameNumber}"

    private fun rowHeight(packet: PacketSummary) =
        compose.onNodeWithTag(rowTag(packet)).getUnclippedBoundsInRoot().run { bottom - top }

    private fun assertTextIn(tag: String, text: String) {
        compose.onNode(hasText(text) and hasAnyAncestor(hasTestTag(tag)), useUnmergedTree = true).assertIsDisplayed()
    }

    private fun assertNoArrowIn(tag: String) {
        compose.onNode(hasText("->", substring = true) and hasAnyAncestor(hasTestTag(tag)), useUnmergedTree = true)
            .assertDoesNotExist()
    }
}
