// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ui.components

import com.example.layanalyzer.model.PacketSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PacketEndpointLabelsTest {
    private val packet = PacketSummary(
        frameNumber = 1, time = "0.000", source = "", destination = "",
        protocol = "LTE RRC", length = 42, info = "Paging (1 PagingRecord)"
    )

    @Test fun noLineForAbsentOrBlankEndpoints() {
        assertNull(packet.endpointLabels())
        assertNull(packet.copy(source = " \t", destination = "\n").endpointLabels())
    }

    @Test fun infoIsNotAnEndpointWithoutAnAddress() {
        assertNull(packet.copy(info = "Channel 4 -> 7").endpointLabels())
        assertEquals(PacketEndpointLabels("", "192.0.2.2:53"),
            packet.copy(destination = "192.0.2.2", info = "12345 → 53 Len=0").endpointLabels())
    }

    @Test fun preservesAddressesWithoutPortsOnEitherSide() {
        assertEquals(PacketEndpointLabels("192.0.2.1", "2001:db8::2"),
            packet.copy(source = "192.0.2.1", destination = "2001:db8::2").endpointLabels())
        assertEquals(PacketEndpointLabels("192.0.2.1", ""),
            packet.copy(source = "192.0.2.1").endpointLabels())
    }

    @Test fun formatsIpv4AndBracketsIpv6OnlyOnce() {
        val ip = packet.copy(source = "192.0.2.1", destination = "2001:db8::2", sourcePort = 40000, destinationPort = 443)
        val expected = PacketEndpointLabels("192.0.2.1:40000", "[2001:db8::2]:443")
        assertEquals(expected, ip.endpointLabels())
        assertEquals(expected, ip.copy(destination = "[2001:db8::2]").endpointLabels())
    }

    @Test fun keepsStructuredPortsAheadOfLegacyInfoForEachSide() {
        val ip = packet.copy(source = "192.0.2.1", destination = "192.0.2.2", info = "12345 → 53 Len=0")
        assertEquals(PacketEndpointLabels("192.0.2.1:12345", "192.0.2.2:53"), ip.endpointLabels())
        assertEquals(PacketEndpointLabels("192.0.2.1:40000", "192.0.2.2:53"), ip.copy(sourcePort = 40000).endpointLabels())
        assertEquals(PacketEndpointLabels("192.0.2.1:40000", "192.0.2.2:443"),
            ip.copy(sourcePort = 40000, destinationPort = 443).endpointLabels())
    }

    @Test fun preservesARealPortWithoutInventingAnAddress() {
        assertEquals(PacketEndpointLabels("", ":0"), packet.copy(destinationPort = 0).endpointLabels())
        assertNull(packet.copy(sourcePort = -1, destinationPort = 65536).endpointLabels())
        assertEquals(PacketEndpointLabels("192.0.2.1", "192.0.2.2"),
            packet.copy(source = "192.0.2.1", destination = "192.0.2.2", info = "65536 -> 53").endpointLabels())
    }
}
