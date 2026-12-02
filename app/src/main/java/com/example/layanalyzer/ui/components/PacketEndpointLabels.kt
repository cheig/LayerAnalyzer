// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ui.components

import com.example.layanalyzer.model.PacketSummary

internal data class PacketEndpointLabels(val source: String, val destination: String)

internal val PACKET_PORT_PAIR_REGEX = Regex("""\b(\d+)\s*(?:→|->|>)\s*(\d+)\b""")

internal fun PacketSummary.endpointLabels(): PacketEndpointLabels? {
    val sourceAddress = source.trim()
    val destinationAddress = destination.trim()
    val nativeSourcePort = sourcePort?.takeIf { it in 0..65535 }
    val nativeDestinationPort = destinationPort?.takeIf { it in 0..65535 }
    // Keep the legacy Info fallback for known addresses, but never create an
    // endpoint from a bare numeric pair in a signaling summary.
    val needsSourceFallback = sourceAddress.isNotEmpty() && nativeSourcePort == null
    val needsDestinationFallback = destinationAddress.isNotEmpty() && nativeDestinationPort == null
    val fallback = if (needsSourceFallback || needsDestinationFallback) infoPortPair(info) else null
    val from = formatEndpoint(sourceAddress, if (needsSourceFallback) fallback?.first else nativeSourcePort)
    val to = formatEndpoint(destinationAddress, if (needsDestinationFallback) fallback?.second else nativeDestinationPort)
    return if (from.isEmpty() && to.isEmpty()) null else PacketEndpointLabels(from, to)
}

private fun infoPortPair(info: String): Pair<Int, Int>? {
    val match = PACKET_PORT_PAIR_REGEX.find(info) ?: return null
    val source = match.groupValues[1].toIntOrNull()?.takeIf { it in 0..65535 } ?: return null
    val destination = match.groupValues[2].toIntOrNull()?.takeIf { it in 0..65535 } ?: return null
    return source to destination
}

private fun formatEndpoint(address: String, port: Int?): String = when {
    port == null -> address
    ':' in address && !address.startsWith('[') -> "[$address]:$port"
    else -> "$address:$port"
}
