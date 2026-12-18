// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.core

/**
 * DTO returned from JNI for packet list summaries.
 */
data class PacketSummary(
    val num: Int,
    val time: Double,
    val source: String,
    val destination: String,
    val protocol: String,
    val length: Int,
    val sourcePort: Int,
    val destinationPort: Int,
    val info: String,
    /** Zero-based PCAPNG interface ID, or -1 when the source has no interface ID. */
    val interfaceId: Int = -1,
    /** Source interface name from the PCAPNG Interface Description Block, if present. */
    val interfaceName: String = "",
    val ruleId: Int = -1,
    val displayNanos: Long = 0,
    val referenceNanos: Long = 0,
    val timeReference: Boolean = false,
    val columnText: String = ""
)
