// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.model

import androidx.compose.runtime.Immutable

@Immutable
data class PacketSummary(
    val frameNumber: Long,
    val time: String,
    val source: String,
    val destination: String,
    val protocol: String,
    val length: Int,
    val sourcePort: Int? = null,
    val destinationPort: Int? = null,
    val info: String,
    val interfaceId: Int? = null,
    val interfaceName: String? = null,
    val ruleId: Int = -1,
    val displayNanos: Long = 0,
    val referenceNanos: Long = 0,
    val timeReference: Boolean = false,
    val columnText: String = ""
) {
    val interfaceLabel: String?
        get() = interfaceName?.takeIf { it.isNotBlank() }
}
