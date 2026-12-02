package com.example.layanalyzer.model

import java.util.Locale

/** History uses IEC units for logical file lengths, not filesystem allocation or reclaimable space. */
internal fun Long.formatStorageSize(): String {
    if (this < 0) return "Unknown size"
    if (this < 1024L) return "$this B"
    val units = arrayOf("KiB", "MiB", "GiB", "TiB", "PiB", "EiB")
    var value = toDouble() / 1024.0
    var index = 0
    while (value >= 1024.0 && index < units.lastIndex) {
        value /= 1024.0
        index++
    }
    return String.format(Locale.US, "%.1f %s", value, units[index])
}
