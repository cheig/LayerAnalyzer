package com.example.layanalyzer.model

/** Only enumerated metadata and non-negative counters can cross the manifest boundary. */
data class CellularManifestInfo(
    val profile: String,
    val subscribedCodes: List<Int>,
    val summaryExport: Boolean,
    /** Null when the helper did not deliver final counters (e.g. process death). */
    val counters: Map<String, Long>? = null
) {
    companion object {
        const val SCHEMA = 2
        const val CLOCK = "wall_start_plus_monotonic_receive"
        const val REPRESENTATION = "synthetic_udp_gsmtap_or_sip_summary"
        val COUNTERS = setOf("received", "rejectedVersionOrLength", "excludedByProfile", "imsUnclassified",
            "queueDropped", "writeFailed", "cancelledQueued", "emitted", "imsReceived", "privacySkipped",
            "storageSkipped", "persistedSip")
    }
}
