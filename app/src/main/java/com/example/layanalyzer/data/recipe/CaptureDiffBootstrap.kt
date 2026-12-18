// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.data.recipe

internal object CaptureDiffBootstrap {
    const val HOST_AB_DIFF_HEADER = "host-provided capture ab-diff baseline:"

    private val ipv4Regex = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""")
    private val ipv6Regex = Regex("""\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b""")
    private val domainRegex = Regex("""\b[a-zA-Z0-9-]{2,}(?:\.[a-zA-Z0-9-]{2,})+\b""")
    private val secretKeywordRegex = Regex(
        """(?i)(CLIENT_RANDOM|SERVER_HANDSHAKE_TRAFFIC_SECRET|CLIENT_HANDSHAKE_TRAFFIC_SECRET|EXPORTER_SECRET|-----BEGIN|PRIVATE KEY)"""
    )

    fun build(
        recipeTitle: String,
        sideA: DiffRecipeReport,
        sideB: DiffRecipeReport
    ): String {
        require(sideA.recipeId == sideB.recipeId) {
            "Side A and Side B must use the same recipe."
        }
        return buildString {
            appendLine(HOST_AB_DIFF_HEADER)
            appendLine(
                "This baseline was computed sequentially under the single-session epan contract " +
                    "(Side A extracted offline to disk before Side B). It contains sanitized metrics only " +
                    "with no IP addresses, hostnames, secrets, or packet payloads."
            )
            appendLine(
                "Guidance: First compare the baseline metrics and deltas (B - A) below, then verify " +
                    "root causes on the currently open capture (typically Side B, or whichever capture is open) " +
                    "using get_capture_overview, get_statistics, get_expert_info, validate_display_filter, " +
                    "query_packet_summaries, and get_packet_fields. Do not state any root-cause conclusion " +
                    "without current-run tool evidence."
            )
            appendLine("recipeId=${sanitizeField(sideB.recipeId)} title=${sanitizeField(recipeTitle)}")
            appendLine("sideA: sha256=${sideA.fingerprint.take(12)} physicalFrames=${sideA.frameCount}")
            appendLine("sideB: sha256=${sideB.fingerprint.take(12)} physicalFrames=${sideB.frameCount}")
            appendLine("metrics:")
            val metricIds = (sideA.readings.keys + sideB.readings.keys).distinct()
            metricIds.forEach { metricId ->
                val a = sideA.readings[metricId]
                val b = sideB.readings[metricId]
                val unit = (b?.unit ?: a?.unit).orEmpty()
                val delta = diffValue(a, b)
                val deltaText = delta?.let { d ->
                    val prefix = if (d > 0) "+" else ""
                    "$prefix${formatMetricNumber(d, unit)}"
                } ?: "not_comparable"
                append("- ${sanitizeField(metricId)}")
                if (unit.isNotBlank()) append(" ($unit)")
                append(": A=${formatReading(a)}, B=${formatReading(b)}, delta(B-A)=$deltaText")
                if (a != null && a.frames.isNotEmpty()) {
                    append(", framesA=${a.frames.joinToString(prefix = "[", postfix = "]")}")
                }
                if (b != null && b.frames.isNotEmpty()) {
                    append(", framesB=${b.frames.joinToString(prefix = "[", postfix = "]")}")
                }
                val distA = formatDistribution(a?.distribution.orEmpty())
                val distB = formatDistribution(b?.distribution.orEmpty())
                if (distA.isNotEmpty()) append(", distA={$distA}")
                if (distB.isNotEmpty()) append(", distB={$distB}")
                appendLine()
            }
            if (sideA.summaryLines.isNotEmpty() || sideB.summaryLines.isNotEmpty()) {
                appendLine("sanitizedDistributions:")
                sideA.summaryLines.forEach { line ->
                    val formatted = formatDistribution(line.distribution)
                    if (formatted.isNotEmpty()) {
                        appendLine("- sideA.${sanitizeField(line.key)}: {$formatted}")
                    }
                }
                sideB.summaryLines.forEach { line ->
                    val formatted = formatDistribution(line.distribution)
                    if (formatted.isNotEmpty()) {
                        appendLine("- sideB.${sanitizeField(line.key)}: {$formatted}")
                    }
                }
            }
        }.trimEnd()
    }

    private fun formatReading(reading: DiffMetricReading?): String {
        if (reading == null) return "unavailable"
        return if (reading.value != null) {
            formatMetricNumber(reading.value, reading.unit)
        } else {
            reading.reason?.name ?: "unavailable"
        }
    }

    private fun formatDistribution(dist: Map<String, Int>): String =
        dist.entries.joinToString(", ") { (k, v) -> "${sanitizeField(k)}=$v" }

    private fun sanitizeField(raw: String): String {
        var text = raw.replace('\r', ' ').replace('\n', ' ').trim()
        text = ipv4Regex.replace(text, "[redacted-ip]")
        text = ipv6Regex.replace(text, "[redacted-ip]")
        text = domainRegex.replace(text, "[redacted-host]")
        text = secretKeywordRegex.replace(text, "[redacted-secret]")
        return text
    }
}
