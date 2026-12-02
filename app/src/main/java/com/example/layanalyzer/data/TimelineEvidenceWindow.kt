package com.example.layanalyzer.data

import com.example.layanalyzer.model.UnifiedNetworkTimeline
import java.io.OutputStream
import org.json.JSONArray
import org.json.JSONObject

/** Closed window in the displayed time coordinates; no widening by uncertainty or frame number. */
internal data class TimelineWindow(val start: Double, val end: Double) {
    init { require(start.isFinite() && end.isFinite() && start <= end) }

    fun select(timeline: UnifiedNetworkTimeline, frameCount: Int, confirmedCommonClock: Boolean): UnifiedNetworkTimeline {
        val rows = timeline.events.filter { it.startTime <= end && it.endTime >= start }.map { event ->
            // A span's frame list need not have per-frame timestamps. Never guess which are inside.
            val contained = event.startTime >= start && event.endTime <= end
            event.copy(startTime = maxOf(event.startTime, start), endTime = minOf(event.endTime, end),
                sourceFrames = if (contained) event.sourceFrames.filter { it in 1L..frameCount.toLong() } else emptyList(),
                details = mapOf("clipped" to !contained, "aggregate" to (event.details["aggregate"] == true)))
        }
        val sources = rows.mapTo(mutableSetOf()) { it.source }
        val clocks = timeline.clocks.filter { it.source in sources }.map {
            if (confirmedCommonClock) it.copy(alignmentReference = "user_confirmed_capture_clock") else it
        }
        return timeline.copy(events = rows, clocks = clocks, startTime = start, endTime = end,
            temporalCorrelations = UnifiedNetworkTimelineBuilder.temporalCorrelations(rows, clocks))
    }
}

/** Metadata allowlist: never serialize event details, addresses, packet text, workspace notes or a pcap. */
internal fun writeTimelineEvidence(out: OutputStream, selected: UnifiedNetworkTimeline, fingerprint: String) {
    require(selected.events.isNotEmpty() && fingerprint.matches(Regex("[0-9a-fA-F]{64}")))
    val events = JSONArray()
    val frames = sortedSetOf<Long>()
    for (event in selected.events) {
        frames.addAll(event.sourceFrames)
        events.put(JSONObject().put("id", event.id).put("track", event.track.wireName)
            .put("source", event.source).put("startTime", event.startTime).put("endTime", event.endTime)
            .put("clipped", event.details["clipped"]).put("aggregate", event.details["aggregate"])
            .put("uncertaintyMillis", event.timeUncertaintyMillis.takeIf { it > 0 } ?: JSONObject.NULL)
            .put("sourceFrames", JSONArray(event.sourceFrames)))
    }
    val clocks = selected.clocks.map { JSONObject().put("source", it.source).put("sourceClock", it.sourceClock)
        .put("offsetMillis", it.manualOffsetMillis).put("alignmentReference", it.alignmentReference ?: JSONObject.NULL) }
    val report = JSONObject().put("schemaVersion", 1).put("exportMode", "MetadataOnly")
        .put("scope", "timeline_window").put("inputSha256", fingerprint).put("payloadIncluded", false)
        .put("startTime", selected.startTime).put("endTime", selected.endTime).put("clocks", JSONArray(clocks))
        .put("events", events).put("limitations", JSONArray(selected.limitations))
        .put("temporalCandidates", JSONArray(selected.temporalCorrelations.map {
            JSONObject().put("from", it.fromEventId).put("to", it.toEventId).put("causal", false)
        }))
    EvidencePackageWriter().write(out, report.toString(),
        "# Timeline evidence\n\n${selected.startTime} – ${selected.endTime} s; ${events.length()} events, ${frames.size} referenced frames.\nTime proximity is not causation.\n",
        JSONArray(frames.map { JSONObject().put("frameNumber", it) }).toString())
}
