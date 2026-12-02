package com.example.layanalyzer.data

import com.example.layanalyzer.model.*
import java.io.ByteArrayOutputStream
import java.util.zip.ZipInputStream
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class TimelineEvidenceWindowTest {
    private fun row(n: Long, time: Double, end: Double = time, track: UnifiedTimelineTrack = UnifiedTimelineTrack.Sip) =
        UnifiedTimelineEvent("event-$n", track, "private SIP status", time, end, "capture.${track.wireName}", listOf(n),
            details = mapOf("callId" to "SECRET"))
    private val timeline = UnifiedNetworkTimeline(events = listOf(row(1, 10.0), row(2, 11.0, 16.0),
        row(3, 12.0), row(4, 12.1, track = UnifiedTimelineTrack.Core), row(5, 14.0), row(6, 15.0)),
        clocks = listOf(UnifiedTimelineClock("capture.sip"), UnifiedTimelineClock("capture.core")))

    @Test fun closedWindowClipsSpansButNeverGuessesFrames() {
        val view = TimelineWindow(12.0, 14.0).select(timeline, 5, false)
        assertEquals(listOf("event-2", "event-3", "event-4", "event-5"), view.events.map { it.id })
        assertEquals(12.0, view.events.first().startTime, 0.0)
        assertEquals(14.0, view.events.first().endTime, 0.0)
        assertEquals(listOf(3L, 4L, 5L), view.events.flatMap { it.sourceFrames })
        assertTrue(view.temporalCorrelations.isEmpty())
        assertTrue(TimelineWindow(16.5, 17.0).select(timeline, 6, true).events.isEmpty())
        assertTrue(TimelineWindow(15.0, 15.0).select(timeline, 5, false).events.flatMap { it.sourceFrames }.isEmpty())
    }

    @Test fun differentClockReferencesAndNumericOffsetsAreNotAlignment() {
        fun build(reference: String?) = UnifiedNetworkTimelineBuilder.build(
            radioEvents = listOf(RadioEvent(RadioEventType.RatChange, 11.0, source = "other-device", manualOffsetMillis = 1000)),
            communication = CommunicationAnalysis(sipMessages = listOf(SipMessage(3, 12.0, "a", "b", method = "INVITE"))),
            clocks = listOf(UnifiedTimelineClock("capture.sip", alignmentReference = "device-A"),
                UnifiedTimelineClock("other-device", alignmentReference = reference)))
        for (r in listOf(null, "", "device-B")) assertTrue(build(r).temporalCorrelations.isEmpty())
        assertTrue(build("device-A").temporalCorrelations.any { !it.causal })
    }

    @Test fun mergedCaptureDoesNotGroupMessagesIntoACall() {
        val timeline = UnifiedNetworkTimelineBuilder.build(UnifiedTimelineInput(
            communication = CommunicationAnalysis(sipMessages = listOf(
                SipMessage(1, 10.0, "a", "b", method = "INVITE", callId = "same"),
                SipMessage(2, 10.0, "a", "b", method = "INVITE", callId = "same")
            )), frameEventsOnly = true
        ))
        assertEquals(listOf(listOf(1L), listOf(2L)), timeline.events.map { it.sourceFrames })
        assertTrue(timeline.temporalCorrelations.isEmpty())
    }

    @Test fun zipOnlyContainsWindowMetadataAndTraceableFrames() {
        val view = TimelineWindow(12.0, 14.0).select(timeline, 6, true)
        val bytes = ByteArrayOutputStream()
        writeTimelineEvidence(bytes, view, "a".repeat(64))
        val entries = buildMap { ZipInputStream(bytes.toByteArray().inputStream()).use { zip ->
            while (true) { val entry = zip.nextEntry ?: break; put(entry.name, zip.readBytes().decodeToString()) }
        } }
        assertEquals(setOf("report.json", "report.md", "frames.json"), entries.keys)
        val manifest = JSONObject(entries.getValue("report.json"))
        assertEquals(4, manifest.getJSONArray("events").length())
        assertFalse(manifest.getBoolean("payloadIncluded"))
        assertEquals("user_confirmed_capture_clock", manifest.getJSONArray("clocks").getJSONObject(0).getString("alignmentReference"))
        assertTrue(manifest.getJSONArray("temporalCandidates").length() > 0)
        assertTrue(listOf("SECRET", "private SIP", "event-1", "event-6").none { entries.values.joinToString().contains(it) })
        val frames = JSONArray(entries.getValue("frames.json"))
        assertEquals(listOf(3L, 4L, 5L), (0 until frames.length()).map { frames.getJSONObject(it).getLong("frameNumber") })
    }
}
