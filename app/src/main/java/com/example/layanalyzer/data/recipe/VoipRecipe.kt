package com.example.layanalyzer.data.recipe

import com.example.layanalyzer.model.CommunicationAnalysis
import com.example.layanalyzer.model.ScenarioTemplate
import com.example.layanalyzer.model.SipCorrelationQuality
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.roundToLong

internal enum class Metric(val id: String, val unit: String, val requires: String) {
    Setup("invite_to_2xx", "ms", "sip.strong-invite-time"),
    Retries("invite_retries", "requests", "sip.strong-invite"),
    Loss("reported_loss", "packets", "rtcp.ssrc.cum_nr")
}

internal const val RECIPE_ID = "voip-establishment-v1"
internal const val ENGINE = "layeranalyzer.communication/3"
internal const val MAX_REFS = 8
internal val sha256 = Regex("[a-f0-9]{64}")

/** Only the shipped, version-pinned steps can enter the native temporary-filter lease. */
internal fun recipeFilter(json: JSONObject, templates: List<ScenarioTemplate>): String {
    require(json.keys().asSequence().toSet() == setOf("schemaVersion", "id", "inputScope", "displayFilter", "templateSteps", "metrics"))
    require(json.get("schemaVersion") == 1 && json.getString("id") == RECIPE_ID &&
        json.getString("inputScope") == "whole-capture")
    val refs = json.getJSONArray("templateSteps")
    val expected = listOf("sip-call-failure" to "invite", "rtp-quality" to "rtcp")
    require(refs.length() == expected.size)
    val filter = expected.mapIndexed { i, (template, step) ->
        require(refs.getString(i) == "$template@1/$step")
        val expr = templates.single { it.id == template && it.version == 1 }.steps.single { it.id == step }.filter
        "($expr)"
    }.joinToString(" || ")
    val metrics = json.getJSONArray("metrics")
    require(metrics.length() == Metric.entries.size)
    Metric.entries.forEachIndexed { index, metric ->
        val item = metrics.getJSONObject(index)
        require(item.length() == 3 && item.getString("id") == metric.id && item.getString("unit") == metric.unit &&
            item.getString("requires") == metric.requires)
    }
    return filter.also { require(it == json.getString("displayFilter")) }
}

internal enum class Missing { unavailable, truncated, ambiguous, incomplete }
internal data class Reading(val value: Long?, val frames: List<Long>, val reason: Missing? = null) {
    init {
        require((value == null) == (reason != null) && (value == null) == frames.isEmpty())
        require(frames.distinct().size == frames.size)
    }
}

internal data class RecipeReport(val fingerprint: String, val frameCount: Int, val readings: Map<Metric, Reading>) {
    init {
        require(sha256.matches(fingerprint) && frameCount >= 0 && readings.keys == Metric.entries.toSet())
        require(readings.values.all { it.frames.size <= MAX_REFS && it.frames.all { n -> n in 1..frameCount.toLong() } })
    }
    fun canOpen(current: String, frame: Long) = current == fingerprint && readings.values.any { frame in it.frames }

    fun toJson() = JSONObject().put("schemaVersion", 1).put("recipeId", RECIPE_ID).put("engine", ENGINE)
        .put("inputScope", "whole-capture").put("captureSha256", fingerprint).put("physicalFrameCount", frameCount)
        .put("metrics", JSONObject().also { obj -> readings.forEach { (metric, reading) ->
            obj.put(metric.id, JSONObject().put("value", reading.value ?: JSONObject.NULL)
                .put("reason", reading.reason?.name ?: JSONObject.NULL).put("frames", JSONArray(reading.frames)))
        } })

    companion object {
        fun fromJson(json: JSONObject): RecipeReport {
            require(json.get("schemaVersion") == 1 && json.getString("recipeId") == RECIPE_ID &&
                json.getString("engine") == ENGINE && json.getString("inputScope") == "whole-capture")
            return RecipeReport(json.getString("captureSha256"), json.getInt("physicalFrameCount"), Metric.entries.associateWith { metric ->
                val item = json.getJSONObject("metrics").getJSONObject(metric.id)
                val refs = item.getJSONArray("frames")
                require(refs.length() <= MAX_REFS && item.has("value") && item.has("reason"))
                Reading(if (item.isNull("value")) null else item.getLong("value"), List(refs.length()) { refs.getLong(it) },
                    if (item.isNull("reason")) null else Missing.valueOf(item.getString("reason")))
            })
        }
    }
}

internal fun delta(a: Reading?, b: Reading?): Long? = if (a?.value != null && b?.value != null) b.value - a.value else null

internal fun measureVoip(input: CommunicationAnalysis, fingerprint: String, frameCount: Int): RecipeReport {
    fun missing(reason: Missing) = Reading(null, emptyList(), reason)
    val invites = input.sipTransactions.filter { it.request?.method.equals("INVITE", true) || it.cSeqMethod.equals("INVITE", true) }
    val txn = invites.singleOrNull()
    val request = txn?.request
    val sipReason = when {
        input.schemaVersion != 3 -> Missing.unavailable
        input.sipTruncated || input.sipMessages.size != input.sipTotal -> Missing.truncated
        invites.isEmpty() -> Missing.unavailable
        invites.size != 1 -> Missing.ambiguous
        request == null || txn.correlationQuality != SipCorrelationQuality.Strong || txn.retransmittedRequests.any {
            it.viaBranch != request.viaBranch || it.cSeqNumber != request.cSeqNumber || it.cSeqMethod != request.cSeqMethod
        } -> Missing.incomplete
        else -> null
    }
    val retries: Reading
    val setup: Reading
    if (sipReason != null) {
        retries = missing(sipReason); setup = retries
    } else {
        requireNotNull(txn); requireNotNull(request)
        retries = Reading(txn.retransmittedRequests.size.toLong(),
            (listOf(request.frameNumber) + txn.retransmittedRequests.map { it.frameNumber }).take(MAX_REFS))
        val response = txn.finalResponses.filter { Regex("(?:^|\\s)2\\d\\d(?:$|\\s)").containsMatchIn(it.status) }.minByOrNull { it.frameNumber }
        setup = if (response != null && response.frameNumber > request.frameNumber && request.time > 0 &&
            response.time >= request.time && response.time.isFinite()) {
            Reading(((response.time - request.time) * 1000).roundToLong(), listOf(request.frameNumber, response.frameNumber))
        } else missing(Missing.incomplete)
    }
    // One observation, never a sum of cumulative counters and never inferred from RTP silence.
    val observed = input.rtcpPackets.filter { it.cumulativeLost in -8388608..8388607 }
    val lastReport = observed.maxByOrNull { it.frameNumber }
    val loss = when {
        input.schemaVersion != 3 -> missing(Missing.unavailable)
        input.rtcpTruncated || input.rtcpPackets.size != input.rtcpTotal -> missing(Missing.truncated)
        lastReport == null -> missing(Missing.unavailable)
        observed.any { it.senderSsrc == null || it.reportedSsrc == null } -> missing(Missing.incomplete)
        observed.any { it.source != lastReport.source || it.destination != lastReport.destination ||
            it.sourcePort != lastReport.sourcePort || it.destinationPort != lastReport.destinationPort ||
            it.senderSsrc != lastReport.senderSsrc || it.reportedSsrc != lastReport.reportedSsrc } -> missing(Missing.ambiguous)
        else -> Reading(lastReport.cumulativeLost!!.toLong(), listOf(lastReport.frameNumber))
    }
    return RecipeReport(fingerprint, frameCount, mapOf(Metric.Setup to setup, Metric.Retries to retries, Metric.Loss to loss))
}
