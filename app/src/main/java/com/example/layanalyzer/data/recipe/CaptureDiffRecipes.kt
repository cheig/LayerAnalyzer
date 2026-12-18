// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.data.recipe

import kotlin.math.roundToLong
import org.json.JSONArray
import org.json.JSONObject

internal enum class DiffRecipeKind(val id: String, val assetPath: String) {
    Voip(RECIPE_ID, "recipes/voip-v1.json"),
    WebHttps("web-https-v1", "recipes/web-https-v1.json"),
    DnsQuality("dns-quality-v1", "recipes/dns-quality-v1.json"),
    CellularSignaling("cellular-signaling-v1", "recipes/cellular-signaling-v1.json");

    companion object {
        fun fromId(id: String): DiffRecipeKind =
            entries.firstOrNull { it.id == id }
                ?: throw IllegalArgumentException("Unknown recipe id: $id")
    }
}

internal data class DiffRecipeMetricSpec(
    val id: String,
    val unit: String,
    val requires: String
)

internal data class DiffRecipeDefinition(
    val schemaVersion: Int,
    val id: String,
    val title: String,
    val inputScope: String,
    val metrics: List<DiffRecipeMetricSpec>
) {
    companion object {
        fun fromJson(json: JSONObject): DiffRecipeDefinition {
            val schemaVersion = json.getInt("schemaVersion")
            require(schemaVersion == 1) { "Unsupported recipe schemaVersion: $schemaVersion" }
            val id = json.getString("id")
            require(id.isNotBlank()) { "Recipe id must not be blank." }
            val inputScope = json.getString("inputScope")
            require(inputScope == "whole-capture") { "Unsupported inputScope: $inputScope" }
            val title = json.optString("title", id)
            val arr = json.getJSONArray("metrics")
            require(arr.length() > 0) { "Recipe metrics must not be empty." }
            val specs = List(arr.length()) { idx ->
                val item = arr.getJSONObject(idx)
                DiffRecipeMetricSpec(
                    id = item.getString("id"),
                    unit = item.getString("unit"),
                    requires = item.getString("requires")
                )
            }
            require(specs.map { it.id }.distinct().size == specs.size) {
                "Duplicate metric ids in recipe $id."
            }
            return DiffRecipeDefinition(schemaVersion, id, title, inputScope, specs)
        }
    }
}

internal enum class DiffMissingReason {
    unavailable,
    truncated,
    ambiguous,
    incomplete
}

internal data class DiffMetricReading(
    val id: String,
    val value: Double?,
    val unit: String,
    val frames: List<Long> = emptyList(),
    val reason: DiffMissingReason? = null,
    val distribution: Map<String, Int> = emptyMap()
) {
    init {
        require((value == null) == (reason != null)) {
            "Metric $id must have either a value or a missing reason."
        }
        if (value == null) {
            require(frames.isEmpty()) { "Missing metric $id must not carry frame references." }
        }
        require(frames.size <= MAX_REFS) { "Metric $id exceeds max frame references." }
        require(frames.distinct().size == frames.size) { "Duplicate frame numbers in metric $id." }
    }

    fun toJson(): JSONObject = JSONObject()
        .put("value", value ?: JSONObject.NULL)
        .put("unit", unit)
        .put("reason", reason?.name ?: JSONObject.NULL)
        .put("frames", JSONArray(frames))
        .put("distribution", JSONObject().apply {
            distribution.forEach { (k, v) -> put(k, v) }
        })

    companion object {
        fun fromJson(id: String, json: JSONObject, fallbackUnit: String = ""): DiffMetricReading {
            val unit = json.optString("unit", fallbackUnit)
            val value = if (json.isNull("value")) null else json.getDouble("value")
            val reason = if (json.isNull("reason")) null else DiffMissingReason.valueOf(json.getString("reason"))
            val framesJson = json.optJSONArray("frames") ?: JSONArray()
            val frames = List(framesJson.length()) { idx -> framesJson.getLong(idx) }.take(MAX_REFS)
            val distObj = json.optJSONObject("distribution")
            val dist = buildMap {
                if (distObj != null) {
                    val keys = distObj.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        put(k, distObj.optInt(k, 0))
                    }
                }
            }
            return DiffMetricReading(
                id = id,
                value = value,
                unit = unit,
                frames = if (value == null) emptyList() else frames,
                reason = reason,
                distribution = dist
            )
        }
    }
}

internal data class DiffRecipeSummaryLine(
    val key: String,
    val distribution: Map<String, Int>
) {
    fun toJson(): JSONObject = JSONObject()
        .put("key", key)
        .put("distribution", JSONObject().apply {
            distribution.forEach { (k, v) -> put(k, v) }
        })

    companion object {
        fun fromJson(json: JSONObject): DiffRecipeSummaryLine {
            val key = json.getString("key")
            val distObj = json.optJSONObject("distribution") ?: JSONObject()
            val dist = buildMap {
                val keys = distObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    put(k, distObj.optInt(k, 0))
                }
            }
            return DiffRecipeSummaryLine(key, dist)
        }
    }
}

internal data class DiffRecipeReport(
    val recipeId: String,
    val engine: String,
    val fingerprint: String,
    val frameCount: Int,
    val readings: Map<String, DiffMetricReading>,
    val summaryLines: List<DiffRecipeSummaryLine> = emptyList()
) {
    init {
        require(sha256.matches(fingerprint)) { "Invalid capture SHA-256 fingerprint." }
        require(frameCount >= 0) { "Negative frame count." }
        require(readings.values.all { reading ->
            reading.frames.all { frame -> frame in 1..frameCount.toLong() }
        }) { "Frame reference out of physical capture bounds." }
    }

    fun canOpen(currentFingerprint: String, frame: Long): Boolean =
        currentFingerprint == fingerprint && readings.values.any { frame in it.frames }

    fun toJson(): JSONObject = JSONObject()
        .put("schemaVersion", 1)
        .put("recipeId", recipeId)
        .put("engine", engine)
        .put("inputScope", "whole-capture")
        .put("captureSha256", fingerprint)
        .put("physicalFrameCount", frameCount)
        .put("metrics", JSONObject().apply {
            readings.forEach { (id, reading) -> put(id, reading.toJson()) }
        })
        .put("summaryLines", JSONArray().apply {
            summaryLines.forEach { put(it.toJson()) }
        })

    companion object {
        const val NATIVE_ENGINE = "layeranalyzer.recipe/1"

        fun fromVoipReport(voip: RecipeReport): DiffRecipeReport {
            val converted = voip.readings.entries.associate { (metric, r) ->
                metric.id to DiffMetricReading(
                    id = metric.id,
                    value = r.value?.toDouble(),
                    unit = metric.unit,
                    frames = r.frames,
                    reason = r.reason?.let { DiffMissingReason.valueOf(it.name) }
                )
            }
            return DiffRecipeReport(
                recipeId = RECIPE_ID,
                engine = ENGINE,
                fingerprint = voip.fingerprint,
                frameCount = voip.frameCount,
                readings = converted,
                summaryLines = emptyList()
            )
        }

        fun fromJson(json: JSONObject): DiffRecipeReport {
            require(json.getInt("schemaVersion") == 1) { "Unsupported schemaVersion." }
            require(json.getString("inputScope") == "whole-capture") { "Invalid inputScope." }
            val recipeId = json.getString("recipeId")
            if (recipeId == RECIPE_ID) {
                return fromVoipReport(RecipeReport.fromJson(json))
            }
            val engine = json.getString("engine")
            val fingerprint = json.getString("captureSha256")
            val frameCount = json.getInt("physicalFrameCount")
            val metricsObj = json.getJSONObject("metrics")
            val readings = linkedMapOf<String, DiffMetricReading>()
            val keys = metricsObj.keys()
            while (keys.hasNext()) {
                val metricId = keys.next()
                readings[metricId] = DiffMetricReading.fromJson(
                    metricId,
                    metricsObj.getJSONObject(metricId)
                )
            }
            val summaryArr = json.optJSONArray("summaryLines") ?: JSONArray()
            val summaryLines = List(summaryArr.length()) { idx ->
                DiffRecipeSummaryLine.fromJson(summaryArr.getJSONObject(idx))
            }
            return DiffRecipeReport(
                recipeId = recipeId,
                engine = engine,
                fingerprint = fingerprint,
                frameCount = frameCount,
                readings = readings,
                summaryLines = summaryLines
            )
        }

        fun fromNativeMetricsJson(
            nativeJson: JSONObject,
            definition: DiffRecipeDefinition,
            fingerprint: String
        ): DiffRecipeReport {
            if (nativeJson.optBoolean("cancelled", false)) {
                throw IllegalStateException("Recipe measurement cancelled.")
            }
            nativeJson.optString("error").takeIf { it.isNotBlank() }?.let {
                throw IllegalStateException(it)
            }
            require(nativeJson.optInt("schemaVersion", 0) == 1) { "Invalid native recipe schema." }
            require(nativeJson.optString("recipeId") == definition.id) { "Mismatched native recipeId." }
            val frameCount = nativeJson.getInt("physicalFrameCount")
            val metricsObj = nativeJson.getJSONObject("metrics")
            val readings = linkedMapOf<String, DiffMetricReading>()
            definition.metrics.forEach { spec ->
                val item = metricsObj.optJSONObject(spec.id)
                readings[spec.id] = if (item != null) {
                    DiffMetricReading.fromJson(spec.id, item, spec.unit)
                } else {
                    DiffMetricReading(
                        id = spec.id,
                        value = null,
                        unit = spec.unit,
                        frames = emptyList(),
                        reason = DiffMissingReason.unavailable
                    )
                }
            }
            val summaryArr = nativeJson.optJSONArray("summaryLines") ?: JSONArray()
            val summaryLines = List(summaryArr.length()) { idx ->
                DiffRecipeSummaryLine.fromJson(summaryArr.getJSONObject(idx))
            }
            return DiffRecipeReport(
                recipeId = definition.id,
                engine = nativeJson.optString("engine", NATIVE_ENGINE),
                fingerprint = fingerprint,
                frameCount = frameCount,
                readings = readings,
                summaryLines = summaryLines
            )
        }
    }
}

internal fun diffValue(a: DiffMetricReading?, b: DiffMetricReading?): Double? {
    val va = a?.value ?: return null
    val vb = b?.value ?: return null
    val raw = vb - va
    return ((raw * 100.0).roundToLong()) / 100.0
}

internal fun formatMetricNumber(value: Double, unit: String): String {
    return if (unit == "count" || unit == "requests" || unit == "packets") {
        value.roundToLong().toString()
    } else if (value == value.roundToLong().toDouble()) {
        value.roundToLong().toString()
    } else {
        String.format(java.util.Locale.US, "%.2f", value).trimEnd('0').trimEnd('.')
    }
}
