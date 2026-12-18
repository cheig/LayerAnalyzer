package com.example.layanalyzer.data

import com.example.layanalyzer.model.ProtocolNode
import org.json.JSONObject

/** Shared by file details and the value-only trees returned by the cellular decoder. */
internal object ProtocolTreeJson {
    fun parse(json: JSONObject): ProtocolNode {
        val sourceId = (json.opt("dataSourceId") as? String)?.takeIf { it.matches(Regex("[a-z0-9-]{1,96}")) }
        val generated = json.optBoolean("generated", false)
        val start = json.optInt("start", 0)
        val length = json.optInt("length", 0)
        val confirmedOffset = if (json.has("offsetValid")) json.opt("offsetValid") == true else sourceId == "raw"
        fun validOffsetNumber(key: String): Boolean {
            val number = json.opt(key)
            return (number is Int || number is Long) && (number as Number).toLong() in 0..Int.MAX_VALUE.toLong()
        }
        val offsetValid = confirmedOffset && sourceId != null && !generated &&
            validOffsetNumber("start") && validOffsetNumber("length") && start >= 0 && length > 0 &&
            start.toLong() + length <= Int.MAX_VALUE
        val children = json.optJSONArray("children")
        return ProtocolNode(
            label = json.optString("label", "Unknown"),
            value = json.optString("value").takeIf { it.isNotEmpty() },
            filter = json.optString("filter", json.optString("id", "")).takeIf { it.isNotBlank() },
            filterValue = json.optString("filterValue").takeIf { it.isNotBlank() },
            start = start,
            length = length,
            severity = json.optString("severity", "none"),
            generated = generated,
            hidden = json.optBoolean("hidden", false),
            children = if (children == null) emptyList() else (0 until children.length()).map { parse(children.getJSONObject(it)) },
            fieldType = json.optString("type").takeIf { it.isNotBlank() },
            dataSourceId = sourceId,
            offsetValid = offsetValid,
            fieldName = (json.opt("name") as? String)?.takeIf { it.isNotBlank() }
        )
    }
}
