package com.example.layanalyzer.model

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class PacketColorRule(
    val name: String,
    val filter: String,
    val foreground: String = "#ffffff",
    val background: String = "#9c2438",
    val enabled: Boolean = true
) {
    fun valid() = name.isNotBlank() && name.length <= 100 && filter.isNotBlank() && filter.length <= 2048 &&
        listOf(foreground, background).all { it.matches(Regex("#[a-fA-F0-9]{6}")) }

    companion object {
        const val MAX = 128
        fun defaults(context: Context) = context.assets.open("wireshark-data/coloring_rules.jsonc")
            .bufferedReader().use { decode(it.readText()) }

        fun decode(text: String): List<PacketColorRule> {
            val array = JSONArray(text.lineSequence().filterNot { it.trimStart().startsWith("//") }.joinToString("\n"))
            require(array.length() <= MAX)
            return List(array.length()) { i ->
                val item = array.getJSONObject(i)
                val name = item.keys().asSequence().single()
                val data = item.getJSONObject(name)
                PacketColorRule(name, data.getString("filter"), data.getString("foreground"),
                    data.getString("background"), data.getBoolean("enabled")).also { require(it.valid()) }
            }
        }

        fun encode(rules: List<PacketColorRule>) = JSONArray().apply {
            rules.forEach { r -> put(JSONObject().put(r.name, JSONObject().put("filter", r.filter)
                .put("foreground", r.foreground).put("background", r.background).put("enabled", r.enabled))) }
        }.toString()

        val presets = mapOf(
            "TCP/IP" to listOf(PacketColorRule("RST", "tcp.flags.reset == 1"),
                PacketColorRule("Retransmission", "tcp.analysis.retransmission")),
            "Web/TLS" to listOf(PacketColorRule("HTTP 5xx", "http.response.code >= 500"),
                PacketColorRule("TLS Alert", "tls.alert_message")),
            "VoIP" to listOf(PacketColorRule("SIP 4xx/5xx", "sip.Status-Code >= 400 && sip.Status-Code < 600"),
                PacketColorRule("RTP", "rtp", background = "#246d61")),
            "5G/LTE" to listOf(PacketColorRule("5G Reject", "nas-5gs.mm.message_type == 0x44"),
                PacketColorRule("LTE Reject", "nas-eps.nas_msg_emm_type == 0x44"))
        )
    }
}

fun AnalyzerPreferences.ruleExpressions() = JSONArray().apply {
    if (colorRulesEnabled) rules.forEach { put(if (it.enabled) it.filter else JSONObject.NULL) }
}.toString()
