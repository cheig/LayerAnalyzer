package com.example.layanalyzer.data

import android.content.Context
import com.example.layanalyzer.model.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

internal class AnalyzerProfileStore(
    context: Context,
    private val file: File = File(context.noBackupFilesDir, "analysis-profiles.json")
) {
    val hasSavedProfiles get() = file.isFile
    private val defaults = AnalyzerPreferences(rules = PacketColorRule.defaults(context))
    private fun template(name: String, group: String, vararg columns: String) = defaults.copy(
        profile = name, columns = columns.toList(), rtpHeuristicEnabled = name == "VoIP",
        rules = PacketColorRule.presets.getValue(group) + defaults.rules,
        favoriteFilters = setOf(when (name) {
            "Web" -> "http || http2 || tls"
            "VoIP" -> "sip || rtp || rtcp"
            else -> "nr-rrc || lte-rrc || nas-5gs || nas-eps"
        })
    )

    fun load(legacy: AnalyzerPreferences): Pair<String, Map<String, AnalyzerPreferences>> {
        val profiles = listOf(legacy, template("Web", "Web/TLS", "http.host", "http.response.code", "tls.handshake.extensions_server_name"),
            template("VoIP", "VoIP", "sip.Method", "rtp.seq"), template("5G", "5G/LTE", "nas-5gs.mm.message_type"))
            .associateBy { it.profile }
        if (!hasSavedProfiles) return "Default" to profiles
        return runCatching {
            val root = JSONObject(file.readText())
            require(root.getInt("version") == 1)
            val items = root.getJSONArray("profiles")
            val saved = List(items.length()) { decode(items.getJSONObject(it), legacy) }.associateBy { it.profile }
            val active = root.getString("active")
            require(active in saved)
            active to (profiles + saved)
        }.getOrDefault("Default" to profiles)
    }

    fun save(active: String, profiles: Map<String, AnalyzerPreferences>) {
        require(active in profiles)
        val data = JSONObject().put("version", 1).put("active", active)
            .put("profiles", JSONArray(profiles.values.map(::encode)))
        writeJsonAtomically(file, data.toString())
    }

    companion object {
        fun encode(p: AnalyzerPreferences) = JSONObject().put("name", p.profile)
            .put("columns", JSONArray(p.columns)).put("hidden", JSONArray(p.hiddenColumns))
            .put("favorites", JSONArray(p.favoriteFilters)).put("protocolFlags", JSONObject(p.protocolFlags))
            .put("tcpRelative", p.tcp.relativeSequence).put("tcpChecksum", p.tcp.verifyChecksum)
            .put("tcpReassemble", p.tcp.reassemble).put("protobufFolder", p.protobufFolder)
            .put("colors", p.colorRulesEnabled).put("rules", JSONArray(PacketColorRule.encode(p.rules)))
            .put("time", p.timeDisplayFormat.name).put("resolve", p.nameResolutionEnabled)
            .put("rtp", p.rtpHeuristicEnabled).put("esp", p.espDecryptionMode.name)

        fun decode(o: JSONObject, base: AnalyzerPreferences): AnalyzerPreferences {
            fun list(key: String) = o.getJSONArray(key).let { a -> List(a.length()) { a.getString(it) } }
            val flags = o.getJSONObject("protocolFlags")
            val columns = list("columns")
            require(columns.size <= 6 && columns.distinct() == columns && columns.all { it.length in 1..256 })
            return base.copy(profile = o.getString("name"), columns = columns,
                hiddenColumns = list("hidden").toSet(), favoriteFilters = list("favorites").toSet(),
                protocolFlags = flags.keys().asSequence().associateWith { flags.getBoolean(it) },
                tcp = TcpPreferences(o.optBoolean("tcpRelative", true), o.optBoolean("tcpChecksum"),
                    o.optBoolean("tcpReassemble", true)),
                protobufFolder = o.optString("protobufFolder", ""),
                colorRulesEnabled = o.getBoolean("colors"), rules = PacketColorRule.decode(o.getJSONArray("rules").toString()),
                timeDisplayFormat = TimeDisplayFormat.valueOf(o.getString("time")), nameResolutionEnabled = o.getBoolean("resolve"),
                rtpHeuristicEnabled = o.getBoolean("rtp"), espDecryptionMode = EspDecryptionMode.valueOf(o.getString("esp")))
        }
    }
}
