// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.data

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.example.layanalyzer.NativeEngine
import com.example.layanalyzer.ai.agent.AndroidKeystoreSecretStore
import com.example.layanalyzer.model.AnalyzerPreferences
import org.json.JSONArray
import java.io.File
import java.util.UUID

internal data class DecoderOption(val key: String, val label: String, val defaultEnabled: Boolean) {
    val heuristic get() = key.startsWith("h:")
    val name get() = key.substring(2)

    companion object {
        private val basic = setOf("frame", "data", "eth", "ethertype", "llc", "sll", "sll2", "raw", "null",
            "vlan", "arp", "ip", "ipv6", "ipv6.hopopts", "ipv6.fraghdr", "icmp", "icmpv6", "tcp", "udp",
            "dns", "dhcp", "dhcpv6", "http", "http2", "tls", "quic", "wlan", "radiotap", "eapol", "eap")

        fun basicFlags(options: List<DecoderOption>): Map<String, Boolean> = buildMap {
            for (item in options) {
                val enabled = !item.heuristic && item.name in basic
                if (enabled != item.defaultEnabled) put(item.key, enabled)
            }
        }

        fun load(): List<DecoderOption> {
            val rows = JSONArray(NativeEngine.protocolCatalog())
            return List(rows.length()) { i ->
                val row = rows.getJSONArray(i)
                DecoderOption(row.getString(0), row.getString(1), row.getBoolean(2))
            }.sortedWith(compareBy({ it.heuristic }, { it.name.lowercase() }))
        }
    }
}

internal fun AnalyzerPreferences.decodersChanged(other: AnalyzerPreferences) =
    protocolFlags != other.protocolFlags || tcp != other.tcp || protobufFolder != other.protobufFolder

/** A profile references an immutable, app-private search root, never a provider path. */
internal class ProtobufFolders(private val context: Context) {
    private val root = File(context.noBackupFilesDir, "protobuf")

    fun resolve(id: String): String {
        if (id.isEmpty()) return ""
        require(UUID.fromString(id).toString() == id)
        return File(root, id).also { require(it.isDirectory) }.absolutePath
    }

    fun names(id: String): List<String> = if (id.isEmpty()) emptyList() else
        File(resolve(id)).list().orEmpty().sorted()

    fun importFiles(uris: List<Uri>): String {
        require(uris.size in 1..32)
        val provider = context.contentResolver
        val dir = File(root, UUID.randomUUID().toString())
        check(dir.mkdirs())
        try {
            var remaining = 4 * 1024 * 1024
            for (uri in uris) {
                require(uri.scheme == "content")
                val name = provider.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                    if (it.moveToFirst()) it.getString(0) else null
                } ?: error("Missing schema name")
                require(name.matches(Regex("[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,119}[.]proto")))
                val file = File(dir, name)
                require(!file.exists())
                val bytes = requireNotNull(provider.openInputStream(uri)).use { input ->
                    val buffer = ByteArray(8192)
                    val output = java.io.ByteArrayOutputStream()
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        remaining -= count
                        require(remaining >= 0 && output.size() + count <= 1024 * 1024)
                        output.write(buffer, 0, count)
                    }
                    output.toByteArray()
                }
                val source = bytes.decodeToString(throwOnInvalidSequence = true)
                require(source.isNotBlank() && '\u0000' !in source)
                // Protobuf imports must stay relative to the selected or bundled schema roots.
                for (match in Regex("""\bimport\s+(?:(?:public|weak)\s+)?["']([^"']+)["']""").findAll(source)) {
                    val path = match.groupValues[1]
                    require(path.matches(Regex("[a-zA-Z0-9_.-]+(/[a-zA-Z0-9_.-]+)*")) && ".." !in path.split('/'))
                }
                file.writeBytes(bytes)
            }
            return dir.name
        } catch (failure: Exception) {
            dir.listFiles()?.forEach { it.delete() }
            dir.delete()
            throw failure
        }
    }
}

/** Values are never included in profile JSON, agent requests or screen state restoration. */
internal class ProtocolKeyStore(context: Context, alias: String = "layeranalyzer.protocol.uat.v1") {
    private val vault = AndroidKeystoreSecretStore(context, alias)

    fun read(): List<List<String>> {
        if (!vault.hasSecret) return emptyList()
        val rows = JSONArray(checkNotNull(vault.read()))
        return List(rows.length()) { index ->
            val row = rows.getJSONArray(index)
            List(row.length()) { row.getString(it) }
        }
    }

    fun save(rows: List<List<String>>) {
        require(rows.size <= 32 && rows.all(::valid))
        if (rows.isEmpty()) {
            vault.clear()
            check(!vault.hasSecret)
        } else vault.save(encode(rows)).getOrThrow()
    }

    companion object {
        fun encode(rows: List<List<String>>) = JSONArray(rows.map { JSONArray(it) }).toString()

        fun valid(row: List<String>): Boolean {
            fun String.hex(vararg sizes: Int) = length in sizes && matches(Regex("[0-9a-fA-F]+"))
            if (row.size == 1) return row.single().hex(64)
            if (row.size != 5) return false
            val family = ':' in row[0]
            return row.take(2).all { (':' in it) == family && it.matches(Regex("[0-9a-fA-F:.]+")) &&
                android.system.Os.inet_pton(if (family) android.system.OsConstants.AF_INET6
                    else android.system.OsConstants.AF_INET, it) != null } && row[2].hex(8) && row[2] != "00000000" &&
                row[3].hex(32, 48, 64) && row[4].hex(40, 64)
        }
    }
}
