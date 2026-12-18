package com.example.layanalyzer

import androidx.core.content.FileProvider
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.data.AnalyzerProfileStore
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.data.ProtocolKeyStore
import com.example.layanalyzer.data.ProtobufFolders
import com.example.layanalyzer.data.DecoderOption
import com.example.layanalyzer.model.*
import java.io.File
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONArray
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AnalysisToolsNativeTest {
    @Before fun engine() { NativeTestSupport.awaitApplicationEngine() }

    @Test fun boundedRegistryAndEnumHints() {
        for (prefix in listOf("tcp.", "tls.handshake.", "nas-5gs.mm.")) {
            val rows = JSONArray(NativeEngine.suggestDisplayFilterFields(prefix, 3, false))
            assertEquals(3, rows.length())
            repeat(3) { assertTrue(rows.getJSONObject(it).getString("abbrev").startsWith(prefix)) }
        }
        for (name in listOf("tls.handshake.type", "nas-5gs.mm.message_type", "sip.Method")) {
            val field = JSONArray(NativeEngine.suggestDisplayFilterFields(name, 8, true)).getJSONObject(0)
            assertTrue(name, field.getJSONArray("valueHints").length() in 1..8)
        }
    }

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun withTrace(block: (Long) -> Unit) {
        val trace = File.createTempFile("analysis-tools-", ".pcap", context.cacheDir)
        try {
            RawPcapWriter(trace.outputStream().buffered()).use { writer ->
                writer.writeHeader()
                repeat(3) { index ->
                    val frame = authoredReferenceTcpFrame(if (index == 2) 0 else 10)
                    if (index == 2) {
                        frame[21] = 2 // distinct flow so the earlier Bad TCP rule does not shadow RST
                        frame[33] = 4
                    }
                    writer.writePacketMicros(1_700_000_000_000_000L + index * 1_000_000L, frame, frame.size)
                }
            }
            val handle = NativeEngine.openFile(trace.absolutePath, null)
            assertTrue(handle > 0)
            try { block(handle) } finally { NativeEngine.closeFile(handle) }
        } finally { trace.delete() }
    }

    @Test fun nativeColorsAndCacheInvalidation() = withTrace { h ->
        val prefs = AnalyzerPreferences(rules = PacketColorRule.defaults(context))
        assertTrue(NativeEngine.setColorRules(h, prefs.ruleExpressions()))
        val rows = NativeEngine.getPacketSummaries(h, 0, 3)
        assertEquals("Bad TCP", prefs.rules[rows[1].ruleId].name)
        assertEquals("TCP RST", prefs.rules[rows[2].ruleId].name)
        assertFalse(NativeEngine.setColorRules(h, """["tcp && ("]"""))
        assertEquals(rows.first().ruleId, NativeEngine.getPacketSummaries(h, 0, 1).first().ruleId)
        assertTrue(NativeEngine.setColorRules(h, "[]"))
        assertEquals(-1, NativeEngine.getPacketSummaries(h, 0, 1).first().ruleId)
    }

    @Test fun timeReferencesAndDrift() = withTrace { h ->
        val start = 1700000000000000000L
        assertTrue(NativeEngine.setDisplayClock(h, intArrayOf(2), TimeShift.nanos("-300ms"), 0, 0, 0, 0, false))
        val rows = NativeEngine.getPacketSummaries(h, 0, 3)
        assertTrue(rows[1].timeReference)
        assertEquals(start + 700000000L, rows[2].referenceNanos)
        assertTrue(NativeEngine.setDisplayClock(h, intArrayOf(), 0, 1, start, 3, start + 4000000000L, false))
        assertEquals(start + 2000000000L, NativeEngine.getPacketSummaries(h, 1, 1).single().displayNanos)
        assertFalse(NativeEngine.setDisplayClock(h, intArrayOf(4), 0, 0, 0, 0, 0, false))
    }

    @Test fun templatesAndProfileRollback() {
        val file = File(context.cacheDir, "test-profiles.json")
        val repo = PacketRepository()
        val trace = File.createTempFile("profiles-", ".pcap", context.cacheDir)
        try {
            context.assets.open("test.pcap").use { input -> trace.outputStream().use { input.copyTo(it) } }
            val store = AnalyzerProfileStore(context, file)
            val base = AnalyzerPreferences(rules = PacketColorRule.defaults(context))
            val templates = store.load(base).second
            assertEquals(setOf("Default", "Web", "VoIP", "5G"), templates.keys)
            val custom = base.copy(profile = "自定义", columns = listOf("frame.number", "tcp.srcport"),
                protocolFlags = mapOf("p:http" to false), tcp = TcpPreferences(false, true, false),
                hiddenColumns = setOf("tcp.srcport"), favoriteFilters = setOf("tcp"))
            val profiles = templates + (custom.profile to custom)
            store.save(custom.profile, profiles)
            assertEquals(custom.profile to profiles, store.load(base))
            repo.openFile(trace.absolutePath).getOrThrow()
            profiles.values.forEach { assertTrue(it.profile, repo.initializeProfile(it).isSuccess) }
            fun firstRow() = repo.getPacketSummaries(0, 1).single().columnText
            assertEquals("frame.number=1", firstRow())
            val failure = runCatching { repo.applyProfile(custom, base) { error("write failed") } }
            assertEquals("write failed", failure.exceptionOrNull()?.message)
            val catalog = JSONArray(NativeEngine.protocolCatalog())
            val http = (0 until catalog.length()).map { catalog.getJSONArray(it) }.first { it.getString(0) == "p:http" }
            assertFalse(http.getBoolean(3))
            repo.applyProfile(custom, base) { }
            repo.applyProfile(base, custom.copy(protocolFlags = emptyMap(), tcp = TcpPreferences())) { }
            assertEquals("frame.number=1", firstRow())
        } finally {
            repo.closeFile()
            file.delete()
            trace.delete()
        }
    }

    @Test fun decoderRegistryAndPreferences() = withTrace { h ->
        fun catalog(): Map<String, Boolean> = JSONArray(NativeEngine.protocolCatalog()).let { rows ->
            (0 until rows.length()).associate { i -> rows.getJSONArray(i).let { it.getString(0) to it.getBoolean(3) } }
        }
        val original = catalog()
        val basic = DecoderOption.basicFlags(DecoderOption.load())
        assertTrue(NativeEngine.setProtocolSettings(h, org.json.JSONObject(basic).toString(), true, false, true, ""))
        assertTrue(catalog().getValue("p:tcp"))
        assertFalse(catalog().getValue("p:sip"))
        assertTrue(NativeEngine.setColumns(h, arrayOf("tcp.seq")))
        val relative = NativeEngine.getPacketSummaries(h, 0, 1).single().columnText
        assertTrue(relative.startsWith("tcp.seq="))
        assertTrue(original.size > 1000)
        val heuristic = original.keys.first { it.startsWith("h:") }
        val options = org.json.JSONObject().put("p:http", false).put(heuristic, !original.getValue(heuristic))
        assertTrue(NativeEngine.setProtocolSettings(h, options.toString(), false, true, false, ""))
        assertEquals("tcp.seq=1001", NativeEngine.getPacketSummaries(h, 0, 1).single().columnText)
        assertNotEquals(relative, "tcp.seq=1001")
        assertFalse(catalog().getValue("p:http"))
        assertEquals(!original.getValue(heuristic), catalog()[heuristic])
        assertFalse(NativeEngine.setProtocolSettings(h, """{"p:missing.fake":false}""", true, false, true, ""))
        assertFalse(catalog().getValue("p:http"))
        assertTrue(NativeEngine.setProtocolSettings(h, "{}", true, false, true, ""))
        assertEquals(original["p:http"], catalog()["p:http"])
    }

    @Test fun protobufSearchPathUsesPrivateSchemaRoot() = withTrace { h ->
        val folders = ProtobufFolders(context)
        val input = File(context.filesDir, "exports/" + java.util.UUID.randomUUID()).apply { check(mkdirs()) }
        val schema = File(input, "sample.proto")
        val uri = FileProvider.getUriForFile(context, context.packageName + ".fileprovider", schema)
        var imported: File? = null
        try {
            schema.writeText("""syntax = "proto3"; package layerdemo; message Sample { string title = 1; }""")
            assertTrue(runCatching { folders.importFiles(listOf(uri, uri)) }.isFailure)
            val id = folders.importFiles(listOf(uri))
            imported = File(folders.resolve(id))
            assertEquals(schema.readText(), File(imported, schema.name).readText())
            assertEquals(listOf("sample.proto"), folders.names(id))
            assertTrue(runCatching { folders.resolve("../$id") }.isFailure)
            assertTrue(NativeEngine.setProtocolSettings(h, "{}", true, false, true, folders.resolve(id)))
            assertFalse(NativeEngine.setProtocolSettings(h, "{}", true, false, true, context.cacheDir.absolutePath))
        } finally {
            assertTrue(NativeEngine.setProtocolSettings(h, "{}", true, false, true, ""))
            imported?.let {
                File(it, schema.name).delete()
                it.delete()
            }
            schema.delete()
            input.delete()
        }
    }

    @Test fun keyTablesLeaveNullHeuristicIndependent() = withTrace { h ->
        val original = NativeEngine.isEspNullDecryptionEnabled()
        val wifi = JSONArray().put("23".repeat(32))
        val sa = JSONArray(listOf("192.0.2.1", "192.0.2.2", "00000010", "12".repeat(16), "45".repeat(32)))
        assertTrue("WPA", NativeEngine.setProtocolKeys(h, JSONArray().put(wifi).toString()))
        assertTrue("ESP", NativeEngine.setProtocolKeys(h, JSONArray().put(wifi).put(sa).toString()))
        assertFalse(NativeEngine.setProtocolKeys(h, """[["invalid"]]"""))
        assertEquals(original, NativeEngine.isEspNullDecryptionEnabled())
        assertTrue(NativeEngine.setProtocolKeys(h, "[]"))
        assertEquals(original, NativeEngine.isEspNullDecryptionEnabled())
    }

    @Test fun encryptedKeyStorageAndSessionScope() {
        val alias = "test.protocol." + java.util.UUID.randomUUID()
        val store = ProtocolKeyStore(context, alias)
        val secret = "21".repeat(32)
        val rows = listOf(listOf(secret), listOf("192.0.2.1", "192.0.2.2", "00000003", "33".repeat(16), "67".repeat(20)))
        val file = File(context.noBackupFilesDir, ".agent-secret-$alias.bin")
        val trace = File.createTempFile("keys-", ".pcap", context.cacheDir)
        val repo = PacketRepository()
        try {
            context.assets.open("test.pcap").use { input -> trace.outputStream().use { input.copyTo(it) } }
            repo.openFile(trace.absolutePath).getOrThrow()
            val before = repo.currentAnalysisRevision()
            repo.applyProtocolKeys(before.sessionHandle, rows, true, store)
            assertTrue(repo.currentAnalysisRevision().dissectionGeneration > before.dissectionGeneration)
            assertTrue(repo.tlsDecryptionConfigured())
            assertTrue(store.read() == rows)
            assertFalse(file.readBytes().decodeToString().contains(secret))
            assertFalse(ProtocolKeyStore.valid(rows[1].toMutableList().apply { set(0, "bad") }))
            repo.closeFile()
            repo.openFile(trace.absolutePath).getOrThrow()
            assertFalse(repo.tlsDecryptionConfigured())
            assertTrue(runCatching { repo.applyProtocolKeys(before.sessionHandle, rows, true, store) }.isFailure)
            assertTrue(store.read() == rows)
        } finally {
            repo.closeFile()
            store.save(emptyList())
            trace.delete()
        }
        assertFalse(file.exists())
    }

    @Test fun pagedColumns() = withTrace { h ->
        assertTrue(NativeEngine.setColumns(h, arrayOf("tcp.srcport", "tcp.dstport")))
        assertTrue(NativeEngine.getPacketSummaries(h, 0, 1).single().columnText.contains("tcp.srcport=40000"))
        assertFalse(NativeEngine.setColumns(h, arrayOf("tcp.nonexistent")))
        assertFalse(NativeEngine.setColumns(h, Array(7) { "frame.number" }))
        assertTrue(NativeEngine.getPacketSummaries(h, 0, 1).single().columnText.contains("tcp.srcport=40000"))
        assertTrue(NativeEngine.setColumns(h, emptyArray()))
        assertEquals("", NativeEngine.getPacketSummaries(h, 0, 1).single().columnText)
    }
}
