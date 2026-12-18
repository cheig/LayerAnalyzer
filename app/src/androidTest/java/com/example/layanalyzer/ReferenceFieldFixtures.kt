package com.example.layanalyzer

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.data.ProtocolTreeJson
import com.example.layanalyzer.data.reference.download.finishSha256
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import com.example.layanalyzer.model.ProtocolNode
import java.io.File
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

internal fun referenceTrees(
    count: Int,
    recordHash: (String) -> Unit,
    linkType: RawPcapWriter.LinkType = RawPcapWriter.LinkType.Raw,
    packets: (RawPcapWriter) -> Unit
): List<ProtocolNode> {
    NativeTestSupport.awaitApplicationEngine()
    val context = InstrumentationRegistry.getInstrumentation().targetContext
    val trace = File.createTempFile("reference-fields-", ".pcap", context.cacheDir)
    try {
        RawPcapWriter(trace.outputStream().buffered()).use { writer ->
            writer.writeHeader(linkType)
            packets(writer)
        }
        recordHash(MessageDigest.getInstance("SHA-256").apply { update(trace.readBytes()) }.finishSha256())
        val handle = NativeEngine.openFile(trace.absolutePath, null)
        check(handle > 0)
        return try {
            (0 until count).map { ProtocolTreeJson.parse(JSONObject(NativeEngine.getPacketDetails(handle, it))) }
        } finally {
            NativeEngine.closeFile(handle)
        }
    } finally {
        trace.delete()
    }
}

internal fun recordReferenceFields(
    protocol: String,
    names: List<String>,
    evidence: JSONObject,
    trees: List<ProtocolNode>,
    expectedCount: (String, Int) -> Int
) {
    val native = NativeReferenceIdentity.current()
    evidence.put("nativeBuildId", checkNotNull(native.buildId)).put("nativeVersion", native.version)
        .put("abi", Build.SUPPORTED_ABIS.first()).put("api", Build.VERSION.SDK_INT)
    val fields = JSONArray()
    for (name in names) {
        val registration = JSONObject(checkNotNull(NativeEngine.getFieldMeta(name)) { name })
        val hits = JSONArray()
        trees.forEachIndexed { index, tree ->
            val occurrences = referenceFieldOccurrences(tree, name)
            for (occurrence in occurrences) {
                val field = checkNotNull(FieldReferenceContext.from(occurrence,
                    FieldReferenceSource.Frame(index + 1L, 1, 1), native))
                assertEquals(name, protocol, field.protocolFamily)
                assertEquals(name, registration.getString("type"), field.fieldType)
                assertTrue(name, !field.generated)
                hits.put(JSONObject().put("frame", index + 1).put("occurrencePath", field.occurrencePath)
                    .put("semanticParentPath", JSONArray(field.semanticParentPath)))
            }
            val expected = expectedCount(name, index)
            assertEquals("$name frame " + (index + 1), expected, occurrences.size)
        }
        assertTrue(name, hits.length() > 0)
        fields.put(registration.put("occurrences", hits).put("generated", false))
    }
    evidence.put("fields", fields)
    File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "$protocol-fields.json").writeText(evidence.toString(2))
}
