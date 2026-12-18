package com.example.layanalyzer.data

import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.RotatingPcapWriter
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.*
import java.util.zip.GZIPOutputStream

class WebCaptureTest {
    @Test fun interleavedStreams() {
        val rows = JSONArray()
        fun add(tcp: Int, stream: Int, response: Int = -1) {
            val data = if (response < 0) JSONObject("""{"method":["GET"],"host":["example.org"],"path":["/a?q=1"],"headers":["Cookie: a=1; b=2"]}""") else JSONObject()
            rows.put(JSONObject().put("data", data).put("frame", rows.length() + 1).put("tcp", tcp)
                .put("source", if (response < 0) 12345 else 443).put("stream", stream).put("status", response))
        }
        add(1,1); add(1,3); add(2,1); add(1,3,404); add(2,1,302); add(1,1,200)
        val result = WebExchange.parse(rows)
        assertEquals(listOf(200,404,302), result.map { it.status })
        assertEquals(2, result.first().request.cookies().size)
        assertTrue(result.first().curl().contains("'http://example.org/a?q=1'"))
        assertEquals(1, JSONObject(result.first().har()).getJSONObject("log").getJSONArray("entries").length())
    }

    @Test fun boundedDecode() {
        val message = WebMessage()
        message.headers += "Content-Encoding" to "gzip"
        GZIPOutputStream(message.bytes).use { it.write("hello".toByteArray()) }
        assertEquals("hello", message.preview().decodeToString())
    }

    @Test fun dsbIsStripped() {
        val pcap = ByteArrayOutputStream()
        RawPcapWriter(pcap).use { it.writeHeader(); it.writePacket(1234, ByteArray(21), 21) }
        val out = ByteArrayOutputStream()
        val writer = SessionPcapng(out)
        writer.keys { it.write(("CLIENT_RANDOM " + "0".repeat(64) + " " + "1".repeat(96) + "\n").toByteArray()) }
        assertEquals(1L, writer.packets(pcap.toByteArray().inputStream(), pcap.size().toLong()) {})
        val raw = ByteArrayOutputStream()
        assertEquals(1L, TlsRawCaptureWriter.copy(out.toByteArray().inputStream(), raw))
        assertFalse(raw.toString("ISO-8859-1").contains("CLIENT_RANDOM"))
        System.getenv("TEST_WEB_PCAP_DIR")?.let { File(it, "synthetic.pcapng").writeBytes(out.toByteArray()) }
    }

    @Test fun ringRebasesAndKeepsOpenLease() {
        val directory = kotlin.io.path.createTempDirectory().toFile()
        try {
            RotatingPcapWriter(File(directory, "test.pcap"), 44, ringSegments = 2).use { writer ->
                writer.writePacket(123, ByteArray(4) { 1 }, 4)
                val (lease, part) = writer.snapshot().single()
                lease.use {
                    repeat(5) { writer.writePacket(123, ByteArray(4), 4) }
                    assertEquals(44L, part.byteLength)
                    assertEquals(1.toByte(), it.readBytes().last())
                    assertEquals(listOf("test-part-005.pcap", "test-part-006.pcap"), writer.segmentFiles().map(File::getName))
                }
                assertFalse(File(directory, "test.pcap").exists())
            }
        } finally { directory.deleteRecursively() }
    }
}
