// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.LacdArchive
import java.io.File
import java.security.MessageDigest
import org.json.JSONObject
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Opt-in offline comparison; the host stages only the explicitly selected capture in private cache. */
@RunWith(AndroidJUnit4::class)
class CellularNetworkCaptureAcceptanceTest {
    @Test fun verifyExplicitOfflineCapture() {
        val stage = InstrumentationRegistry.getArguments().getString("CELL_X07_STAGE").orEmpty()
        assumeTrue(stage.isNotEmpty())
        verify(Regex("cache/cell-x07-[a-f0-9]{32}").matches(stage), "invalid staging directory")
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir.canonicalFile
        val directory = File(cache, stage.substringAfter('/'))
        verify(directory.canonicalFile == directory, "invalid staging directory")
        fun input(name: String) = File(directory, name).also {
            verify(it.canonicalFile == it && it.isFile, "missing or invalid staged file")
        }
        val capture = input("capture.pcap")
        val expectedFile = input("expected.json")
        verify(capture.length() in 1L..64 * 1024 * 1024, "invalid capture size")
        verify(expectedFile.length() in 1L..8 * 1024 * 1024, "invalid manifest size")
        val expected = JSONObject(expectedFile.readText())
        val hash = expected.getString("sha256")
        verify(LacdArchive.sha256(capture) == hash, "capture digest mismatch")
        val frames = expected.getJSONArray("frames")
        verify(frames.length() in 1..10_000, "invalid frame count")
        NativeTestSupport.awaitApplicationEngine()
        val handle = NativeEngine.openFile(capture.path, null)
        verify(handle != 0L, "cannot open capture")
        try {
            verify(NativeEngine.getFrameCount(handle) == frames.length(), "frame count mismatch")
            val digest = MessageDigest.getInstance("SHA-256")
            for (offset in 0 until frames.length() step 50) {
                val count = minOf(50, frames.length() - offset)
                val page = NativeEngine.getPacketSummaries(handle, offset, count)
                verify(page.size == count, "summary page size mismatch", offset + 1)
                page.forEachIndexed { local, summary ->
                    val index = offset + local
                    val number = index + 1
                    val reference = frames.getJSONObject(index)
                    verify(summary.num == number, "frame order mismatch", number)
                    verify(summary.interfaceId == reference.getInt("id"), "interface ID mismatch", number)
                    val name = summary.interfaceName.ifEmpty { if (summary.interfaceId >= 0) "unknown" else "" }
                    verify(name == reference.getString("name"), "interface name mismatch", number)
                    val bytes = NativeEngine.getPacketBytes(handle, index)
                    val hex = digest.digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    verify(bytes.size == reference.getInt("caplen") && hex == reference.getString("sha256"),
                        "captured bytes mismatch", number)
                    val detail = JSONObject(NativeEngine.getPacketDetails(handle, index))
                    verify(detail.optBoolean("success") && detail.optInt("frameNumber") == number,
                        "detail unavailable", number)
                    val roots = detail.getJSONArray("children")
                    val frame = (0 until roots.length()).map { roots.getJSONObject(it) }
                        .firstOrNull { it.optString("id") == "frame" }
                    verify(frame != null, "missing frame tree", number)
                    val fields = requireNotNull(frame).getJSONArray("children")
                    val values = (0 until fields.length()).map { fields.getJSONObject(it) }
                        .associate { it.optString("id") to it.optString("filterValue") }
                    verify(values["frame.encap_type"]?.toIntOrNull() == reference.getInt("encap"),
                        "encapsulation mismatch", number)
                    verify(values["frame.len"]?.toIntOrNull() == reference.getInt("len") &&
                        values["frame.cap_len"]?.toIntOrNull() == reference.getInt("caplen"),
                        "frame length mismatch", number)
                    val time = reference.getString("time")
                    val epoch = values["frame.time_epoch"].orEmpty()
                    verify(if (time.isEmpty()) epoch.isEmpty() else
                        time.toBigDecimalOrNull()?.let { epoch.toBigDecimalOrNull()?.compareTo(it) == 0 } == true,
                        "absolute timestamp mismatch", number)
                }
            }
            val matches = expected.getJSONArray("matches")
            val filter = JSONObject(NativeEngine.applyDisplayFilter(handle, expected.getString("filter")))
            verify(filter.optBoolean("success") && filter.optInt("count") == matches.length(), "protocol fields mismatch")
            val summaries = NativeEngine.getPacketSummaries(handle, 0, matches.length())
            verify(summaries.map { it.num } == (0 until matches.length()).map(matches::getInt),
                "filtered frame order mismatch")
        } finally {
            NativeEngine.closeFile(handle)
        }
        verify(LacdArchive.sha256(capture) == hash, "staged capture was modified")
    }

    private fun verify(ok: Boolean, label: String, frame: Int? = null) {
        if (!ok) throw AssertionError("X07: $label" + if (frame != null) " at frame $frame" else "")
    }
}
