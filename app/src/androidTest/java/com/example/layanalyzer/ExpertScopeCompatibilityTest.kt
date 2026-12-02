// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ExpertScopeCompatibilityTest {
    @Test fun zeroWindowWarningBelongsToOriginalFrameNotFirstVisibleRow() {
        NativeTestSupport.awaitApplicationEngine()
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val capture = File.createTempFile("expert-scope-", ".pcap", instrumentation.targetContext.cacheDir)
        try {
            instrumentation.context.assets.open("agent_golden/captures/tcp_zero_window.pcap").use { source ->
                capture.outputStream().use { source.copyTo(it) }
            }
            val handle = NativeEngine.openFile(capture.path, null)
            assertNotEquals(NativeEngine.getLastError(), 0L, handle)
            try {
                // In the checked-in golden, frame 6 advertises the zero receive window.
                fun expertFor(filter: String): JSONObject {
                    val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
                    assertTrue(result.toString(), result.getBoolean("success"))
                    val legacy = NativeEngine.getExpertInfoSummary(handle)
                    val id = NativeEngine.registerExpert(handle, 1, filter)
                    assertTrue(id > 0)
                    try {
                        assertEquals(legacy, NativeEngine.getExpertInfoSummaryV2(handle, id, 1))
                        assertEquals(-3, JSONObject(NativeEngine.getExpertInfoSummaryV2(handle, id, 1)).getInt("expertStatus"))
                    } finally { NativeEngine.finishExpertOperation(handle, id) }
                    return JSONObject(legacy)
                }
                val selected = expertFor("frame.number == 6")
                val items = selected.getJSONArray("items")
                assertTrue(items.length() > 0)
                val rows = (0 until items.length()).map(items::getJSONObject)
                assertTrue(rows.all { it.getInt("frameNumber") == 6 })
                // Expert projects the flagged tree nodes in traversal order, not every Wireshark field.
                assertEquals(listOf("tcp", "tcp.analysis", "tcp.analysis.flags"), rows.map { it.getString("filter") })
                assertTrue(rows.all { it.getString("severity") == "warn" })
                assertEquals(1, selected.getInt("warnings")) // Count affected frames, not tree nodes.
                assertEquals(0, selected.getInt("errors"))
                val empty = expertFor("frame.number == 99")
                assertEquals(0, empty.getInt("totalItems"))
                assertEquals(0, empty.getInt("warnings"))
            } finally { NativeEngine.closeFile(handle) }
        } finally { capture.delete() }
    }
}
