package com.example.layanalyzer.ui.components

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import com.example.layanalyzer.model.PacketColorRule
import org.junit.Assert.*
import org.junit.Test

class PacketColorTest {
    @Test fun roundTripAndContrast() {
        val rules = PacketColorRule.presets.values.flatten() + PacketColorRule("a", "tcp", "#090909", "#111111", false)
        assertEquals(rules, PacketColorRule.decode(PacketColorRule.encode(rules)))
        for (surface in listOf(Color.White, Color.Black)) for (rule in rules) {
            val (bg, fg) = rule.palette(surface)
            val a = bg.luminance() + 0.05f
            val b = fg.luminance() + 0.05f
            assertTrue(maxOf(a, b) / minOf(a, b) >= 4.5f)
        }
    }
}
