// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.example.layanalyzer.model.AnalyzerPreferences
import com.example.layanalyzer.ui.components.ProtocolSettingsDialog
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolSettingsUiTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun searchToggleAndApply() {
        NativeTestSupport.awaitApplicationEngine()
        var result: AnalyzerPreferences? = null
        compose.setContent {
            LayerAnalyzerTheme {
                ProtocolSettingsDialog(AnalyzerPreferences(), 0, false, { _, _, _ -> }, { result = it }, {})
            }
        }
        fun label(id: Int) = compose.onNodeWithText(compose.activity.getString(id))
        compose.waitUntil(15000) { compose.onAllNodes(hasSetTextAction()).fetchSemanticsNodes().isNotEmpty() }
        compose.onNode(hasSetTextAction()).performTextInput("http")
        compose.onNode(isToggleable() and hasText("http")).assertIsOn().performClick().assertIsOff()
        label(R.string.protocol_prefs).performClick()
        label(R.string.protocol_relative).assertIsDisplayed()
        label(R.string.protocol_tables).performClick()
        label(R.string.protocol_import).performScrollTo().assertIsDisplayed()
        label(R.string.apply).performClick()
        compose.runOnIdle { assertEquals(false, result?.protocolFlags?.get("p:http")) }
    }
}
