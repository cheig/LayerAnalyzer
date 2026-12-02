package com.example.layanalyzer

import android.graphics.Bitmap
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import com.example.layanalyzer.ui.components.CellularCaptureFooter
import com.example.layanalyzer.ui.components.CellularFullResultSummary
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class CellularLongCaptureUiTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun stopIsReplacedByProgressBeforeStartBecomesAvailableAgain() {
        val state = mutableStateOf(FullCaptureProgress(FullCapturePhase.Capturing))
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        fun label(id: Int, vararg args: Any) = context.getString(id, *args)
        fun showing(id: Int, vararg args: Any) = compose.onNodeWithText(label(id, *args)).assertIsDisplayed()
        fun change(phase: FullCapturePhase, count: Long? = null) = compose.runOnIdle {
            state.value = state.value.copy(phase = phase, conversionProcessed = count)
        }
        compose.setContent { LayerAnalyzerTheme {
            Surface(Modifier.fillMaxSize()) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.BottomCenter) {
                    CellularCaptureFooter(state.value, canStart = true,
                        onStop = { state.value = state.value.copy(phase = FullCapturePhase.Stopping) }, onStart = {})
                }
            }
        } }
        compose.onNodeWithText(label(R.string.stop)).performClick()
        showing(R.string.cell_stopping)
        compose.onNodeWithText(label(R.string.stop)).assertDoesNotExist()
        compose.onNodeWithText(label(R.string.start)).assertDoesNotExist()
        screenshot("05-stopping")
        change(FullCapturePhase.Archiving)
        showing(R.string.cell_full_archiving)
        compose.onNodeWithText(label(R.string.start)).assertDoesNotExist()
        screenshot("06-archiving")
        change(FullCapturePhase.Converting, 0)
        showing(R.string.cell_full_processing_count, 0L, 0L)
        compose.runOnIdle {
            state.value = state.value.copy(conversionProcessed = 10_000, manifest = manifest(42_423))
        }
        showing(R.string.cell_full_processing_count, 10_000L, 42_423L)
        compose.onNodeWithText(label(R.string.stop)).assertDoesNotExist()
        compose.onNodeWithText(label(R.string.start)).assertDoesNotExist()
        screenshot("07-processing")
        change(FullCapturePhase.Converting)
        showing(R.string.cell_full_verifying)
        compose.onNodeWithText(label(R.string.start)).assertDoesNotExist()
        screenshot("08-verifying")
        change(FullCapturePhase.Ready)
        compose.onNodeWithText(label(R.string.start)).assertIsEnabled()
        screenshot("09-ready")
    }

    @Test fun parsedSummaryKeepsProtocolFramesStructuredAndIncompleteCountsDistinct() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val result = manifest(12).copy(schemaVersion = 4, conversion = RawConversion(
            state = "complete", processedRecords = 12, convertedRecords = 8,
            frameCount = 3, structuredRecordCount = 10), undecodedRecords = 4)
        compose.setContent { LayerAnalyzerTheme {
            Surface(Modifier.fillMaxSize()) {
                Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    CellularFullResultSummary(result)
                }
            }
        } }
        compose.onNodeWithText(context.getString(R.string.cell_full_summary, 12L, 3L)).assertIsDisplayed()
        compose.onNodeWithText(context.getString(R.string.cell_full_structured_summary, 10L, 8L, 4L)).assertIsDisplayed()
        compose.onNodeWithText(context.getString(R.string.cell_full_parsed_scope)).assertIsDisplayed()
        screenshot("14-parsed-summary")
    }

    private fun screenshot(name: String) = CellularUiScreenshots.capture(name) {
        compose.onRoot().captureToImage().asAndroidBitmap()
    }

    private fun manifest(records: Long) = CellularRawManifest(
        "cell-full-00000000-0000-0000-0000-000000000001", 2, emptyList(), RawClock(0, 0),
        rawSegments = listOf(RawSegment("synthetic.lacd", 0, 1, records, records, 0, 0, null, "closed")))
}

/** Opt-in device screenshots shared by the four cellular UI regression classes. */
internal object CellularUiScreenshots {
    fun capture(name: String, captureBitmap: (() -> Bitmap)? = null) {
        if (InstrumentationRegistry.getArguments().getString("cellularLiveScreenshots") != "true") return
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val bitmap = if (captureBitmap != null) captureBitmap() else {
            instrumentation.uiAutomation.waitForIdle(300, 5_000)
            requireNotNull(instrumentation.uiAutomation.takeScreenshot())
        }
        try {
            val directory = File(instrumentation.targetContext.getExternalFilesDir(null), "cellular-ui-qa").apply { mkdirs() }
            File(directory, "$name.png").outputStream().use {
                assertTrue(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it))
            }
        } finally {
            bitmap.recycle()
        }
    }
}
