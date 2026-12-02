package com.example.layanalyzer

import android.accessibilityservice.AccessibilityService
import android.app.Activity
import android.content.Intent
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.core.app.ActivityOptionsCompat
import androidx.core.content.FileProvider
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.LteFullFixtures
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.ui.components.CellularSessionExportDialog
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.io.File
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import org.junit.Assert.*
import org.junit.Assume.assumeFalse
import org.junit.Rule
import org.junit.Test

class CellularSessionExportUiTest {
    @get:Rule(order = 0) val foreground = DeviceUiForegroundRule()
    @get:Rule(order = 1) val compose = createAndroidComposeRule<ComponentActivity>()

    private fun label(res: Int, vararg args: Any) = compose.activity.getString(res, *args)
    private fun text(res: Int) = compose.onNodeWithText(label(res))
    private fun selectOption(res: Int) = text(res).performScrollTo().assertIsDisplayed()
        .performSemanticsAction(SemanticsActions.OnClick)

    private fun assertActions() {
        text(R.string.cell_transfer_sensitive_warning).assertIsDisplayed()
        text(R.string.close).assertIsDisplayed().assertIsEnabled()
        text(R.string.cell_transfer_choose_location).assertIsDisplayed().assertIsEnabled()
    }

    @Test fun allFormatsExplainTheirContentsAndKeepBothActionsVisible() {
        val manifest = LteFullFixtures.manifest()
        val open = mutableStateOf(true)
        compose.setContent { LayerAnalyzerTheme {
            Box(Modifier.fillMaxSize().testTag("export-host")) {
                if (open.value) CellularSessionExportDialog(manifest.captureId, "U08 synthetic") { open.value = false }
            }
        } }
        val formats = mapOf(
            R.string.cell_transfer_upper to R.string.cell_transfer_upper_contents,
            R.string.cell_transfer_gsmtap to R.string.cell_transfer_gsmtap_contents,
            R.string.cell_transfer_mixed to R.string.cell_transfer_mixed_contents,
            R.string.cell_transfer_structured to R.string.cell_transfer_structured_contents,
            R.string.cell_transfer_bundle to R.string.cell_transfer_bundle_contents
        )
        formats.forEach { (format, contents) ->
            selectOption(format)
            text(format).assertIsSelected()
            val description = if (format == R.string.cell_transfer_bundle) label(contents)
                else label(R.string.cell_transfer_without_raw_archive, label(contents))
            compose.onNodeWithText(description, useUnmergedTree = true).performScrollTo().assertIsDisplayed()
            assertActions()
        }
        CellularUiScreenshots.capture("u08-zip")
        text(R.string.cell_transfer_filter).assertDoesNotExist()
        text(R.string.cell_transfer_include_mixed).assertIsOff()
        selectOption(R.string.cell_transfer_include_mixed)
        text(R.string.cell_transfer_include_mixed).assertIsOn()
        assertActions()
        selectOption(R.string.cell_transfer_upper)
        text(R.string.cell_transfer_include_mixed).assertDoesNotExist()
        text(R.string.cell_transfer_filter).assertIsOff()
        selectOption(R.string.cell_transfer_filter)
        text(R.string.cell_transfer_filter).assertIsOn()
        text(R.string.cell_transfer_edit_filter).performScrollTo().assertIsDisplayed()
        assertActions()
        text(R.string.close).performClick()
        text(R.string.cell_transfer_export).assertDoesNotExist()
    }

    @Test fun readableOnlyRequiresAConfirmedDestinationAndWritesOnlyToThatFile() {
        val context = compose.activity.applicationContext
        val repository = CellularRawRepository(context)
        val manifest = LteFullFixtures.manifest()
        val source = LteFullFixtures.record()
        val exports = File(context.filesDir, "exports").apply { mkdirs() }
        val outputDir = Files.createTempDirectory(exports.toPath(), "u08-test-").toFile()
        val output = File(outputDir, "selected.pcap")
        val picker = RecordingPicker()
        try {
            repository.create(manifest).use { writer ->
                writer.append(source)
                writer.finish(LteFullFixtures.result(1))
            }
            val owner = object : ActivityResultRegistryOwner { override val activityResultRegistry = picker }
            compose.setContent { LayerAnalyzerTheme {
                CompositionLocalProvider(LocalActivityResultRegistryOwner provides owner) {
                    CellularSessionExportDialog(manifest.captureId, "U08 synthetic", pcapOnly = true) {}
                }
            } }
            text(R.string.cell_full_export).assertIsDisplayed()
            text(R.string.cell_transfer_structured).assertDoesNotExist()
            text(R.string.cell_transfer_bundle).assertDoesNotExist()
            assertActions()
            CellularUiScreenshots.capture("u08-readable")
            compose.runOnIdle { assertNull(picker.intent) }
            assertFalse(output.exists())

            val destination = Intent().setData(FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", output))
            text(R.string.cell_transfer_choose_location).performClick().assertIsNotEnabled()
            compose.runOnIdle {
                val intent = checkNotNull(picker.intent)
                assertEquals(Intent.ACTION_CREATE_DOCUMENT, intent.action)
                assertTrue(intent.hasCategory(Intent.CATEGORY_OPENABLE))
                assertEquals("application/vnd.tcpdump.pcap", intent.type)
                assertEquals("U08 synthetic-upper-pdu.pcap", intent.getStringExtra(Intent.EXTRA_TITLE))
                // Even a provider returning a URI on cancellation has not authorized a write.
                picker.result(Activity.RESULT_CANCELED, destination)
            }
            assertActions()
            assertFalse(output.exists())
            text(R.string.cell_transfer_choose_location).performClick()
            compose.runOnIdle { picker.result(Activity.RESULT_OK, destination) }
            compose.waitUntil(10_000) {
                compose.onAllNodesWithText(label(R.string.cell_full_export_saved)).fetchSemanticsNodes().isNotEmpty()
            }
            text(R.string.cell_full_export_saved).performScrollTo().assertIsDisplayed()
            val bytes = ByteBuffer.wrap(output.readBytes()).order(ByteOrder.LITTLE_ENDIAN)
            assertTrue(bytes.limit() > 40)
            assertEquals(252, bytes.getInt(20)) // LINKTYPE_WIRESHARK_UPPER_PDU
            assertArrayEquals(source.callbackBytes, repository.page(manifest.captureId).single().callbackBytes)
        } finally {
            outputDir.deleteRecursively()
            repository.purge(manifest.captureId)
        }
    }

    @Test fun closingTheSystemPickerReturnsToTheExportDialog() {
        val pickerPackage = InstrumentationRegistry.getArguments().getString("u08SystemPickerPackage").orEmpty()
        assumeFalse("Specify the system document picker package for this device", pickerPackage.isEmpty())
        val hostPackage = compose.activity.packageName
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        val manifest = LteFullFixtures.manifest()
        compose.setContent { LayerAnalyzerTheme {
            CellularSessionExportDialog(manifest.captureId, "U08 synthetic", pcapOnly = true) {}
        } }
        text(R.string.cell_transfer_choose_location).performClick()
        fun resumedPackage(): String? = automation.executeShellCommand("dumpsys activity activities").use { descriptor ->
            FileInputStream(descriptor.fileDescriptor).bufferedReader().useLines { lines ->
                val activity = lines.firstOrNull {
                    val line = it.trimStart()
                    line.startsWith("mResumedActivity:") || line.startsWith("topResumedActivity=")
                }
                activity?.let { Regex("\\bu\\d+ ([\\w.]+)/").find(it)?.groupValues?.get(1) }
            }
        }
        // The active accessibility root can be stale, and a focused Compose
        // dialog window need not include its owner's package in dumpsys window.
        compose.waitUntil(10_000) { resumedPackage() == pickerPackage }
        // Only return from the picker; never choose or overwrite a user document.
        assertTrue(automation.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK))
        compose.waitUntil(10_000) { resumedPackage() == hostPackage }
        assertActions()
    }

    private class RecordingPicker : ActivityResultRegistry() {
        private var request = 0
        var intent: Intent? = null
            private set

        override fun <I, O> onLaunch(
            requestCode: Int,
            contract: ActivityResultContract<I, O>,
            input: I,
            options: ActivityOptionsCompat?
        ) {
            request = requestCode
            intent = input as Intent
        }

        fun result(code: Int, data: Intent) { check(dispatchResult(request, code, data)) }
    }
}
