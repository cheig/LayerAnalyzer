package com.example.layanalyzer

import android.os.Build
import android.os.Process
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.InstalledProbe
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.util.concurrent.TimeUnit

class InstalledCellularProbeTest {
    /** A2 policy: any non-emulator ARM64 build with cellular capture enabled exposes the probe entry. */
    @Test fun arm64BuildSupportsProbeEntryAndRespectsImsFlag() {
        assumeTrue(BuildConfig.CELLULAR_CAPTURE_ENABLED && BuildConfig.BUILD_TYPE != "emulator" &&
            "arm64-v8a" in Build.SUPPORTED_ABIS)
        assertTrue(InstalledProbe.supported)
        assertEquals(BuildConfig.CELLULAR_VENDOR_ACCEPTANCE, InstalledProbe.available)
        if (InstalledProbe.available) {
            assertTrue(InstalledProbe.availableSubscriptionIds.isNotEmpty())
        } else {
            assertTrue(InstalledProbe.fullAvailableItems.isEmpty())
        }
    }

    @Test fun installerOwnedPieRejectsAppUid() {
        assumeTrue(InstalledProbe.supported)
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue(Process.myUid() != 0)
        // No su: exercise the same installed entry and linker without touching DCI.
        val child = ProcessBuilder("/system/bin/linker64", InstalledProbe.executable(app)).start()
        try {
            assertTrue(child.waitFor(5, TimeUnit.SECONDS))
            assertEquals(11, child.exitValue())
            assertEquals(-1, child.inputStream.read())
        } finally {
            child.destroy()
        }
    }
}
