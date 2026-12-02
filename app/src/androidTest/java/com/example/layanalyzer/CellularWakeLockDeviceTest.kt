package com.example.layanalyzer

import android.app.ActivityManager
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.CellularConversionService
import com.example.layanalyzer.capture.cellular.CellularRecordParser
import com.example.layanalyzer.capture.cellular.CellularWakeLocks
import com.example.layanalyzer.capture.cellular.LteFullFixtures
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

/** Synthetic local data; starts only the conversion FGS, with no modem helper or Activity. */
class CellularWakeLockDeviceTest {
    private fun activeConversionLocks(): Int {
        val shell = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand("dumpsys power")
        return ParcelFileDescriptor.AutoCloseInputStream(shell).bufferedReader().use { reader ->
            val locks = reader.readLines().filter { "PARTIAL_WAKE_LOCK" in it && CellularWakeLocks.CONVERSION_TAG in it }
            assertTrue("Conversion lock disabled by UID state", locks.none { "DISABLED" in it })
            locks.size
        }
    }

    @Suppress("DEPRECATION")
    private fun conversionService(): ActivityManager.RunningServiceInfo? {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val services = context.getSystemService(ActivityManager::class.java).getRunningServices(Int.MAX_VALUE)
        return services.singleOrNull { it.service.className == CellularConversionService::class.java.name }
    }

    private fun assertConversionForeground() {
        assertTrue("Conversion FGS was not confirmed before work", conversionService()?.foreground == true)
    }

    private fun awaitConversionServiceStopped() {
        val deadline = SystemClock.elapsedRealtime() + 3000
        while (conversionService() != null && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(25)
        assertNull("Conversion FGS survived its final lease", conversionService())
    }

    @Test fun contextRepositoryProtectsDirectConversionWithoutCaptureService() {
        val repository = CellularRawRepository(InstrumentationRegistry.getInstrumentation().targetContext)
        val manifest = LteFullFixtures.manifest()
        awaitConversionServiceStopped()
        val baseline = activeConversionLocks()
        try {
            repository.create(manifest).use { writer ->
                writer.append(LteFullFixtures.record(1))
                writer.finish(LteFullFixtures.result(1))
            }
            var parserCalls = 0
            val result = CellularLteConversion(repository, createParser = {
                assertConversionForeground()
                assertEquals(baseline + 1, activeConversionLocks())
                parserCalls++
                CellularRecordParser()
            }).convert(manifest.captureId)
            assertTrue(result.conversionComplete)
            assertEquals(2, parserCalls) // Initial scan and verification replay.
            assertEquals(baseline, activeConversionLocks())
            awaitConversionServiceStopped()
        } finally {
            if (repository.directory(manifest.captureId).exists()) repository.purge(manifest.captureId)
        }
    }

    @Test fun independentScopesAndInvalidInputReleasePlatformLocks() {
        val repository = CellularRawRepository(InstrumentationRegistry.getInstrumentation().targetContext)
        awaitConversionServiceStopped()
        val baseline = activeConversionLocks()
        repository.acquireConversionWakeLock().use {
            assertConversionForeground()
            assertEquals(baseline + 1, activeConversionLocks())
            repository.acquireConversionWakeLock().use { assertEquals(baseline + 2, activeConversionLocks()) }
            // Process the inner lease's asynchronous stop request before asserting
            // that the outer operation still keeps the same service foreground.
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            assertConversionForeground()
            assertEquals(baseline + 1, activeConversionLocks())
        }
        assertEquals(baseline, activeConversionLocks())
        awaitConversionServiceStopped()
        assertThrows(IOException::class.java) { CellularLteConversion(repository).convert("invalid") }
        assertEquals(baseline, activeConversionLocks())
        awaitConversionServiceStopped()
    }
}
