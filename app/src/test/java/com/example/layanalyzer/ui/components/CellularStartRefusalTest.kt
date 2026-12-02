package com.example.layanalyzer.ui.components

import com.example.layanalyzer.capture.cellular.FullCapturePhase
import com.example.layanalyzer.capture.cellular.FullCaptureProgress
import com.example.layanalyzer.capture.cellular.LiveSourceTotals
import com.example.layanalyzer.capture.cellular.LteFullFixtures
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

class CellularStartRefusalTest {
    private val saved = FullCaptureProgress(
        phase = FullCapturePhase.Ready, received = 9, archived = 8, manifest = LteFullFixtures.manifest(),
        sourceTotals = mapOf(1 to LiveSourceTotals(9, 8))
    )

    @Test fun lastResultSurvivesAndEachNewRefusalReplacesThePreviousReason() {
        var progress = saved
        for (reason in listOf(FullCapturePhase.NotificationBlocked, FullCapturePhase.Busy,
            FullCapturePhase.Unavailable, FullCapturePhase.RootUnavailable)) {
            progress = progress.withStartRefusal(reason, captureDisabled = false)
            assertEquals(saved, progress.copy(startRefusal = null))
            assertSame(saved.manifest, progress.manifest)
            assertEquals(reason, cellularLiveStatusPhase(progress, vpnCapturing = false, hasSavedCapture = true))
            assertEquals(reason, cellularLiveStatusPhase(progress, vpnCapturing = false, hasSavedCapture = false))
        }
    }

    @Test fun vpnOccupancyDoesNotMaskAnExplicitStartRefusal() {
        assertNull(cellularLiveStatusPhase(saved, vpnCapturing = false, hasSavedCapture = true))
        assertEquals(FullCapturePhase.Busy, cellularLiveStatusPhase(saved, vpnCapturing = true, hasSavedCapture = true))
        val blocked = saved.withStartRefusal(FullCapturePhase.NotificationBlocked, captureDisabled = false)
        assertEquals(FullCapturePhase.NotificationBlocked,
            cellularLiveStatusPhase(blocked, vpnCapturing = true, hasSavedCapture = true))
    }

    @Test fun newRunDoesNotCarryOverRefusalAndActiveRunCannotBeOverwritten() {
        val authorizing = FullCaptureProgress(FullCapturePhase.Authorizing)
        assertNull(authorizing.startRefusal)
        assertSame(authorizing, authorizing.withStartRefusal(FullCapturePhase.Busy, captureDisabled = false))
        assertEquals(FullCapturePhase.Authorizing, cellularLiveStatusPhase(authorizing, vpnCapturing = true, hasSavedCapture = false))
        for (phase in listOf(FullCapturePhase.Capturing, FullCapturePhase.Stopping, FullCapturePhase.Converting)) {
            assertNull(cellularLiveStatusPhase(FullCaptureProgress(phase), vpnCapturing = false, hasSavedCapture = false))
        }
    }

    @Test fun independentFailureStatusNeverHidesCleanupLockoutOrArchiveFailure() {
        val unsafe = saved.copy(phase = FullCapturePhase.CleanupUnknown)
        assertSame(unsafe, unsafe.withStartRefusal(FullCapturePhase.NotificationBlocked, captureDisabled = true))
        for (phase in listOf(FullCapturePhase.CleanupUnknown, FullCapturePhase.SaveFailed,
            FullCapturePhase.Denied, FullCapturePhase.RootUnavailable, FullCapturePhase.DeviceUnsupported,
            FullCapturePhase.IncompatibleHelper)) {
            assertEquals(phase, cellularLiveStatusPhase(saved.copy(phase = phase), vpnCapturing = true, hasSavedCapture = true))
        }
    }
}
