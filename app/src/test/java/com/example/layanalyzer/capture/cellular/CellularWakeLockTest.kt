package com.example.layanalyzer.capture.cellular

import java.io.Closeable
import org.junit.Assert.*
import org.junit.Test

class CellularWakeLockTest {
    private class FakeLock : CellularWakeLock.Backend {
        override var isHeld = false
        var timeoutMillis = 0L
        var acquisitions = 0
        var releases = 0
        var failAcquire = false
        var now = 0L
        var timerCancelled = false
        lateinit var tick: () -> Unit
        override fun acquire(timeoutMillis: Long) {
            acquisitions++
            this.timeoutMillis = timeoutMillis
            isHeld = true
            if (failAcquire) throw IllegalStateException("acquire failed")
        }
        override fun release() { releases++; isHeld = false }
    }

    private fun acquire(backend: FakeLock, maxDurationMillis: Long): CellularWakeLock =
        CellularWakeLock.acquire(backend, maxDurationMillis, { backend.now }) { period, action ->
            assertEquals(CellularWakeLock.RENEW_EVERY_MILLIS, period)
            backend.tick = action
            Closeable { backend.timerCancelled = true }
        }

    @Test fun successfulWorkReleasesExactlyOnce() {
        val backend = FakeLock()
        val lease = acquire(backend, 1234)
        assertEquals(1234L, backend.timeoutMillis)
        assertEquals(42, lease.use { assertTrue(backend.isHeld); 42 })
        lease.close()
        backend.tick() // A callback queued before close must not resurrect the lock.
        assertFalse(backend.isHeld)
        assertTrue(backend.timerCancelled)
        assertEquals(1, backend.acquisitions)
        assertEquals(1, backend.releases)
    }

    @Test fun exceptionAndCancellationReleaseAndPropagate() {
        for (error in listOf(IllegalStateException("failed"),
            java.util.concurrent.CancellationException("cancelled"), AssertionError("fatal"))) {
            val backend = FakeLock()
            val actual = assertThrows(Throwable::class.java) {
                acquire(backend, 1000).use { throw error }
            }
            assertSame(error, actual)
            assertFalse(backend.isHeld)
            assertTrue(backend.timerCancelled)
            assertEquals(1, backend.releases)
        }
    }

    @Test fun platformExpiryDoesNotReacquireOrDoubleRelease() {
        val backend = FakeLock()
        val lease = acquire(backend, 1000)
        backend.isHeld = false // Simulate the platform's timeout while work is stuck.
        lease.close()
        lease.close()
        assertEquals(1, backend.acquisitions)
        assertEquals(0, backend.releases)
    }

    @Test fun failedAcquireCleansUpAPartiallyAcquiredLock() {
        val backend = FakeLock().apply { failAcquire = true }
        assertThrows(IllegalStateException::class.java) { acquire(backend, 1000) }
        assertFalse(backend.isHeld)
        assertEquals(1, backend.releases)
    }

    @Test fun independentAndNestedTasksDoNotReleaseEachOthersLocks() {
        val capture = FakeLock()
        val conversion = FakeLock()
        acquire(capture, 2000).use {
            acquire(conversion, 1000).use {
                assertTrue(capture.isHeld && conversion.isHeld)
            }
            assertTrue(capture.isHeld)
            assertFalse(conversion.isHeld)
        }
        assertFalse(capture.isHeld)
    }

    @Test fun timeoutsAreFiniteAndIncludeCaptureAndProcessing() {
        assertEquals(120 * 60_000L, CellularWakeLocks.CONVERSION_TIMEOUT_MILLIS)
        assertEquals(155 * 60_000L, CellularWakeLocks.captureTimeoutMillis(1800))
        assertEquals(180_000L, CellularWakeLocks.captureTimeoutMillis(1980) - CellularWakeLocks.captureTimeoutMillis(1800))
        assertThrows(IllegalArgumentException::class.java) { CellularWakeLocks.captureTimeoutMillis(0) }
        val backend = FakeLock()
        assertThrows(IllegalArgumentException::class.java) { acquire(backend, 0) }
        assertEquals(0, backend.acquisitions)
    }

    @Test fun longWorkWithoutProgressCallbacksRenewsAcrossManyLeasePeriods() {
        val backend = FakeLock()
        acquire(backend, CellularWakeLocks.CONVERSION_TIMEOUT_MILLIS).use {
            assertEquals(CellularWakeLock.LEASE_MILLIS, backend.timeoutMillis)
            repeat(12) {
                backend.now += CellularWakeLock.RENEW_EVERY_MILLIS
                backend.tick()
                assertTrue(backend.isHeld)
                assertEquals(CellularWakeLock.LEASE_MILLIS, backend.timeoutMillis)
            }
            assertEquals(60 * 60_000L, backend.now)
            assertEquals(13, backend.acquisitions)
        }
        assertFalse(backend.isHeld)
        assertTrue(backend.timerCancelled)
    }

    @Test fun renewalsCannotExtendTheAbsoluteBudget() {
        val backend = FakeLock()
        val lease = acquire(backend, 12 * 60_000L)
        backend.now = 5 * 60_000L
        backend.tick()
        assertEquals(7 * 60_000L, backend.timeoutMillis)
        backend.now = 12 * 60_000L
        backend.tick()
        assertTrue(backend.timerCancelled)
        assertFalse(backend.isHeld)
        backend.now += CellularWakeLock.RENEW_EVERY_MILLIS
        backend.tick()
        lease.close()
        assertEquals(2, backend.acquisitions)
        assertEquals(1, backend.releases)
    }

    @Test fun schedulerAndRenewalFailuresRelease() {
        val initial = FakeLock()
        assertThrows(IllegalStateException::class.java) {
            CellularWakeLock.acquire(initial, 1000, { 0L }) { _, _ -> error("scheduler failed") }
        }
        assertFalse(initial.isHeld)
        assertEquals(1, initial.releases)
        val backend = FakeLock()
        val lease = acquire(backend, CellularWakeLocks.CONVERSION_TIMEOUT_MILLIS)
        backend.now = CellularWakeLock.RENEW_EVERY_MILLIS
        backend.failAcquire = true
        assertThrows(IllegalStateException::class.java) { backend.tick() }
        assertFalse(backend.isHeld)
        assertTrue(backend.timerCancelled)
        lease.close()
        assertEquals(1, backend.releases)
    }

    @Test fun expiryDuringTimerSetupCancelsTheReturnedTimer() {
        val backend = FakeLock()
        val lease = CellularWakeLock.acquire(backend, 1000, { backend.now }) { _, action ->
            backend.now = 1000
            action()
            Closeable { backend.timerCancelled = true }
        }
        assertTrue(backend.timerCancelled)
        assertFalse(backend.isHeld)
        lease.close()
        assertEquals(1, backend.releases)
    }
}
