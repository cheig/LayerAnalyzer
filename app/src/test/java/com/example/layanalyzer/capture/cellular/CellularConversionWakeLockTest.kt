package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CellularConversionWakeLockTest {
    @get:Rule val temporary = TemporaryFolder()

    private class Power {
        var held = false
        var acquisitions = 0
        var releases = 0
        fun acquire(): Closeable {
            check(!held)
            held = true
            acquisitions++
            return Closeable { check(held); held = false; releases++ }
        }
    }

    private fun repository(power: Power, io: CellularRawIo = object : CellularRawIo() {
        override fun syncDirectory(directory: File) {}
    }) = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), io, power::acquire)

    private class FailingWakeBackend : CellularWakeLock.Backend {
        override var isHeld = false
        var acquireFailure: RuntimeException? = null
        var releaseFailure: RuntimeException? = null
        var releases = 0
        var renewalCancelled = false
        override fun acquire(timeoutMillis: Long) {
            isHeld = true
            acquireFailure?.let { throw it }
        }
        override fun release() {
            isHeld = false
            releases++
            releaseFailure?.let { throw it }
        }
        fun lease(): Closeable = CellularWakeLock.acquire(this, 1000, { 0L }) { _, _ ->
            Closeable { renewalCancelled = true }
        }
    }

    private fun repository(backend: FailingWakeBackend) = CellularRawRepository(
        temporary.newFolder(), temporary.newFolder(), object : CellularRawIo() {
            override fun syncDirectory(directory: File) {}
        }, backend::lease)

    private fun archive(repository: CellularRawRepository, v4: Boolean): String {
        if (!v4) {
            val manifest = LteFullFixtures.manifest()
            repository.create(manifest).use { writer ->
                writer.append(LteFullFixtures.record(1))
                writer.finish(LteFullFixtures.result(1))
            }
            return manifest.captureId
        }
        val catalog = CellularSubscriptionCatalog.bundled
        val source = catalog.byCode.getValue(0xb0c0).single()
        val request = CellularSubscriptionRequest(catalog, setOf(source.subscriptionId), listOf(source), listOf(source.numericSourceId))
        val id = "cell-full-${java.util.UUID.randomUUID()}"
        repository.create(cellularRawManifestForV5(id, 2, request, LteFullFixtures.clock)).use { writer ->
            writer.capability(CellularV5Capability(listOf(CellularV5Subscription(source.numericSourceId, source.code, 1, 1001))))
            val record = LteFullFixtures.record(1)
            writer.append(CellularV5LogRecord(record.recordId, record.receivedBoottimeNanos, record.code,
                record.flags, record.backend, record.source, source.numericSourceId, record.callbackBytes))
        }
        repository.recover(id)
        return id
    }

    @Test fun v3AndV4HoldThroughScanVerificationAndFinalManifestCommit() {
        for (v4 in listOf(false, true)) {
            val power = Power()
            var checking = false
            var syncs = 0
            val repository = repository(power, object : CellularRawIo() {
                override fun syncDirectory(directory: File) {
                    if (checking) { assertTrue("directory commit lost wake lock", power.held); syncs++ }
                }
                override fun syncManifest(file: FileOutputStream) {
                    if (checking) assertTrue("manifest commit lost wake lock", power.held)
                    super.syncManifest(file)
                }
            })
            val id = archive(repository, v4)
            checking = true
            var parsers = 0
            var cancellationChecks = 0
            val converted = CellularLteConversion(repository, createParser = { manifest ->
                assertTrue("parser/replay lost wake lock", power.held)
                parsers++
                CellularRecordParser(if (manifest.schemaVersion == 4) manifest.subscriptionSnapshot else null)
            }).convert(id, onProgress = { assertTrue(power.held) }, cancelled = {
                assertTrue("verification lost wake lock", power.held)
                cancellationChecks++
                false
            })
            assertTrue(converted.conversionComplete)
            assertTrue(parsers >= if (v4) 1 else 2)
            assertTrue(cancellationChecks > 1 && syncs > 0)
            assertFalse(power.held)
            assertEquals(1, power.acquisitions)
            assertEquals(1, power.releases)
        }
    }

    @Test fun validationCancellationAndIoFailureAllRelease() {
        val invalidPower = Power()
        val invalidRepository = repository(invalidPower)
        assertThrows(IOException::class.java) { CellularLteConversion(invalidRepository).convert("invalid") }
        assertFalse(invalidPower.held)
        assertEquals(1, invalidPower.releases)
        for (v4 in listOf(false, true)) {
            val power = Power()
            var failCommit = false
            val repository = repository(power, object : CellularRawIo() {
                override fun syncDirectory(directory: File) {}
                override fun syncManifest(file: FileOutputStream) {
                    if (failCommit) { assertTrue(power.held); throw IOException("synthetic write failure") }
                    super.syncManifest(file)
                }
            })
            val id = archive(repository, v4)
            assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
                CellularLteConversion(repository).convert(id, cancelled = { assertTrue(power.held); true })
            }.reason)
            assertFalse(power.held)
            failCommit = true
            assertThrows(IOException::class.java) { CellularLteConversion(repository).convert(id) }
            assertFalse(power.held)
            assertEquals(2, power.acquisitions)
            assertEquals(2, power.releases)
        }
    }

    @Test fun wakeAcquireRuntimeFailureBecomesIoAndReleasesPartialAcquisition() {
        for (failure in listOf(SecurityException("permission denied"), IllegalStateException("power service failed"))) {
            val backend = FailingWakeBackend().apply { acquireFailure = failure }
            val repository = repository(backend)
            val error = assertThrows(RawArchiveException::class.java) {
                // Wake acquisition precedes ID validation, which would otherwise yield InvalidFormat.
                CellularLteConversion(repository).convert("invalid")
            }
            assertEquals(RawFailure.Io, error.reason)
            assertFalse(backend.isHeld)
            assertEquals(1, backend.releases)
        }
    }

    @Test fun wakeReleaseRuntimeFailureBecomesIoAfterCommitWithoutLeaking() {
        for (v4 in listOf(false, true)) {
            val backend = FailingWakeBackend().apply { releaseFailure = IllegalStateException("release failed") }
            val repository = repository(backend)
            val id = archive(repository, v4)
            val error = assertThrows(RawArchiveException::class.java) { CellularLteConversion(repository).convert(id) }
            assertEquals(RawFailure.Io, error.reason)
            assertTrue(repository.read(id).conversionComplete)
            assertFalse(backend.isHeld)
            assertTrue(backend.renewalCancelled)
            assertEquals(1, backend.releases)
        }
    }

    @Test fun wakeReleaseFailureDoesNotReplaceTheConversionCancellation() {
        val backend = FailingWakeBackend().apply { releaseFailure = IllegalStateException("release failed") }
        val repository = repository(backend)
        val id = archive(repository, v4 = true)
        val error = assertThrows(RawArchiveException::class.java) {
            CellularLteConversion(repository).convert(id, cancelled = { true })
        }
        assertEquals(RawFailure.Cancelled, error.reason)
        assertSame(backend.releaseFailure, error.suppressed.single())
        assertFalse(backend.isHeld)
        assertTrue(backend.renewalCancelled)
        assertEquals(1, backend.releases)
    }
}
