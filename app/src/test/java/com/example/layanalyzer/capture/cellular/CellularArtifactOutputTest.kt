package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.CaptureOwnership
import com.example.layanalyzer.capture.tls.TlsAssetErrorCode
import com.example.layanalyzer.data.*
import com.example.layanalyzer.model.*
import java.io.File
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CellularArtifactOutputTest {
    @get:Rule val temp = TemporaryFolder()
    private val repo get() = CaptureArtifactRepository(temp.root)
    private fun result(total: Long, ims: Long) = CellularSessionResult(ProbeState.Stopped, null,
        CellularCounters(total, 0, 0, 0, 0, 0, 0, total, ims), false)
    private fun read(id: String) = (repo.read(id) as CaptureArtifactState.Present).manifest

    @Test fun profilesRotateReopenAndKeepIndependentHistory() {
        for (profile in CellularProfile.entries) {
            val ims = profile != CellularProfile.Lte
            CellularArtifactOutput(repo, profile, ims, 1000, 0, segmentLimit = 100).use { out ->
                out.subscribed(Capability(profile.mask, if (profile.mask and 1 != 0) 1001 else 0, if (ims) 1001 else 0))
                if (profile != CellularProfile.Ims) out.append(1, byteArrayOf(1, 2))
                if (ims) out.append(2, SipSummary.fromWire(180))
                val total = if (profile == CellularProfile.Both) 2L else 1L
                assertEquals(total, out.finish(result(total, if (ims) 1 else 0), false))
                val m = read(out.id)
                assertEquals(total.toInt(), m.segments.size)
                assertTrue(m.captureIsComplete); assertEquals(CaptureTlsAssets(), m.tls)
                assertEquals(PacketVantage.ModemDiag, m.packetVantage)
                val merged = repo.openForAnalysis(out.id) as CaptureAnalysisSource.Merged
                assertEquals(total, merged.totalFrames)
                assertEquals(ims, repo.analysisFile(out.id).readBytes().toString(Charsets.ISO_8859_1).contains("X-LayerAnalyzer-Representation: summary"))
                assertEquals(total, m.segments.sumOf { it.frameCount })
            }
        }
        assertEquals(3, repo.cellularHistory().size)
    }

    @Test fun mixedProfileWithOnlyOneLayerDoesNotInventTheOther() {
        for (partial in listOf(false, true)) CellularArtifactOutput(repo, CellularProfile.Both, true, 0, 0).use { out ->
            out.subscribed(Capability(3, 1001, if (partial) 1002 else 1001))
            out.append(0, byteArrayOf(1))
            val final = result(1, 0).copy(state = if (partial) ProbeState.PartialStopped else ProbeState.Stopped)
            assertEquals(1L, out.finish(final, false))
            val m = read(out.id)
            assertEquals(!partial, m.captureIsComplete); assertFalse(m.interrupted)
            assertEquals(0L, m.cellular!!.counters!!["imsReceived"])
        }
    }

    @Test fun historyFiltersSelectedItemsSeparatelyFromPersistedItems() {
        CellularArtifactOutput(repo, CellularProfile.Both, false, 1000, 0).use { out ->
            out.subscribed(Capability(3, 1001, 1001))
            out.append(1, byteArrayOf(1)); out.append(2, SipSummary.fromWire(180))
            out.finish(result(2, 1), false)
        }
        val row = repo.cellularHistory().single()
        val recent = row.copy(displayName = "recent", cellular = null, openedAtMillis = Long.MAX_VALUE, hasSavedWorkspace = true)
        val merged = mergeCaptureHistory(listOf(recent), listOf(row)).single()
        assertTrue(merged.hasSavedWorkspace); assertEquals(Long.MAX_VALUE, merged.openedAtMillis)
        assertTrue(merged.matchesHistory(CellularItem.ImsCallEvent, false))
        assertFalse(merged.matchesHistory(CellularItem.ImsCallEvent, true))
        assertTrue(merged.matchesHistory(CellularItem.LteBroadcast, true))
        assertTrue(merged.matchesHistory(null, true))
        assertFalse(recent.matchesHistory(null, true)); assertTrue(recent.matchesHistory(null, false))
    }

    @Test fun recoveredMixedCaptureWithNoFinalCountersHasNoInventedBreakdown() {
        val out = CellularArtifactOutput(repo, CellularProfile.Both, true, 1000, 0, segmentLimit = 100)
        out.use {
            it.subscribed(Capability(3, 1001, 1001))
            it.append(1, byteArrayOf(1)); it.append(2, SipSummary.fromWire(180))
        }
        repo.storeRecovered(repo.recoverPackets(read(out.id)))
        val row = repo.cellularHistory().single()
        assertTrue(row.matchesHistory(null, true))
        val history = requireNotNull(row.cellular)
        assertTrue(history.interrupted); assertFalse(history.complete)
        assertEquals(2, history.segments.size)
        for (item in CellularItem.entries) {
            assertTrue(row.matchesHistory(item, false)); assertFalse(row.matchesHistory(item, true))
            assertNull(history.savedBySelectedItem[item])
        }
    }

    @Test fun quotaPreservesCompletePrefixAndReportsStorageLossSeparately() {
        CellularArtifactOutput(repo, CellularProfile.Both, false, 0, 0, quota = 100).use { out ->
            out.subscribed(Capability(3, 1001, 1001))
            out.append(1, SipSummary.fromWire(1)); out.append(2, byteArrayOf(3))
            assertThrows(CellularSizeLimit::class.java) { out.append(3, byteArrayOf(4)) }
            assertEquals(1L, out.finish(result(3, 1), true))
            val m = read(out.id)
            assertFalse(m.complete); assertTrue(m.interrupted); assertTrue(m.finalized)
            val counters = requireNotNull(m.cellular?.counters)
            assertEquals(1L, counters["privacySkipped"])
            assertEquals(1L, counters["storageSkipped"])
            assertEquals(1L, (repo.openForAnalysis(out.id) as CaptureAnalysisSource.Merged).totalFrames)
        }
    }

    @Test fun silenceAndCountsOnlyNeverCreateEmptyFiles() {
        for (observed in 0..1) CellularArtifactOutput(repo, CellularProfile.Ims, false, 0, 0).use { out ->
            out.subscribed(Capability(2, 0, 1001))
            repeat(observed) { out.append(1, SipSummary.fromWire(180)) }
            assertEquals(0, out.finish(result(observed.toLong(), observed.toLong()), false))
            assertFalse(repo.captureDirectory(out.id).exists())
        }
    }

    @Test fun journalCanRecoverTruncatedLastRecordButNeverAsComplete() {
        val out = CellularArtifactOutput(repo, CellularProfile.Lte, false, 0, 0)
        out.subscribed(Capability(1, 1001, 0)); out.append(1, byteArrayOf(1)); out.close() // no final commit
        val m = read(out.id)
        assertFalse(m.finalized); assertTrue(repo.cellularHistory().isEmpty())
        val file = repo.resolveSegment(out.id, m.segments.single())
        val length = file.length(); file.appendBytes(byteArrayOf(1, 2, 3))
        repo.storeRecovered(repo.recoverPackets(m))
        assertEquals(length, file.length()); assertTrue(read(out.id).interrupted)
        assertEquals(1, repo.cellularHistory().single().frameCount)
    }

    @Test fun schemaVersionModeAndPrivacyBoundariesAreStrict() {
        val id = "cell-test"
        val m = CaptureArtifactManifest(id, 2, CaptureMode.CellularSignaling, PacketVantage.ModemDiag,
            cellular = CellularManifestInfo("lte", listOf(0xB0C0), false))
        repo.writeUnfinalized(m)
        repo.legacyCaptureFile(id).writeText("fixture")
        repo.manifestFile(id).writeText(repo.encode(m).put("schemaVersion", 3).toString())
        assertEquals(CaptureArtifactState.Corrupt(id, TlsAssetErrorCode.UNSUPPORTED_VERSION), repo.read(id))
        val mutations = listOf<(JSONObject) -> Unit>(
            { it.put("schemaVersion", 1); it.remove("cellular") },
            { it.put("packetVantage", "tun_interface") }, { it.getJSONObject("tls").put("enabled", true) },
            { it.getJSONObject("cellular").put("rawSip", "not allowed") },
            { it.getJSONObject("cellular").getJSONArray("subscribedCodes").put(0x156E) })
        mutations.forEach { mutate ->
            repo.manifestFile(id).writeText(repo.encode(m).apply(mutate).toString())
            assertTrue(repo.read(id) is CaptureArtifactState.Corrupt)
        }
    }

    @Test fun competingServicesCannotPreemptOrReleaseEachOther() {
        val vpn = Any(); val cell = Any()
        try {
            assertTrue(CaptureOwnership.acquire(vpn)); assertFalse(CaptureOwnership.acquire(cell))
            CaptureOwnership.release(cell); assertFalse(CaptureOwnership.acquire(cell))
            CaptureOwnership.release(vpn); assertTrue(CaptureOwnership.acquire(cell))
            assertFalse(CaptureOwnership.acquire(vpn))
        } finally { CaptureOwnership.release(cell); CaptureOwnership.release(vpn) }
    }
}
