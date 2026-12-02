package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CaptureArtifactRepository
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Test

class CellularIpcTest {
    private fun decode(bytes: ByteArray, profile: CellularProfile = CellularProfile.Lte): CellularIpc =
        CellularIpc(profile).also { it.feed(bytes, bytes.size) { _, _ -> }; it.finish() }

    private fun invalid(bytes: ByteArray) {
        assertThrows(InvalidIpc::class.java) { decode(bytes) }
    }

    @Test fun fragmentedAndCoalescedFramesPreservePduAndCounters() {
        val w = CellularTestWire()
        val bytes = w.ready() + w.cap() + w.rrc() + w.counts(received = 4, rejected = 1, dropped = 2, emitted = 1) + w.end()
        for (split in 0..bytes.size) {
            val parser = CellularIpc(CellularProfile.Lte)
            val pdus = mutableListOf<ByteArray>()
            listOf(bytes.copyOfRange(0, split), bytes.copyOfRange(split, bytes.size)).forEach { part ->
                parser.feed(part, part.size) { kind, payload -> if (kind == 3) pdus.add(payload.copyOfRange(8, payload.size)) }
            }
            parser.finish()
            assertEquals(1L, parser.packets)
            assertEquals(2L, parser.counters?.queueDropped)
            assertArrayEquals(byteArrayOf(1, 2, 3, 4), pdus.single())
        }
        val parser = CellularIpc(CellularProfile.Lte)
        bytes.forEach { parser.feed(byteArrayOf(it), 1) { _, _ -> } }
        parser.finish()
    }

    @Test fun rejectsEveryTruncationWithoutPublishingIncompletePdu() {
        val w = CellularTestWire()
        val prefix = w.ready() + w.cap()
        val pdu = w.rrc()
        for (n in 0 until pdu.size) {
            val parser = CellularIpc(CellularProfile.Lte)
            val bytes = prefix + pdu.copyOf(n)
            parser.feed(bytes, bytes.size) { kind, _ -> assertNotEquals(3, kind) }
            assertThrows(InvalidIpc::class.java) { parser.finish() }
        }
    }

    @Test fun rejectsInvalidHeadersBeforeAllocatingPayload() {
        val base = CellularTestWire().ready()
        for (offset in listOf(0, 4, 5, 10)) {
            invalid(base.copyOf().also { it[offset] = 99 })
        }
        for (length in listOf(-1, Int.MAX_VALUE, 65536, 1)) {
            invalid(base.copyOf().also { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putInt(14, length) })
        }
        val w = CellularTestWire()
        val ready = w.ready()
        val cap = w.cap()
        val tooLarge = ready + cap + w.rrc().copyOf(18).also {
            ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putInt(14, 8 + LteRrcFrame.MAX_PDU + 1)
        }
        assertThrows(InvalidIpc::class.java) {
            CellularIpc(CellularProfile.Lte).feed(tooLarge, tooLarge.size) { _, _ -> }
        }
        invalid(ready + cap.copyOf().also { it[6] = 42 })
        invalid(ready + cap.copyOf().also { it[10] = 0 })
        invalid(ready + w.frame(4))
    }

    @Test fun rejectsOutOfOrderContradictoryAndTrailingFrames() {
        run { val w = CellularTestWire(); invalid(w.ready() + w.rrc()) }
        run { val w = CellularTestWire(); invalid(w.ready() + w.ready()) }
        run { val w = CellularTestWire(); invalid(w.ready() + w.cap() + w.cap()) }
        run { val w = CellularTestWire(); invalid(w.ready() + w.cap(1, 1001, 1001)) }
        run { val w = CellularTestWire(); invalid(w.ready() + w.cap() + w.counts(received = 1) + w.end()) }
        run { val w = CellularTestWire(); invalid(w.ready() + w.cap() + w.counts(received = -1) + w.end()) }
        run { val w = CellularTestWire(); invalid(w.ready() + w.cap() + w.counts(received = Long.MAX_VALUE, rejected = Long.MAX_VALUE, dropped = 1) + w.end()) }
        run { val w = CellularTestWire(); invalid(w.ready() + w.cap() + w.counts(emitted = 1, received = 1) + w.end()) }
        run { val w = CellularTestWire(); invalid(w.ready() + w.cap() + w.counts() + w.end(0, false)) }
        run { val w = CellularTestWire(); invalid(w.ready() + w.cap() + w.counts() + w.end() + byteArrayOf(0)) }
    }

    @Test fun sipRejectsWrongProfileLengthValueTimeAndCounterMismatch() {
        val cases: List<(CellularTestWire) -> ByteArray> = listOf(
            { it.cap(2, 0, 1001) + it.sip(99) },
            { it.cap(2, 0, 1001) + it.sip(700) },
            { it.cap(2, 0, 1001) + it.frame(4, ByteArray(11)) },
            { it.cap(2, 0, 1001) + it.sip(1) + it.frame(4, ByteArray(10).apply { this[8] = 2 }) },
            { it.cap(2, 0, 1001) + it.sip(100) + it.counts(received = 1, emitted = 1, imsReceived = 0) },
            { it.cap(2, 0, 1002) + it.sip(1) }
        )
        fun rejectDuringFeed(bytes: ByteArray, profile: CellularProfile) {
            assertThrows(InvalidIpc::class.java) { CellularIpc(profile).feed(bytes, bytes.size) { _, _ -> } }
        }
        for (body in cases) {
            val w = CellularTestWire()
            rejectDuringFeed(w.ready() + body(w), CellularProfile.Ims)
        }
        val w = CellularTestWire()
        rejectDuringFeed(w.ready() + w.cap() + w.sip(1), CellularProfile.Lte)
        val partial = CellularTestWire().run { ready() + cap(2, 0, 1001) + sip(1).dropLast(1).toByteArray() }
        val parser = CellularIpc(CellularProfile.Ims)
        parser.feed(partial, partial.size) { kind, _ -> assertNotEquals(4, kind) }
        assertThrows(InvalidIpc::class.java) { parser.finish() }
    }

    @Test fun partialAndImsOnlyCarryNoOriginalSip() {
        val w = CellularTestWire()
        val parser = decode(w.ready() + w.cap(3, 1002, 1001) + w.counts(received = 1, ims = 1) + w.end(), CellularProfile.Both)
        assertTrue(parser.capability!!.partial)
        assertEquals(2, parser.capability!!.active)
        assertEquals(1L, parser.counters!!.imsUnclassified)
    }
}

class CellularSessionTest {
    private fun run(fake: FakeCellularTransport, token: CellularRunToken = CellularRunToken(), profile: CellularProfile = CellularProfile.Lte,
                    states: MutableList<ProbeState> = mutableListOf(), output: CellularOutput? = null): CellularSessionResult {
        var time = 0L
        val items = CellularItem.entries.filter { profile.mask and it.bit != 0 }
        val selection = requireNotNull(CellularSelection.resolve(items.map { it.id }, items.toSet()))
        return CellularSession(fake, selection, token, { time }, { time += 1000 }, { states.add(it) }).run(output)
    }

    @get:org.junit.Rule val temp = org.junit.rules.TemporaryFolder()

    @Test fun commitsDrainedRrcOnlyAfterSuccessfulEnd() {
        val dir = temp.root
        val repo = CaptureArtifactRepository(dir)
        val out = CellularArtifactOutput(repo, CellularProfile.Lte, false, 1234L, 234567L)
        val latest = java.io.File(repo.captureDirectory(out.id), "${out.id}.pcap")
        val w = CellularTestWire()
        val f = FakeCellularTransport()
        f.emit(w.ready())
        f.onStart = { f.emit(w.cap()) }
        f.onStop = {
            // A queued record can legitimately arrive *after* Stop.
            f.emit(w.rrc() + w.counts(received = 1, emitted = 1) + w.end()); f.alive = false
        }
        val result = run(f, output = out)
        assertEquals(ProbeState.Stopped, result.state)
        assertEquals(1L, result.persisted)
        val saved = latest.readBytes()
        val b = ByteBuffer.wrap(saved).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(65535, b.getInt(16))
        assertEquals(101, b.getInt(20))
        assertEquals(1, b.getInt(24)); assertEquals(235000, b.getInt(28))
        assertEquals(48, b.getInt(32)); assertEquals(48, b.getInt(36))
        assertEquals(5, saved[80].toInt())
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), saved.copyOfRange(84, saved.size))

        // Dirty/truncated run does not replace the last committed file.
        val broken = FakeCellularTransport(); val w2 = CellularTestWire()
        broken.emit(w2.ready())
        broken.onStart = { broken.emit(w2.cap() + w2.rrc() + w2.rrc().copyOf(19)); broken.alive = false }
        val interrupted = CellularArtifactOutput(repo, CellularProfile.Lte, false, 2000L, 0L)
        val failed = run(broken, output = interrupted)
        assertEquals(ProbeState.PipeFailed, failed.state)
        assertEquals(1L, failed.persisted)
        assertTrue((repo.read(interrupted.id) as com.example.layanalyzer.data.CaptureArtifactState.Present).manifest.interrupted)
        assertArrayEquals(saved, latest.readBytes())
    }

    @Test fun mixedSessionCommitsOnlyAllowedFramesAndCountsSipSeparately() {
        for (save in listOf(false, true)) {
            val w = CellularTestWire(); val f = FakeCellularTransport()
            f.emit(w.ready()); f.onStart = { f.emit(w.cap(3, 1001, 1001)) }
            f.onStop = {
                f.emit(w.rrc() + w.sip(1) + w.sip(200) + w.counts(received = 4, ims = 1, imsReceived = 3, emitted = 3) + w.end())
                f.alive = false
            }
            val dir = temp.newFolder()
            val repo = CaptureArtifactRepository(dir)
            val out = CellularArtifactOutput(repo, CellularProfile.Both, save, 1000L, 0L)
            val result = run(f, profile = CellularProfile.Both, output = out)
            assertEquals(ProbeState.Stopped, result.state)
            assertEquals(2L, result.counters?.imsClassified)
            assertEquals(if (save) 2L else 0L, result.persistedSip)
            assertEquals(1 + result.persistedSip, result.persisted)
            val pcap = (repo.openForAnalysis(out.id) as com.example.layanalyzer.data.CaptureAnalysisSource.Merged).analysisFile
            assertEquals(save, pcap.readBytes().toString(Charsets.ISO_8859_1).contains("X-LayerAnalyzer-Representation: summary"))
        }
    }

    @Test fun burstPreviewIsSampledAndLateStopStillDrains() {
        val gate = CellularRunGate(); val token = requireNotNull(gate.begin())
        val selection = requireNotNull(CellularSelection.resolve(listOf(CellularItem.ImsCallEvent.id), CellularItem.entries.toSet()))
        val wire = CellularTestWire(); val fake = FakeCellularTransport()
        fake.emit(wire.ready())
        fake.onStart = {
            fake.emit(wire.cap(2, 0, 1001))
            repeat(500) { n -> fake.emit(wire.sip(if (n % 2 == 0) 180 else 200)) }
        }
        var time = 0L
        fake.onStop = {
            assertTrue(it); assertEquals(1_799_999L, time)
            fake.emit(wire.sip(699) + wire.counts(received = 501, emitted = 501, imsReceived = 501) + wire.end())
            fake.alive = false
        }
        val states = mutableListOf<ProbeState>(); val previews = mutableListOf<SipSummary>()
        val out = CellularArtifactOutput(CaptureArtifactRepository(temp.root), selection.profile, true, 1000, 0)
        val result = CellularSession(fake, selection, token, { time }, {
            time = 1_799_999L; assertTrue(gate.stop()) // Same run gate as the notification Stop action.
        }, states::add, onSummary = previews::add).run(out)
        assertEquals(ProbeState.Stopped, result.state); assertEquals(501L, result.persistedSip)
        assertEquals(1, states.count { it == ProbeState.Received }); assertEquals(1, fake.stops)
        assertTrue(previews.size in 1..3); assertEquals("699", previews.last().label)
    }

    @Test fun failedSubscriptionsNeverCreatePlaceholderFramesOrHistory() {
        for (active in 0..2) {
            val repo = CaptureArtifactRepository(temp.newFolder())
            val out = CellularArtifactOutput(repo, CellularProfile.Both, true, 1000, 0)
            val w = CellularTestWire(); val fake = FakeCellularTransport()
            fake.emit(w.ready())
            fake.onStart = { profile ->
                assertEquals(3, profile.mask)
                fake.emit(w.cap(3, if (active == 1) 1001 else 1002, if (active == 2) 1001 else 1002))
                if (active == 0) {
                    fake.emit(w.error(3) + w.counts() + w.end(3)); fake.code = 3; fake.alive = false
                }
            }
            fake.onStop = {
                fake.emit(if (active == 1) w.rrc() else w.sip(180))
                fake.emit(w.counts(received = 1, emitted = 1, imsReceived = if (active == 2) 1 else 0) + w.end())
                fake.alive = false
            }
            val result = run(fake, profile = CellularProfile.Both, output = out)
            assertEquals(active, result.capability!!.active)
            if (active == 0) {
                assertEquals(ProbeState.Failed, result.state)
                assertEquals(0L, result.persisted)
                assertFalse(repo.captureDirectory(out.id).exists())
                assertTrue(repo.cellularHistory().isEmpty())
            } else {
                assertEquals(ProbeState.PartialStopped, result.state)
                assertEquals(1L, result.persisted)
                assertEquals(if (active == 2) 1L else 0L, result.persistedSip)
                val m = (repo.read(out.id) as com.example.layanalyzer.data.CaptureArtifactState.Present).manifest
                assertEquals("lte_ims", m.cellular!!.profile)
                assertEquals(listOf(if (active == 1) 0xB0C0 else 0x156E), m.cellular!!.subscribedCodes)
            }
        }
    }

    @Test fun fileErrorStopsHelperAndReportsNoPersistedFrames() {
        val f = FakeCellularTransport(); val w = CellularTestWire()
        f.emit(w.ready()); f.onStart = { f.emit(w.cap() + w.rrc()) }
        f.onStop = { f.emit(w.counts(received = 1, emitted = 1) + w.end()); f.alive = false }
        val result = run(f, output = CellularArtifactOutput(CaptureArtifactRepository(temp.newFile()), CellularProfile.Lte, false, 0L, 0L))
        assertEquals(ProbeState.SaveFailed, result.state)
        assertEquals(0L, result.persisted)
        assertEquals(1L, result.counters?.emitted)
        assertEquals(1, f.stops)
        assertFalse(result.unsafe)
    }

    @Test fun startAndStopAreIdempotentAndOwnCleanup() {
        val gate = CellularRunGate()
        val token = gate.begin()!!
        assertNull(gate.begin())
        assertTrue(gate.stop())
        assertTrue(gate.stop())
        assertTrue(token.stopping)
        assertNull(gate.begin())
        gate.finish(token, false)
        assertFalse(gate.stop())
        val second = gate.begin()!!
        assertFalse(second.stopping)
        gate.finish(second, true)
        assertNull(gate.begin())
    }

    @Test fun quietAndPartialAreDifferentAndStopSendsOnce() {
        for (partial in listOf(false, true)) {
            val w = CellularTestWire()
            val f = FakeCellularTransport()
            f.emit(w.ready())
            f.onStart = { f.emit(if (partial) w.cap(3, 1001, 1002) else w.cap()) }
            f.onStop = { f.emit(w.counts() + w.end()); f.alive = false }
            val states = mutableListOf<ProbeState>()
            val result = run(f, profile = if (partial) CellularProfile.Both else CellularProfile.Lte, states = states)
            assertEquals(if (partial) ProbeState.PartialStopped else ProbeState.NoBroadcast, result.state)
            assertTrue(states.contains(if (partial) ProbeState.PartialSubscribed else ProbeState.Subscribed))
            assertEquals(1, f.starts)
            assertEquals(1, f.stops)
            assertEquals(1, f.closes)
            assertFalse(result.unsafe)
        }
    }

    @Test fun lateAuthorizationAfterCancelNeverSubscribes() {
        val f = FakeCellularTransport()
        val w = CellularTestWire()
        val token = CellularRunToken().also { it.stopping = true }
        f.onStop = { f.emit(w.ready() + w.counts() + w.end(1)); f.code = 1; f.alive = false }
        val result = run(f, token)
        assertEquals(0, f.starts)
        assertEquals(1, f.stops)
        assertFalse(result.unsafe)
    }

    @Test fun damagedPipeAndPartialFrameTimeoutDisableBackend() {
        for (timeout in listOf(false, true)) {
            val f = FakeCellularTransport()
            val w = CellularTestWire()
            f.emit(w.ready())
            f.onStart = { f.emit(w.cap().copyOf(10)); if (!timeout) f.alive = false }
            val result = run(f)
            assertEquals(if (timeout) ProbeState.CleanupFailed else ProbeState.PipeFailed, result.state)
            assertTrue(result.unsafe)
            assertEquals(1, f.closes)
        }
    }

    @Test fun helperExitAndCleanupOutcomesAreDistinct() {
        for ((reason, expected) in listOf(1 to ProbeState.ParentExited, 2 to ProbeState.Interrupted,
            3 to ProbeState.Failed, 5 to ProbeState.PipeFailed)) {
            val w = CellularTestWire()
            val f = FakeCellularTransport()
            f.emit(w.ready())
            f.onStart = {
                f.emit(w.cap() + (if (reason >= 3) w.error(reason) else byteArrayOf()) + w.counts() + w.end(reason))
                f.code = reason
                f.alive = false
            }
            assertEquals(expected, run(f).state)
        }
        val w = CellularTestWire()
        val f = FakeCellularTransport()
        f.emit(w.ready())
        f.onStart = { f.emit(w.cap() + w.error(7) + w.counts() + w.end(clean = false)); f.code = 24; f.alive = false }
        val result = run(f)
        assertEquals(ProbeState.CleanupFailed, result.state)
        assertTrue(result.unsafe)
    }

    @Test fun missingOrMismatchedExitIsNotCleanSuccess() {
        for (wrongExit in listOf(false, true)) {
            val w = CellularTestWire()
            val f = FakeCellularTransport()
            f.emit(w.ready())
            f.onStart = {
                f.emit(w.cap() + w.counts() + w.end())
                if (wrongExit) { f.alive = false; f.code = 9 }
            }
            assertEquals(ProbeState.CleanupFailed, run(f).state)
        }
    }

    @Test fun deniedAuthorizationHasNoStartOrPackets() {
        val f = FakeCellularTransport().also { it.alive = false; it.code = 1 }
        val result = run(f)
        assertEquals(ProbeState.NotAuthorized, result.state)
        assertEquals(0, f.starts)
        assertNull(result.counters)
        assertFalse(result.unsafe)
    }

    @Test fun successfulFramesDoNotHideProcessCleanupTimeout() {
        val f = FakeCellularTransport()
        val w = CellularTestWire()
        f.emit(w.ready())
        f.onStart = {
            f.emit(w.cap() + w.counts() + w.end())
            f.alive = false
            f.closeOk = false
        }
        val result = run(f)
        assertEquals(ProbeState.CleanupFailed, result.state)
        assertTrue(result.unsafe)
    }
}
