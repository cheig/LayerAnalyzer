package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicLongArray
import java.util.concurrent.locks.LockSupport
import kotlin.math.ceil

/** Host writer and preview under the same controlled mix; the v5 C tests measure helper admission separately. */
class CellularS15LoadTest {
    @get:Rule val temp = TemporaryFolder()

    @Category(OptionalExternalCellularTest::class)
    @Test fun pacedMixedWriterAndPreview() = runBlocking {
        assumeTrue(System.getenv("LAYANALYZER_CELLULAR_S15_LOAD") == "1")
        for (rate in listOf(10, 100, 1000, 0)) load(rate)
    }

    private suspend fun load(rate: Int) {
        val count = if (rate == 0) 8192 else 3 * rate
        val clock = CellularS15Fixture.clock
        val actual = CellularS15Fixture.samples.associateBy { it.id }
        val mix = listOf(1, 63, 74, 41, 43, 63, 74, 63, 74, 6).map(actual::getValue)
        val selection = mix.distinctBy { it.id }.map { CellularSubscriptionCatalog.bundled.byNumericId.getValue(it.id).subscriptionId }
        val request = requireNotNull(CellularSubscriptionSelection.fromIds(selection)?.resolveRequest())
        val repo = CellularRawRepository(temp.newFolder(), temp.newFolder(), object : CellularRawIo() {
            // Windows cannot open a directory for fsync; the writer still syncs segment/manifest files.
            override fun syncDirectory(directory: File) = Unit
        })
        val id = "cell-full-${UUID.randomUUID()}"
        val initial = cellularRawManifestForV5(id, 1, request, clock)
        val startAt = AtomicLongArray(count)
        val visibleLatency = AtomicLongArray(count)
        val appendLatency = LongArray(count)
        val peakPending = AtomicInteger()
        val runtime = Runtime.getRuntime()
        fun heapBytes() = runtime.totalMemory() - runtime.freeMemory()
        val baseline = heapBytes()
        val peakHeap = AtomicLong(baseline)
        val session = CellularLiveSession(id, clock, { object : CellularLiveDecoder {
            override suspend fun summaries(pdus: List<CellularLivePdu>) = pdus.map { CellularLiveSummary(it.recordId, "fixture", "fixture") }
            override suspend fun details(pdu: CellularLivePdu) = "{}"
            override suspend fun close() = Unit
        } }, { state ->
            val now = System.nanoTime()
            peakHeap.accumulateAndGet(heapBytes(), ::maxOf)
            peakPending.accumulateAndGet(state.pendingPreviews, ::maxOf)
            state.messages.filter { it.entry != null && it.state != CellularLiveDecodeState.Pending }.forEach { row ->
                val index = row.recordId.toInt() - 1
                visibleLatency.compareAndSet(index, 0, now - startAt.get(index))
            }
        }, snapshots = initial.subscriptionSnapshot)
        var bytes = 0L
        val bySource = mutableMapOf<Int, Long>()
        try {
            val started: Long
            val lastWrite: Long
            val stopStarted: Long
            repo.create(initial).use { writer ->
                writer.capability(CellularV5Capability(request.subscriptions.map { CellularV5Subscription(it.numericSourceId, it.code, 1, 1001) }))
                started = System.nanoTime()
                for (i in 0 until count) {
                    if (rate != 0) {
                        val due = started + i * 1_000_000_000L / rate
                        while (System.nanoTime() < due) LockSupport.parkNanos(due - System.nanoTime())
                    }
                    val sample = mix[i % mix.size]
                    val record = sample.record(i + 1L)
                    val now = System.nanoTime()
                    startAt.set(i, now)
                    writer.append(record)
                    appendLatency[i] = System.nanoTime() - now
                    bytes += record.callbackBytes.size
                    bySource.merge(sample.id, 1, Long::plus)
                    session.offer(record)
                }
                lastWrite = System.nanoTime()
                stopStarted = lastWrite
                session.finish()
                val n = count.toLong()
                val counters = request.numericSourceIds.map { source ->
                    val seen = bySource.getValue(source)
                    CellularV5SourceCounters(source, seen, 0, 0, 0, 0, seen, seen, 0, 0)
                }
                // No native queue in this run. Native reservation and drop counters are measured by the C fixture.
                writer.finishV5(n, 0, CellularV5Counters(n, 0, 0, n, n, 0, 0, counters),
                    CellularV5End(1, 1, 1, 1, true, n, n), true, true)
                withTimeout(15_000) { session.awaitDrained() }
            }
            val stop = System.nanoTime() - stopStarted
            val totalSeconds = (lastWrite - started) / 1e9
            val saved = repo.read(id)
            assertEquals(count.toLong(), saved.archived)
            assertEquals(bySource, repo.coverage(id).sources.associate { it.source.numericSourceId to it.archived })
            assertEquals(count.toLong(), session.snapshot().totalRecords)
            assertEquals(0L, session.snapshot().pendingPreviews.toLong())
            val observed = (0 until count).map(visibleLatency::get).filter { it > 0 }
            assertTrue(observed.isNotEmpty())
            println(String.format(Locale.ROOT,
                "S15 load tier=%s records=%d bytes=%d records/s=%.1f bytes/s=%.1f append_p95_ms=%.3f " +
                    "visible_p95_ms=%.3f visible_samples=%d pending_rows_peak_sample=%d preview_deferred=%d " +
                    "heap_delta_peak_sample_bytes=%d stop_ms=%.3f zero_raw_drops_by_source=%s",
                if (rate == 0) "burst" else rate.toString(), count, bytes, count / totalSeconds, bytes / totalSeconds,
                p95(appendLatency.asList()), p95(observed), observed.size, peakPending.get(), session.snapshot().deferredRecords,
                peakHeap.get() - baseline, stop / 1e6, bySource.toSortedMap()))
        } finally { session.cancel() }
    }

    private fun p95(samples: List<Long>) = samples.sorted()[ceil(0.95 * samples.size).toInt() - 1] / 1e6
}
