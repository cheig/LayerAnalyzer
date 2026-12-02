package com.example.layanalyzer

import android.os.Debug
import android.os.SystemClock
import android.util.Log
import androidx.paging.PagingSource.LoadParams
import androidx.paging.PagingSource.LoadResult
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.CaptureSessionCoordinator
import com.example.layanalyzer.data.PacketPagingSource
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.data.VisibleRead
import com.example.layanalyzer.data.VisibleReadSnapshot
import com.example.layanalyzer.viewmodel.VisibleReadUseCase
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Explicit opt-in; the choice is latched by the real repository on open, never a build flag. */
internal fun phase2Backend(): String {
    val mode = InstrumentationRegistry.getArguments().getString("phase2Backend")
    assumeTrue("Requires phase2Backend", mode != null)
    return requireNotNull(mode).also { require(it == "legacy" || it == "scoped") }
}

internal fun checkPhase2Fixture(file: File) {
    check(file.length() == 78_850_024L) { "Wrong 500k fixture size" }
    val digest = MessageDigest.getInstance("SHA-256")
    try {
        file.forEachBlock { bytes, size -> digest.update(bytes, 0, size) }
    } catch (_: java.io.IOException) {
        error("Cannot read 500k fixture") // File I/O exceptions can include the path.
    }
    val sha256 = digest.digest().joinToString("") { "%02x".format(it) }
    check(sha256 == "1c8f1b9b7276f671a04c884805e5b70ff3928fbf0d3a08ee0492e673f99f08ec") { "Wrong 500k fixture SHA-256" }
}

class OfflineAdmissionProbe {
    private fun now() = SystemClock.elapsedRealtimeNanos()
    private fun log(mode: String, fields: String) = Log.i("LA-Phase2", "backend=$mode $fields")

    // The owner and all callbacks run on runBlocking's single event loop. Only observe the
    // delegate boundaries: read includes IO dispatch, JNI and DTO decoding; finish retires it.
    private class Scan<P, R>(scope: CoroutineScope, coord: CaptureSessionCoordinator, repo: PacketRepository,
                             register: (VisibleReadSnapshot) -> VisibleRead<P, R>) {
        val entered = CompletableDeferred<Unit>()
        val finished = CompletableDeferred<Long>()
        val result = CompletableDeferred<R>()
        var registered = false
        val owner = VisibleReadUseCase(scope, coord, { 0L }, repo::usesScopedReads) { snapshot ->
            val delegate = register(snapshot)
            registered = true
            object : VisibleRead<P, R> by delegate {
                override suspend fun read(parameter: P): R {
                    entered.complete(Unit)
                    return delegate.read(parameter)
                }
                override fun finish() {
                    delegate.finish()
                    finished.complete(SystemClock.elapsedRealtimeNanos())
                }
            }
        }
        fun start(p: P) = owner.refresh(p) { outcome ->
            outcome.fold({ result.complete(it) }, {
                entered.completeExceptionally(it)
                result.completeExceptionally(it)
            })
        }
    }

    // Raw request-to-return ns for a valid sample only. The scope also joins the scan job
    // (including its retirement) before another serial attempt can start.
    private suspend fun cancelStatistics(i: Int, mode: String, repo: PacketRepository, coord: CaptureSessionCoordinator,
                                         logPrefix: String = ""): Long? = coroutineScope {
        val scoped = mode == "scoped"
        val sample = StatisticsCancelSample(scoped, ::now)
        val scan = Scan(this, coord, repo) { repo.registerStatistics(it, sample) }
        var finish: Long? = null
        val start = now()
        try {
            val done = kotlinx.coroutines.withTimeoutOrNull(60_000) {
                scan.start(1.0)
                // Poll a mark published at the call site; neither register nor read entry is JNI.
                while (sample.beforeNs == null && !scan.result.isCompleted) delay(1)
                if (sample.beforeNs != null) {
                    if (scoped) sample.cancel { scan.owner.cancel() } else {
                        scan.owner.cancel() // Legacy job cancel alone does not signal native.
                        sample.cancel { repo.cancelLongRunningOperations() }
                    }
                    finish = scan.finished.await()
                }
                true
            }
            // A synchronous cancel can block the owner event loop past the coroutine deadline.
            val timedOut = done == null || now() - start >= 60_000_000_000L
            val verdict = sample.verdict(finish, timedOut)
            val request = sample.requestNs
            fun us(t: Long?) = if (request == null || t == null) null else (t - request) / 1000
            log(mode, "${logPrefix}cancel=$i beforeNs=${sample.beforeNs} requestNs=$request ackNs=${sample.ackNs} " +
                "jniReturnNs=${sample.returnNs} finishNs=$finish ackUs=${us(sample.ackNs)} " +
                "jniReturnUs=${us(sample.returnNs)} finishUpperUs=${us(finish)} response=${sample.response} verdict=$verdict")
            check(!timedOut) { "Statistics cancellation timed out; abort this cell" }
            if (verdict == "valid") checkNotNull(sample.returnNs) - checkNotNull(request) else null
        } finally {
            scan.owner.cancel()
            if (!scoped && !scan.finished.isCompleted) repo.cancelLongRunningOperations()
        }
    }

    private suspend fun guardedFixture(): File {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val app = ctx.applicationContext as LayerAnalyzerApplication
        val state = withTimeout(30_000) { app.engineState.first { it !is EngineState.Initializing } }
        check(state is EngineState.Ready && app.repository.currentFile() == null)
        return File(ctx.getExternalFilesDir(null), "la-perf-6e6fced4/stress_500k.pcap").also(::checkPhase2Fixture)
    }

    private suspend fun open500k(repo: PacketRepository, source: File, scoped: Boolean): CaptureSessionCoordinator {
        val info = repo.openFile(source.path).getOrThrow()
        check(info.frameCount == 500_000 && repo.usesScopedReads() == scoped)
        return CaptureSessionCoordinator(repo).apply { onSessionOpened(info) }
    }

    @Test fun cancel500k() {
        val mode = phase2Backend()
        val scoped = mode == "scoped"
        val repo = PacketRepository().apply { scopedReadsForNextSession = scoped }
        runBlocking {
            val source = guardedFixture()
            val returns = mutableListOf<Long?>()
            try {
                val coord = open500k(repo, source, scoped)
                repeat(Cancel500k.ATTEMPTS) { i ->
                    returns += cancelStatistics(i, mode, repo, coord, "cell=cancel500k ")
                }
                val p95 = checkNotNull(Cancel500k.p95Ns(returns)) { "Incomplete statistics cancellation evidence" }
                log(mode, "cell=cancel500k jniReturnP95Ns=$p95")
                if (scoped) Cancel500k.checkScopedLimit(p95)
            } finally {
                log(mode, "cell=cancel500k validCancels=${returns.count { it != null }}/${Cancel500k.ATTEMPTS}")
                repo.closeFile()
            }
        }
    }

    @Test fun overlap500k() {
        val mode = phase2Backend()
        val scoped = mode == "scoped"
        val repo = PacketRepository().apply { scopedReadsForNextSession = scoped }
        runBlocking {
            val source = guardedFixture()
            var peak = 0L
            var samples = 0
            val sampler = launch(Dispatchers.IO) {
                while (isActive) {
                    peak = maxOf(peak, Debug.getPss()); samples++; delay(250)
                }
            }
            try {
                val coord = open500k(repo, source, scoped)
                val paging = PacketPagingSource(repo)
                suspend fun page(offset: Int, size: Int): Long {
                    val t = now()
                    val p = paging.load(if (offset == 0) LoadParams.Refresh(null, size, true) else LoadParams.Append(offset, size, true))
                    val us = (now() - t) / 1000
                    check(p is LoadResult.Page && p.data.size == size && p.data.first().frameNumber == offset + 1L)
                    return us
                }
                page(0, 100)
                withTimeout(1_800_000) {
                    coroutineScope {
                        val stats = Scan(this, coord, repo, repo::registerStatistics)
                        val expert = Scan(this, coord, repo) { snapshot ->
                            check(!scoped || stats.finished.isCompleted) { "Expert admitted before statistics retirement" }
                            repo.registerExpert(snapshot)
                        }
                        try {
                            stats.start(1.0); stats.entered.await()
                            expert.start(Unit)
                            if (!scoped) expert.entered.await()
                            delay(100) // Let the scoped waiter run and the IO delegate(s) start.
                            val pages = List(64) { page(100 + 50 * it, 50) }
                            check(!stats.finished.isCompleted && expert.registered == !scoped && !expert.finished.isCompleted) {
                                "Page window missed the two outstanding requests or scoped admission was bypassed"
                            }
                            check(stats.result.await().packetCount == 500_000)
                            expert.result.await(); check(expert.registered)
                            log(mode, "pagesUs=${pages.joinToString(",")} p95Us=${pages.sorted()[60]}")
                        } finally {
                            expert.owner.cancel(); stats.owner.cancel()
                            if (!scoped) repo.cancelLongRunningOperations()
                        }
                    }
                    val returns = List(3) { cancelStatistics(it, mode, repo, coord)?.div(1000) }.filterNotNull()
                    log(mode, "validCancels=${returns.size}/3 jniReturnUs=$returns minUs=${returns.minOrNull()} maxUs=${returns.maxOrNull()}")
                    check(returns.size == 3) { "Incomplete statistics cancellation evidence" }
                }
            } finally {
                repo.closeFile(); sampler.cancelAndJoin()
            }
            check(samples > 0 && peak > 0)
            log(mode, "complete frames=500000 pssSamples=$samples sampledPeakPssKiB=$peak")
        }
    }
}
