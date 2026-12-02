package com.example.layanalyzer

import android.os.Debug
import android.os.SystemClock
import android.util.Log
import androidx.paging.PagingSource.LoadParams
import androidx.paging.PagingSource.LoadResult
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.PacketPagingSource
import com.example.layanalyzer.data.PacketRepository
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import kotlin.concurrent.thread
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Opt-in only. One fixture and one workload per instrumentation process. No Activity or history. */
class OfflinePerfProbe {
    private fun now() = SystemClock.elapsedRealtimeNanos()
    private fun us(start: Long, end: Long = now()) = (end - start) / 1000
    private fun emit(s: String) = Log.i("LA-OfflinePerf", s)

    @Test fun measure() {
        val args = InstrumentationRegistry.getArguments()
        val tier = args.getString("perfTier")
        assumeTrue(tier in listOf("50k", "500k", "1m"))
        val mode = args.getString("perfMode")
        require(mode in listOf("solo", "overlap"))
        val frames = mapOf("50k" to 50000, "500k" to 500000, "1m" to 1000000).getValue(tier!!)
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val app = ctx.applicationContext as LayerAnalyzerApplication
        val state = runBlocking { withTimeout(30000) { app.engineState.first {
            it is EngineState.Ready || it is EngineState.Failed || it is EngineState.AwaitingSessionRestore
        } } }
        // The engine is already initialized at the restore prompt. Never confirm/decline a user session.
        check(state !is EngineState.Failed)
        val source = File(ctx.getExternalFilesDir(null), "la-perf-6e6fced4/stress_$tier.pcap")
        check(source.length() == 24L + frames * 1577L / 10)
        val temp = File.createTempFile("offline-perf-", ".pcap", ctx.cacheDir)
        val repo = PacketRepository()
        val pool = Executors.newSingleThreadExecutor()
        val finished = CountDownLatch(1)
        val sampler = thread(name = "perf-sampler") {
            var count = 0; var pssKiB = 0L; var nativeBytes = 0L
            do {
                pssKiB = maxOf(pssKiB, Debug.getPss()); nativeBytes = maxOf(nativeBytes, Debug.getNativeHeapAllocatedSize()); count++
            } while (!finished.await(250, java.util.concurrent.TimeUnit.MILLISECONDS))
            emit("memory samples=$count maxPssKiB=$pssKiB maxNativeAllocBytes=$nativeBytes")
        }
        try {
            val start = now()
            source.copyTo(temp, overwrite = true)
            val copied = now(); var first = 0L; var last = 0L
            check(repo.openFile(temp.path) { n, _, _ ->
                if (n == 1) first = now(); if (n == frames) last = now(); true
            }.getOrThrow().frameCount == frames)
            val opened = now(); check(last >= first && first > copied)
            val handle = repo.currentSessionHandle()
            val paging = PacketPagingSource(repo)
            fun page(offset: Int, size: Int): Long {
                val begin = now()
                val page = runBlocking { paging.load(if (offset == 0) LoadParams.Refresh(null, size, true) else LoadParams.Append(offset, size, true)) }
                val end = now()
                check(page is LoadResult.Page && page.data.size == size && page.data.first().frameNumber == offset + 1L)
                return us(begin, end)
            }
            val initial = page(0, 100)
            emit("open tier=$tier mode=$mode copyUs=${us(start,copied)} repoOpenUs=${us(copied,opened)} indexCallbacksUs=${us(first,last)} firstPageUs=$initial copyToRowsUs=${us(start)}")
            fun scan() : Pair<Long,String> {
                val t = now(); val json = NativeEngine.buildStatistics(handle, 1.0); val end = now()
                return end to json.also { emit("scanCall us=${us(t,end)} chars=${it.length}") }
            }
            val entered = CountDownLatch(1)
            fun startScan() = pool.submit<Pair<Long,String>> { entered.countDown(); scan() }
            val concurrent = if (mode == "overlap") startScan() else null
            if (concurrent != null) { entered.await(); Thread.sleep(100) }
            val pages = (0 until 64).map { page(100 + 50 * it, 50) }
            val pagesEnd = now()
            emit("pagesUs=${pages.joinToString(",")}")
            val (scanEnd, result) = concurrent?.get() ?: scan()
            check(concurrent == null || scanEnd >= pagesEnd)
            val parse = now(); val parsed = JSONObject(result); val parsedAt = now()
            check(parsed.getInt("packetCount") == frames)
            emit("stats packetCount=$frames jsonParseUs=${us(parse,parsedAt)}")
            repeat(3) {
                val ready = CountDownLatch(1)
                val pending = pool.submit<Pair<Long,String>> { ready.countDown(); scan() }
                ready.await(); Thread.sleep(100)
                val request = now(); NativeEngine.cancelLongRunningOperations(); val ack = now()
                val (exited, json) = pending.get(); check(exited >= request && JSONObject(json).optBoolean("cancelled"))
                emit("cancel ackUs=${us(request,ack)} exitUs=${us(request,exited)}")
            }
        } finally {
            pool.shutdown(); repo.closeFile(); finished.countDown(); sampler.join(); temp.delete()
        }
    }
}
