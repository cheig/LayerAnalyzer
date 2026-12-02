package com.example.layanalyzer

import android.app.KeyguardManager
import android.content.Context
import android.content.ContextWrapper
import android.net.Uri
import java.nio.file.Files
import com.example.layanalyzer.viewmodel.CaptureOpenRequest
import android.os.Process
import android.os.SystemClock
import android.util.Log
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import java.io.File
import java.io.FileInputStream
import java.util.concurrent.Executors
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Production Compose root on a throwaway offline repository session. No import quota, recents,
 * active_session seeding, grants, perf_export or capture controls. Only opts in with explicit args. */
class OfflineScrollProbe {
    private val inst get() = InstrumentationRegistry.getInstrumentation()
    private fun shell(cmd: String) = inst.uiAutomation.executeShellCommand(cmd).use {
        FileInputStream(it.fileDescriptor).bufferedReader().readText()
    }
    private fun visibleRowIds(): List<Int> {
        val ids = mutableListOf<Int>()
        fun visit(node: AccessibilityNodeInfo) {
            try {
                if (node.isVisibleToUser) Regex("(?:^|\\s)#(\\d+)\\b").find(node.text?.toString().orEmpty())?.let { ids += it.groupValues[1].toInt() }
                for (i in 0 until node.childCount) node.getChild(i)?.let(::visit)
            } finally { node.recycle() }
        }
        val root = inst.uiAutomation.rootInActiveWindow ?: return ids
        if (root.packageName != inst.targetContext.packageName) { root.recycle(); return ids }
        visit(root); return ids
    }

    @Test fun scroll() {
        val args = InstrumentationRegistry.getArguments(); val tier = args.getString("perfTier")
        assumeTrue(tier in listOf("50k", "500k", "1m"))
        val mode = args.getString("perfMode")
        val backend = if (mode == "firstRow") phase2Backend() else null
        if (backend != null) require(tier == "500k") else {
            require(mode in listOf("solo", "overlap") && !args.containsKey("phase2Backend"))
        }
        val ctx = inst.targetContext; val app = ctx.applicationContext as LayerAnalyzerApplication
        val pkg = ctx.packageName
        check(pkg == "com.layeranalyzer.android.debug" && !ctx.getSystemService(KeyguardManager::class.java).isKeyguardLocked)
        val state = runBlocking { withTimeout(30000) { app.engineState.first { it !is EngineState.Initializing } } }
        check(state is EngineState.Ready && app.repository.currentFile() == null) { "A user session is pending or engine is not ready" }
        val source = File(ctx.getExternalFilesDir(null), "la-perf-6e6fced4/stress_$tier.pcap")
        val root = Files.createTempDirectory(ctx.cacheDir.toPath(), "offline-scroll-").toFile()
        val prefs = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        // Exercise the real import path, but never let quota enforcement or sessionPrefs.clear()
        // see the user's captures or preferences. The real Application still owns the JNI engine.
        val isolated = object : ContextWrapper(ctx) {
            override fun getApplicationContext(): Context = this
            override fun getFilesDir() = File(root, "files").apply { mkdirs() }
            override fun getCacheDir() = File(root, "cache").apply { mkdirs() }
            override fun getSharedPreferences(name: String, mode: Int) =
                super.getSharedPreferences("${root.name}-$name".also { prefs.add(it) }, mode)
        }
        val pool = Executors.newSingleThreadExecutor(); val repo = app.repository
        val previousBackend = repo.scopedReadsForNextSession
        try {
            if (backend != null) repo.scopedReadsForNextSession = backend == "scoped"
            // MIUI requires a shell foreground launch before ActivityScenario (see CellularStorageUiTest).
            check("Status: ok" in shell("am start -W -n $pkg/androidx.activity.ComponentActivity"))
            ActivityScenario.launch(ComponentActivity::class.java).use { host ->
                val begin = SystemClock.elapsedRealtime()
                host.onActivity { activity -> activity.setContent {
                    LayerAnalyzerTheme { Surface(Modifier.fillMaxSize()) {
                        LayAnalyzerRoot(app, isolated, remember { mutableStateListOf(CaptureOpenRequest(Uri.fromFile(source))) }) {}
                    } }
                } }
                while (1 !in visibleRowIds()) { check(SystemClock.elapsedRealtime() - begin < 45000) { "Row #1 not visible" }; Thread.sleep(50) }
                val firstRow = SystemClock.elapsedRealtime()
                val info = checkNotNull(repo.currentFile())
                check(File(info.localPath).canonicalPath.startsWith(isolated.filesDir.canonicalPath + File.separator))
                check(info.frameCount == mapOf("50k" to 50000, "500k" to 500000, "1m" to 1000000)[tier])
                if (backend != null) {
                    check(repo.usesScopedReads() == (backend == "scoped"))
                    checkPhase2Fixture(File(info.localPath))
                    Log.i("LA-Phase2", "backend=$backend frames=500000 setContentToObservedRowMs=${firstRow-begin}")
                    return@use // First visible row only; no legacy scroll/scan workload.
                }
                Log.i("LA-OfflinePerf", "screen tier=$tier mode=$mode setContentToObservedRowMs=${firstRow-begin} processToObservedRowMs=${firstRow-Process.getStartElapsedRealtime()}")
                // Mirror jank.sh's gesture durations/coordinates; do not clear system logcat.
                check("1080x2340" in shell("wm size"))
                fun swipe(up: Boolean, count: Int) {
                    repeat(count) {
                        val active = inst.uiAutomation.rootInActiveWindow
                        try { check(active?.packageName == pkg) } finally { active?.recycle() }
                        shell(if (up) "input swipe 540 1848 540 678 120" else "input swipe 540 678 540 1848 120")
                        Thread.sleep(350)
                    }
                }
                swipe(true, 8); check((visibleRowIds().maxOrNull() ?: 0) > 10); swipe(false, 8)
                val scan = if (mode == "overlap") pool.submit<Pair<Long,String>> {
                    NativeEngine.buildStatistics(repo.currentSessionHandle(), 1.0).let { SystemClock.elapsedRealtime() to it }
                } else null
                if (scan != null) Thread.sleep(100)
                shell("dumpsys gfxinfo $pkg reset")
                swipe(true, 12); val midpoint = visibleRowIds().maxOrNull() ?: 0; check(midpoint > 10); swipe(false, 12)
                val gestureEnd = SystemClock.elapsedRealtime()
                val gfx = shell("dumpsys gfxinfo $pkg").lineSequence().map { it.trim() }.filter {
                    it.startsWith("Total frames rendered:") || it.startsWith("Janky frames:") || it.contains("th percentile:") || it.startsWith("Number Slow UI thread:")
                }.take(8).joinToString("; ")
                Log.i("LA-OfflinePerf", "gfx tier=$tier mode=$mode middleMaxRow=$midpoint $gfx")
                if (scan != null) {
                    NativeEngine.cancelLongRunningOperations(); val (end, result) = scan.get()
                    val json = JSONObject(result); check(json.optBoolean("cancelled") || json.getInt("packetCount") == info.frameCount)
                    Log.i("LA-OfflinePerf", "scrollScan endMinusGestureEndMs=${end-gestureEnd} cancelled=${json.optBoolean("cancelled")}")
                }
            }
        } finally {
            repo.scopedReadsForNextSession = previousBackend
            if (backend == null) NativeEngine.cancelLongRunningOperations()
            pool.shutdown(); repo.closeFile()
            prefs.forEach { ctx.deleteSharedPreferences(it) }; root.deleteRecursively()
        }
    }
}
