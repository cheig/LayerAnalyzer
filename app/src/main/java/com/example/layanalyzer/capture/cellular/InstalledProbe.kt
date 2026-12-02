package com.example.layanalyzer.capture.cellular

import android.content.Context
import android.os.Build
import android.system.Os
import android.system.OsConstants
import com.example.layanalyzer.BuildConfig
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

internal enum class CellularRootStatus {
    RootMissing, SuDetected, Checking, Granted, Denied
}

internal object CellularRootChecker {
    private val knownSuPaths = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/vendor/bin/su",
        "/su/bin/su"
    )

    fun findSuExecutable(): String? {
        knownSuPaths.firstOrNull { path ->
            runCatching { File(path).let { it.isFile && it.canExecute() } }.getOrDefault(false)
        }?.let { return it }
        val pathEnv = System.getenv("PATH").orEmpty()
        if (pathEnv.isBlank()) return null
        return pathEnv.split(File.pathSeparator)
            .asSequence()
            .filter { it.isNotBlank() }
            .map { File(it, "su") }
            .firstOrNull { file -> runCatching { file.isFile && file.canExecute() }.getOrDefault(false) }
            ?.absolutePath
    }

    /** Passive check only; does not execute su or trigger a root prompt. */
    fun passiveStatus(): CellularRootStatus =
        if (findSuExecutable() != null) CellularRootStatus.SuDetected else CellularRootStatus.RootMissing

    /** Active verification invoked only by explicit user action on a worker thread. */
    fun verifyRootAccess(timeoutMillis: Long = 8_000L): CellularRootStatus {
        val su = findSuExecutable() ?: return CellularRootStatus.RootMissing
        return try {
            val process = ProcessBuilder(su, "-c", "id")
                .redirectErrorStream(true)
                .start()
            try {
                if (!process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)) {
                    process.destroyForcibly()
                    return CellularRootStatus.Denied
                }
                val output = process.inputStream.bufferedReader().use { it.readText() }
                if (process.exitValue() == 0 && output.contains("uid=0")) {
                    CellularRootStatus.Granted
                } else {
                    CellularRootStatus.Denied
                }
            } finally {
                process.destroy()
            }
        } catch (_: Exception) {
            CellularRootStatus.Denied
        }
    }
}

internal object InstalledProbe {
    val supported: Boolean get() = BuildConfig.CELLULAR_CAPTURE_ENABLED &&
        BuildConfig.BUILD_TYPE != "emulator" && "arm64-v8a" in Build.SUPPORTED_ABIS

    val available: Boolean get() = supported && BuildConfig.CELLULAR_VENDOR_ACCEPTANCE

    val fullAvailableItems get() = CellularFullItem.entries.filter {
        available && (it != CellularFullItem.Ims || BuildConfig.CELLULAR_IMS_ENABLED)
    }

    val availableSubscriptionIds: Set<Int> get() = if (!available) emptySet() else
        CellularSubscriptionCatalog.bundled.requestableSources.filter {
            it.backend == "vendor_dci_log" && (it.rat != "ims" || BuildConfig.CELLULAR_IMS_ENABLED)
        }.mapTo(linkedSetOf()) { it.numericSourceId }

    private const val entry = "lib/arm64-v8a/libcellular_probe.so"
    private val installedBase = Regex("/data/app/(?:[a-zA-Z0-9=+._~-]+/)+base\\.apk")

    fun executable(context: Context): String {
        val apk = File(context.applicationInfo.sourceDir)
        require(installedBase.matches(apk.path) && apk.canonicalFile == apk)
        // Trust only installer/root-owned components, never an app-writable ancestor.
        var path = apk
        while (path.path != "/data") {
            val s = Os.lstat(path.path)
            require(s.st_uid in setOf(0, 1000) && s.st_mode and 2 == 0 &&
                (s.st_mode and 16 == 0 || s.st_gid in setOf(0, 1000)))
            require(if (path == apk) OsConstants.S_ISREG(s.st_mode) else OsConstants.S_ISDIR(s.st_mode))
            path = requireNotNull(path.parentFile)
        }
        ZipFile(apk).use { require(it.getEntry(entry)?.method == ZipEntry.STORED) }
        return "${apk.path}!/$entry"
    }
}
