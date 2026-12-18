package com.example.layanalyzer.data.reference

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.work.*
import com.example.layanalyzer.LayerAnalyzerApplication
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalogRefreshStatus
import java.util.concurrent.TimeUnit

class ReferenceSyncWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val app = applicationContext as LayerAnalyzerApplication
        val network = app.getSystemService(ConnectivityManager::class.java) ?: return Result.retry()
        fun allowed() = network.getNetworkCapabilities(network.activeNetwork)?.let {
            it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        } == true
        if (!allowed()) return Result.success()
        val repository = app.protocolReferenceCatalog ?: return Result.success()
        try {
            if (repository.checkForUpdates().status == ReferenceCatalogRefreshStatus.Failed) return Result.retry()
            val catalog = repository.cachedCatalog() ?: return Result.retry()
            for ((key, edition) in app.protocolReferencePreferences.preferredEditions()) {
                val protocol = key.substringBefore('/')
                if (!allowed()) break
                if (edition !in (catalog.routes[protocol]?.editionIds ?: continue)) continue
                repository.mapping(catalog, protocol)
                val document = catalog.documents.values.firstOrNull { it.identity.editionId == edition && it.downloadAvailable } ?: continue
                if (!allowed()) return Result.retry()
                val state = app.protocolReferenceDownloads.request(document).use { it.await() }
                if (state.phase == com.example.layanalyzer.data.reference.download.ReferenceInstallPhase.Failed &&
                    !state.sourceUnavailable) return Result.retry()
            }
        } catch (_: java.io.IOException) { return Result.retry() }
        return Result.success()
    }

    companion object {
        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<ReferenceSyncWorker>(24, TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).build())
                .setInitialDelay(24, TimeUnit.HOURS).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork("reference-catalog",
                ExistingPeriodicWorkPolicy.KEEP, request)
        }
    }
}
