package com.example.layanalyzer.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.layanalyzer.LayerAnalyzerApplication
import com.example.layanalyzer.R
import com.example.layanalyzer.data.reference.download.ReferenceDownloadState
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalog
import com.example.layanalyzer.data.reference.runtime.preferenceKey
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalogRefresh
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalogRefreshStatus
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalogRepository
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.parseReferenceCatalogBaseUrl
import com.example.layanalyzer.data.reference.storage.ReferenceBookmark
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentPart
import com.example.layanalyzer.data.reference.storage.ReferenceRemoval
import com.example.layanalyzer.data.reference.storage.ReferenceStorageUsage
import java.io.IOException
import java.io.UncheckedIOException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

internal data class ReferenceLibrarySnapshot(
    val documents: List<ReferenceLibraryDocument>,
    val bookmarks: List<ReferenceBookmark>,
    val storage: ReferenceStorageUsage
)

internal class ReferenceDocumentLibraryViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as LayerAnalyzerApplication
    private val repository = app.protocolReferenceCatalog
    private val preferences = app.protocolReferencePreferences
    val store = app.protocolReferenceDocuments
    private val downloads = app.protocolReferenceDownloads
    val activeDownloads = downloads.activeDownloads
    val distributionEnabled = repository != null
    private val catalog = MutableStateFlow<ReferenceCatalog?>(null)
    private val snapshot = MutableStateFlow<ReferenceLibrarySnapshot?>(null)
    val library = snapshot.asStateFlow()
    private val notice = MutableStateFlow<Int?>(null)
    val message = notice.asStateFlow()
    private val refreshing = MutableStateFlow(false)
    val checkingCatalog = refreshing.asStateFlow()
    private val refreshStatus = MutableStateFlow<ReferenceCatalogRefreshStatus?>(null)
    val catalogResult = refreshStatus.asStateFlow()
    private val currentMirror = MutableStateFlow(preferences.mirror?.toString().orEmpty())
    val mirror = currentMirror.asStateFlow()
    private val currentPins = MutableStateFlow(preferences.preferredEditions())
    val pins = currentPins.asStateFlow()
    private val pinMutex = Mutex()
    private val pending = MutableStateFlow<Set<ReferenceIndexIdentity>>(emptySet())
    val requested = pending.asStateFlow()
    private val terminal = MutableStateFlow<Map<ReferenceIndexIdentity, ReferenceDownloadState>>(emptyMap())
    val lastDownload = terminal.asStateFlow()
    private val jobs = mutableMapOf<ReferenceIndexIdentity, Job>()

    init {
        viewModelScope.launch {
            combine(store.changes, catalog) { _, current -> current }.collectLatest { current ->
                try {
                    val rows = referenceLibraryDocuments(current, store.storedDocuments())
                    snapshot.value = ReferenceLibrarySnapshot(rows, store.bookmarks(), store.storageUsage())
                    notice.value = null
                } catch (_: IOException) {
                    notice.value = R.string.reference_library_storage_error
                } catch (_: UncheckedIOException) {
                    notice.value = R.string.reference_library_storage_error
                }
            }
        }
        viewModelScope.launch {
            adoptCatalog(repository?.cachedCatalog())
            adoptCatalog(repository?.checkForUpdates()?.catalog)
        }
    }

    private fun adoptCatalog(candidate: ReferenceCatalog?) {
        if (candidate != null && candidate.revision >= (catalog.value?.revision ?: 0)) catalog.value = candidate
    }

    fun refreshCatalog() {
        checkCatalog { it.checkForUpdates(force = true) }
    }

    fun updateMirror(value: String): Boolean {
        val address = parseReferenceCatalogBaseUrl(value)
        if (value.isNotBlank() && address == null) return false
        return checkCatalog { source ->
            source.useMirror(address, preferences::setMirror)
            currentMirror.value = address?.toString().orEmpty()
            source.checkForUpdates(force = true)
        }
    }

    private fun checkCatalog(check: suspend (ReferenceCatalogRepository) -> ReferenceCatalogRefresh): Boolean {
        val source = repository ?: return false
        if (refreshing.value) return false
        notice.value = null
        refreshing.value = true
        refreshStatus.value = null
        viewModelScope.launch {
            try {
                val checked = check(source)
                adoptCatalog(checked.catalog)
                refreshStatus.value = checked.status
            } catch (_: IOException) {
                notice.value = R.string.reference_library_settings_error
            } finally {
                refreshing.value = false
            }
        }
        return true
    }

    fun pinKey(protocol: String, edition: String): String = catalog.value?.preferenceKey(protocol, edition) ?: protocol

    fun setPin(protocol: String, edition: String?) {
        if (edition != null && catalog.value?.routes?.get(protocol)?.editionIds?.contains(edition) != true) return
        notice.value = null
        viewModelScope.launch {
            pinMutex.withLock {
                try {
                    val key = edition?.let { pinKey(protocol, it) } ?: protocol
                    preferences.setPreferredEdition(key, edition)
                    currentPins.value = preferences.preferredEditions()
                } catch (_: IOException) {
                    notice.value = R.string.reference_library_settings_error
                }
            }
        }
    }

    fun download(document: ReferenceDocumentArtifact) {
        if (!distributionEnabled || document.identity in jobs) return
        val index = document.identity
        pending.value += index
        terminal.value -= index
        jobs[index] = viewModelScope.launch(start = CoroutineStart.LAZY) {
            try {
                downloads.request(document).use { terminal.value += (index to it.await()) }
            } finally {
                pending.value -= index
                jobs.remove(index)
            }
        }
        jobs.getValue(index).start()
    }

    fun cancel(index: ReferenceIndexIdentity) {
        val job = jobs[index] ?: return
        terminal.value += (index to ReferenceDownloadState(ReferenceInstallPhase.Cancelled))
        job.cancel()
    }

    fun remove(index: ReferenceIndexIdentity, part: ReferenceDocumentPart) {
        viewModelScope.launch {
            notice.value = null
            try {
                if (store.remove(index, part, catalog.value?.documents?.get(index)) == ReferenceRemoval.InUse) {
                    notice.value = R.string.reference_library_in_use
                } else terminal.value -= index
            } catch (_: IOException) {
                notice.value = R.string.reference_library_storage_error
            }
        }
    }

    fun removeBookmark(id: Long) {
        notice.value = null
        viewModelScope.launch {
            try {
                store.removeBookmark(id)
            } catch (_: IOException) {
                notice.value = R.string.reference_library_storage_error
            }
        }
    }
}
