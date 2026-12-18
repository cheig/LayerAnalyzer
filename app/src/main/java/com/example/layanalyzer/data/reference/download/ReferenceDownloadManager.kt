package com.example.layanalyzer.data.reference.download

import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

internal enum class ReferenceOpenMode { Sections, Pdf, ExternalOnly }

internal enum class ReferenceInstallPhase {
    Queued, Downloading, Verifying, Slicing, Installing, Ready, Failed, Cancelled
}

internal data class ReferenceDownloadState(
    val phase: ReferenceInstallPhase,
    val writtenBytes: Long = 0,
    val totalBytes: Long = 0,
    val mode: ReferenceOpenMode? = null,
    val failedPhase: ReferenceInstallPhase? = null,
    val sourceUnavailable: Boolean = false
) {
    val terminal: Boolean get() = phase == ReferenceInstallPhase.Ready || phase == ReferenceInstallPhase.Failed ||
        phase == ReferenceInstallPhase.Cancelled
}

internal interface ReferenceArtifactInstaller {
    suspend fun installed(index: ReferenceIndexIdentity): ReferenceOpenMode?

    suspend fun restoreFromLocalSource(
        document: ReferenceDocumentArtifact, onPhase: (ReferenceInstallPhase) -> Unit
    ): ReferenceOpenMode? = null

    suspend fun install(
        document: ReferenceDocumentArtifact,
        body: File,
        onPhase: (ReferenceInstallPhase) -> Unit
    ): ReferenceOpenMode
}

internal class ReferenceDownloadRequest(
    val state: StateFlow<ReferenceDownloadState>,
    private val release: () -> Unit
) : Closeable {
    private val closed = AtomicBoolean()

    suspend fun await(): ReferenceDownloadState = state.first { it.terminal }

    override fun close() {
        if (closed.compareAndSet(false, true)) release()
    }
}

/** One app-scoped manager. A transfer belongs to the body hash; an installation belongs to the full index identity. */
internal class ReferenceDownloadManager(
    private val scope: CoroutineScope,
    private val staging: ReferenceStaging,
    private val downloader: ReferenceBodyDownload,
    private val installer: ReferenceArtifactInstaller
) {
    private val monitor = Any()
    private val installs = HashMap<ReferenceIndexIdentity, Install>()
    private val transfers = HashMap<String, Transfer>()
    private val active = MutableStateFlow<Map<ReferenceIndexIdentity, StateFlow<ReferenceDownloadState>>>(emptyMap())
    val activeDownloads = active.asStateFlow()
    private val verifier = ReferenceArtifactVerifier()

    fun request(document: ReferenceDocumentArtifact): ReferenceDownloadRequest = synchronized(monitor) {
        val index = document.identity
        val operation = installs[index]?.takeIf { it.worker.isActive && !it.status.value.terminal }
            ?: startInstall(document)
        operation.observers++
        ReferenceDownloadRequest(operation.status.asStateFlow()) {
            synchronized(monitor) {
                operation.observers--
                if (operation.observers == 0 && !operation.status.value.terminal) operation.worker.cancel()
            }
        }
    }

    private fun startInstall(document: ReferenceDocumentArtifact): Install {
        val operation = Install()
        val index = document.identity
        val worker = scope.launch(Dispatchers.IO, start = CoroutineStart.LAZY) {
            try {
                val mode = installer.installed(index)
                    ?: installer.restoreFromLocalSource(document) { phase -> operation.status.value = ReferenceDownloadState(phase) }
                    ?: installFromSource(document, operation)
                operation.status.value = ReferenceDownloadState(ReferenceInstallPhase.Ready, mode = mode)
            } catch (cancelled: CancellationException) {
                operation.status.value = ReferenceDownloadState(ReferenceInstallPhase.Cancelled)
                throw cancelled
            } catch (failure: Exception) {
                operation.fail(failure is ReferenceSourceUnavailable)
            }
        }
        operation.worker = worker
        installs[index] = operation
        active.value = active.value + (index to operation.status.asStateFlow())
        worker.invokeOnCompletion { failure ->
            synchronized(monitor) {
                if (!operation.status.value.terminal) {
                    if (failure is CancellationException) operation.status.value = ReferenceDownloadState(ReferenceInstallPhase.Cancelled)
                    else operation.fail()
                }
                if (installs[index] === operation) {
                    installs.remove(index)
                    active.value = active.value - index
                }
            }
        }
        worker.start()
        return operation
    }

    private suspend fun installFromSource(document: ReferenceDocumentArtifact, operation: Install): ReferenceOpenMode {
        if (!document.downloadAvailable) throw ReferenceSourceUnavailable()
        val transfer = acquireTransfer(document)
        try {
            val body = try {
                coroutineScope {
                    val progress = launch { transfer.progress.collect { operation.status.value = it } }
                    try { transfer.body.await() } finally { progress.cancel() }
                }
            } finally {
                operation.status.value = transfer.progress.value
            }
            return installer.install(document, body) { phase -> operation.status.value = ReferenceDownloadState(phase) }
        } finally {
            synchronized(monitor) {
                transfer.users--
                if (transfer.users == 0) {
                    val hash = document.identity.artifactSha256
                    if (transfers[hash] === transfer) transfers.remove(hash)
                    transfer.worker.cancel()
                }
            }
        }
    }

    private fun acquireTransfer(document: ReferenceDocumentArtifact): Transfer = synchronized(monitor) {
        val hash = document.identity.artifactSha256
        val transfer = transfers[hash]?.takeIf { !it.failed && it.worker.isActive }
            ?: startTransfer(document).also { transfers[hash] = it }
        val previous = transfer.document
        if (previous.format != document.format || previous.archiveMember != document.archiveMember ||
            previous.download.copy(url = document.download.url) != document.download
        ) throw IOException("Conflicting transfer descriptors for the same reference body")
        transfer.users++
        transfer
    }

    private fun startTransfer(document: ReferenceDocumentArtifact): Transfer {
        val transfer = Transfer(document)
        val hash = document.identity.artifactSha256
        transfer.worker = scope.launch(Dispatchers.IO) {
            try {
                staging.open().use { job ->
                    val total = document.download.downloadBytes.toLong()
                    val file = File(job.directory, "download.tmp")
                    val digest = downloader.download(document.download, file) { bytes ->
                        transfer.progress.value = ReferenceDownloadState(ReferenceInstallPhase.Downloading, bytes, total)
                    }
                    transfer.progress.value = ReferenceDownloadState(ReferenceInstallPhase.Verifying, total, total)
                    val context = currentCoroutineContext()
                    val verified = verifier.verify(document, file, digest, File(job.directory, "raw"), context::ensureActive)
                    transfer.body.complete(verified)
                    awaitCancellation()
                }
            } catch (cancelled: CancellationException) {
                synchronized(monitor) {
                    transfer.failed = true
                    if (transfers[hash] === transfer) transfers.remove(hash)
                }
                throw cancelled
            } catch (failure: Exception) {
                synchronized(monitor) {
                    transfer.failed = true
                    if (transfers[hash] === transfer) transfers.remove(hash)
                }
                transfer.body.completeExceptionally(failure)
            }
        }
        transfer.worker.invokeOnCompletion { failure ->
            if (failure != null) {
                synchronized(monitor) {
                    transfer.failed = true
                    if (transfers[hash] === transfer) transfers.remove(hash)
                }
            }
            if (!transfer.body.isCompleted) transfer.body.completeExceptionally(failure ?: IOException("Empty reference transfer"))
        }
        return transfer
    }

    private class Install {
        val status = MutableStateFlow(ReferenceDownloadState(ReferenceInstallPhase.Queued))
        lateinit var worker: Job
        var observers = 0

        fun fail(sourceUnavailable: Boolean = false) {
            status.value = ReferenceDownloadState(ReferenceInstallPhase.Failed, failedPhase = status.value.phase,
                sourceUnavailable = sourceUnavailable)
        }
    }

    private class Transfer(val document: ReferenceDocumentArtifact) {
        val progress = MutableStateFlow(ReferenceDownloadState(ReferenceInstallPhase.Downloading,
            totalBytes = document.download.downloadBytes.toLong()))
        val body = CompletableDeferred<File>()
        lateinit var worker: Job
        var users = 0
        @Volatile var failed = false
    }
}
