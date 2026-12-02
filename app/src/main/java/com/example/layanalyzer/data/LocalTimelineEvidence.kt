package com.example.layanalyzer.data

import android.content.ContentResolver
import android.net.Uri
import com.example.layanalyzer.data.radio.RadioEventExtractor
import com.example.layanalyzer.model.FileSessionInfo
import com.example.layanalyzer.model.RadioQueryResult
import com.example.layanalyzer.model.UnifiedTimelineInput
import com.example.layanalyzer.model.UnifiedNetworkTimeline
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Only reads existing capture facts. In particular, do not sample the device Telephony adapter. */
internal class LocalTimelineEvidence(private val repository: PacketRepository, private val sessions: CaptureSessionCoordinator) {
    data class Snapshot(val file: FileSessionInfo, val state: CaptureSessionState, val timeline: UnifiedNetworkTimeline)

    private fun current(file: FileSessionInfo, state: CaptureSessionState): Boolean =
        file === repository.currentFile() && sessions.isCurrent(state.token) &&
            sessions.state.value.filterRevision == state.filterRevision && state.sessionHandle == repository.currentSessionHandle()

    fun current(snapshot: Snapshot) = current(snapshot.file, snapshot.state)

    suspend fun read(file: FileSessionInfo): Snapshot {
        val state = sessions.state.value
        check(current(file, state))
        val timeline = sessions.withNativeSession {
            check(current(file, state) && repository.getAppliedDisplayFilter().trim() == state.appliedDisplayFilter.trim())
            val communication = repository.buildCommunicationAnalysis()
            UnifiedNetworkTimelineBuilder.build(UnifiedTimelineInput(
                radio = RadioQueryResult(events = RadioEventExtractor.fromCommunication(communication)),
                communication = communication, statistics = repository.buildCaptureStatistics(),
                expertInfo = repository.getExpertInfoSummary(), frameEventsOnly = file.cellularTimeline
            ))
        }
        check(current(file, state))
        return Snapshot(file, state, timeline)
    }

    suspend fun save(resolver: ContentResolver, uri: Uri, snapshot: Snapshot, selection: UnifiedNetworkTimeline) = withContext(Dispatchers.IO) {
        // Selection is an immutable projection pinned at picker launch, not the current workspace.
        val identity = sessions.state.value
        check(uri.scheme == ContentResolver.SCHEME_CONTENT && identity.token == snapshot.state.token &&
            current(snapshot) && identity.fingerprint.matches(Regex("[0-9a-fA-F]{64}")))
        val out = checkNotNull(resolver.openOutputStream(uri, "wt"))
        out.use { writeTimelineEvidence(it, selection, identity.fingerprint) }
    }
}
