package com.example.layanalyzer.ui.components

import android.content.Context
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.data.LocalTimelineEvidence
import com.example.layanalyzer.data.TimelineWindow
import com.example.layanalyzer.model.FileSessionInfo
import com.example.layanalyzer.model.UnifiedNetworkTimeline
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private object LocalZip : ActivityResultContracts.CreateDocument("application/zip") {
    override fun createIntent(context: Context, input: String): Intent =
        super.createIntent(context, input).putExtra(Intent.EXTRA_LOCAL_ONLY, true)
}

@Composable
internal fun TimelineEvidenceDialog(browser: LocalTimelineEvidence, file: FileSessionInfo, open: (Long) -> Unit, close: () -> Unit) {
    var snapshot by remember { mutableStateOf<LocalTimelineEvidence.Snapshot?>(null) }
    var notice by remember { mutableIntStateOf(0) }
    var aligned by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<UnifiedNetworkTimeline?>(null) }
    var saving by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val resolver = context.contentResolver
    val picker = rememberLauncherForActivityResult(LocalZip) { uri ->
        val request = pending
        val source = snapshot
        pending = null
        if (uri != null && request != null && source != null) scope.launch {
            saving = true
            try { browser.save(resolver, uri, source, request); notice = R.string.timeline_saved }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { notice = R.string.timeline_error }
            finally { saving = false }
        }
    }
    LaunchedEffect(browser, file) {
        try { snapshot = browser.read(file) }
        catch (e: CancellationException) { throw e }
        catch (_: Exception) { notice = R.string.timeline_error }
    }
    AlertDialog(onDismissRequest = { if (!saving) close() }, title = { Text(stringResource(R.string.timeline_title)) },
        confirmButton = { TextButton(enabled = !saving, onClick = close) { Text(stringResource(android.R.string.ok)) } },
        text = { Column {
            val source = snapshot
            if (notice != 0) Text(stringResource(notice))
            if (source == null && notice == 0) LinearProgressIndicator()
            if (source != null) {
                val timeline = source.timeline
                var fractions by remember { mutableStateOf(0f..1f) }
                var applied by remember { mutableStateOf(fractions) }
                fun time(fraction: Float) = when (fraction) {
                    0f -> timeline.startTime
                    1f -> timeline.endTime
                    else -> timeline.startTime + (timeline.endTime - timeline.startTime) * fraction
                }
                val window = TimelineWindow(time(applied.start), time(applied.endInclusive))
                Text(stringResource(R.string.timeline_window, time(fractions.start), time(fractions.endInclusive)))
                RangeSlider(value = fractions, onValueChange = { fractions = it }, onValueChangeFinished = { applied = fractions },
                    enabled = timeline.startTime < timeline.endTime && !saving)
                key(window, aligned) {
                    val selected by produceState<UnifiedNetworkTimeline?>(null) {
                        value = withContext(Dispatchers.Default) { window.select(timeline, file.frameCount, aligned) }
                    }
                    val view = selected
                    if (view == null) LinearProgressIndicator() else LazyColumn(Modifier.fillMaxWidth().heightIn(max = 440.dp)) {
                        item { Text(stringResource(R.string.timeline_scope)) }
                        if (file.cellularTimeline) item { Text(stringResource(R.string.timeline_mixed)) }
                        else item { TextButton(onClick = { aligned = !aligned }, enabled = !saving) {
                            Text(stringResource(if (aligned) R.string.timeline_unalign else R.string.timeline_align))
                        } }
                        item { Text(stringResource(R.string.timeline_counts, view.events.size, view.temporalCorrelations.size)) }
                        item { TextButton(enabled = view.events.isNotEmpty() && !saving && pending == null, onClick = {
                            if (browser.current(source)) {
                                pending = view
                                if (!picker.safeLaunch("timeline-evidence.zip", context)) {
                                    pending = null
                                }
                            }
                            else notice = R.string.timeline_error
                        }) { Text(stringResource(R.string.timeline_save)) } }
                        items(view.limitations) { Text(it, style = MaterialTheme.typography.bodySmall) }
                        items(view.events) { event ->
                            HorizontalDivider()
                            Text("${event.track.wireName} · ${event.type}")
                            Text("${event.source} · ${event.id}", style = MaterialTheme.typography.bodySmall)
                            Text(stringResource(R.string.timeline_window, event.startTime, event.endTime) + " · " +
                                if (event.timeUncertaintyMillis > 0) "±${event.timeUncertaintyMillis} ms" else stringResource(R.string.timeline_unknown))
                            if (event.details["clipped"] == true) Text(stringResource(R.string.timeline_clipped))
                            LazyRow { items(event.sourceFrames) { n -> TextButton(onClick = {
                                if (browser.current(source)) open(n) else notice = R.string.timeline_error
                            }) { Text("#$n") } } }
                        }
                        items(view.temporalCorrelations) { Text("${it.fromEventId} ↔ ${it.toEventId}") }
                    }
                }
            }
        } })
}
