package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.example.layanalyzer.R
import com.example.layanalyzer.data.recipe.*
import com.example.layanalyzer.model.FileSessionInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
internal fun RecipeDialog(
    comparison: LocalRecipeComparison, file: FileSessionInfo?,
    locate: suspend (Side, RecipeReport, Long) -> Boolean, open: (Long) -> Unit, close: () -> Unit
) {
    var reports by remember { mutableStateOf(emptyMap<Side, RecipeReport>()) }
    var busy by remember { mutableStateOf(true) }
    var error by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    suspend fun work(block: suspend () -> Unit) {
        busy = true; error = false
        try { block() } catch (e: CancellationException) { throw e }
        catch (_: Exception) { error = true } finally { busy = false }
    }
    LaunchedEffect(comparison) { work { reports = comparison.load() } }
    AlertDialog(onDismissRequest = close, title = { Text(stringResource(R.string.recipe_title)) },
        confirmButton = { TextButton(onClick = close) { Text(stringResource(android.R.string.ok)) } },
        text = { Column(Modifier.verticalScroll(rememberScrollState())) {
            Text(stringResource(R.string.recipe_instructions))
            Row { Side.entries.forEach { side ->
                TextButton(enabled = !busy && file != null && !file.cellularTimeline, onClick = {
                    if (file != null) scope.launch { work { reports = reports + (side to comparison.record(side, file)) } }
                }) { Text(stringResource(R.string.recipe_record, side.name)) }
            } }
            if (busy) Text(stringResource(R.string.recipe_working))
            if (error) Text(stringResource(R.string.recipe_error))
            reports.forEach { (side, r) -> Text(stringResource(R.string.recipe_scope, side.name, r.fingerprint.take(12), r.frameCount)) }
            Metric.entries.forEach { metric ->
                Text(stringResource(when (metric) {
                    Metric.Setup -> R.string.recipe_setup
                    Metric.Retries -> R.string.recipe_retries
                    Metric.Loss -> R.string.recipe_loss
                }))
                for (side in Side.entries) {
                    val report = reports[side] ?: continue
                    val r = report.readings.getValue(metric)
                    Text("${side.name}: " + (r.value?.toString() ?: stringResource(when (r.reason!!) {
                        Missing.unavailable -> R.string.recipe_unavailable
                        Missing.truncated -> R.string.recipe_truncated
                        Missing.ambiguous -> R.string.recipe_ambiguous
                        Missing.incomplete -> R.string.recipe_incomplete
                    })))
                    for (n in r.frames) TextButton(enabled = !busy, onClick = { scope.launch { work {
                        if (locate(side, report, n)) open(n) else error = true
                    } } }) { Text("${side.name} #$n") }
                }
                if (reports.size == 2) Text("B − A: " + (delta(reports[Side.A]?.readings?.get(metric),
                    reports[Side.B]?.readings?.get(metric))?.toString() ?: stringResource(R.string.recipe_not_comparable)))
            }
        } })
}
