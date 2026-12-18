package com.example.layanalyzer.ui.components

import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.example.layanalyzer.R
import com.example.layanalyzer.model.TimeShift
import java.math.BigDecimal

data class TimeActions(
    val frame: Long = 0, val refs: Set<Long> = emptySet(),
    val toggle: (Long) -> Unit = {}, val jump: (Long) -> Unit = {}
)

@Composable
internal fun TimeMenu(actions: TimeActions, dismiss: () -> Unit) {
    val frame = actions.frame
    if (frame <= 0) return
    DropdownMenuItem(text = { Text(stringResource(R.string.time_ref) + if (frame in actions.refs) " ✓" else "") },
        onClick = { dismiss(); actions.toggle(frame) })
    listOf(R.string.time_prev to actions.refs.filter { it < frame }.maxOrNull(),
        R.string.time_next to actions.refs.filter { it > frame }.minOrNull()).forEach { (label, n) ->
        if (n != null) DropdownMenuItem(text = { Text(stringResource(label) + " #$n") },
            onClick = { dismiss(); actions.jump(n) })
    }
}

@Composable
internal fun TimeShiftButton(current: TimeShift, change: (TimeShift) -> Unit) {
    var open by remember { mutableStateOf(false) }
    TextButton({ open = true }) { Text(stringResource(R.string.time_shift) + if (current != TimeShift()) " ✓" else " ›") }
    if (!open) return
    var linear by remember { mutableStateOf(current.first > 0) }
    var export by remember { mutableStateOf(current.exportShift) }
    fun seconds(ns: Long) = BigDecimal.valueOf(ns, 9).stripTrailingZeros().toPlainString()
    val fields = remember { mutableStateListOf(seconds(current.offset), current.first.toString(), seconds(current.start),
        current.last.toString(), seconds(current.end)) }
    val shift = runCatching {
        if (linear) TimeShift(0, fields[1].toInt(), TimeShift.nanos(fields[2]), fields[3].toInt(),
            TimeShift.nanos(fields[4]), export).also { require(it.first > 0 && it.last > it.first && it.end > it.start) }
        else TimeShift(offset = TimeShift.nanos(fields[0]), exportShift = export)
    }.getOrNull()
    AlertDialog({ open = false }, title = { Text(stringResource(R.string.time_shift)) }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(linear, { linear = it }); Text(stringResource(R.string.time_linear))
            }
            for (i in if (linear) 1..4 else 0..0) OutlinedTextField(fields[i], { fields[i] = it.take(30) },
                singleLine = true, label = { Text(listOf("+1.250s / -300ms", "A #", "A (s)", "B #", "B (s)")[i]) })
            if (shift == null) Text(stringResource(R.string.time_invalid), color = MaterialTheme.colorScheme.error)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(export, { export = it }); Text(stringResource(R.string.time_export))
            }
        }
    }, confirmButton = {
        Button({ shift?.let(change); open = false }, enabled = shift != null) { Text(stringResource(R.string.tool_save)) }
    }, dismissButton = { TextButton({ change(TimeShift()); open = false }) { Text(stringResource(R.string.tool_reset)) } })
}
