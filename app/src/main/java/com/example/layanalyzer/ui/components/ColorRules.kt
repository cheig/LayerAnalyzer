package com.example.layanalyzer.ui.components

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.LayerAnalyzerApplication
import com.example.layanalyzer.R
import com.example.layanalyzer.model.PacketColorRule
import kotlinx.coroutines.*

internal fun PacketColorRule.palette(surface: Color): Pair<Color, Color> {
    fun parse(hex: String) = Color(0xff000000.toInt() or hex.drop(1).toInt(16))
    val bg = lerp(surface, parse(background), 0.4f)
    val fg = parse(foreground)
    val a = bg.luminance() + 0.05f
    val b = fg.luminance() + 0.05f
    return bg to when {
        maxOf(a, b) / minOf(a, b) >= 4.5f -> fg
        a > 0.229f -> Color.Black
        else -> Color.White
    }
}

@Composable
internal fun OrderButtons(i: Int, size: Int, move: (Int) -> Unit, remove: () -> Unit) {
    TextButton({ move(i - 1) }, Modifier.width(44.dp), enabled = i > 0) { Text("↑") }
    TextButton({ move(i + 1) }, Modifier.width(44.dp), enabled = i + 1 < size) { Text("↓") }
    TextButton(remove, Modifier.width(44.dp)) { Text("×") }
}

@Composable
internal fun ColorRuleSettings(initial: List<PacketColorRule>, change: (List<PacketColorRule>) -> Unit) {
    var open by remember { mutableStateOf(false) }
    TextButton({ open = true }) { Text(stringResource(R.string.color_rules) + " (" + initial.size + ") ›") }
    if (!open) return
    val context = LocalContext.current
    val app = context.applicationContext as LayerAnalyzerApplication
    val scope = rememberCoroutineScope()
    var rules by remember { mutableStateOf(initial) }
    var edit by remember { mutableStateOf<Int?>(null) }
    var error by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    fun runIo(task: suspend () -> Unit) {
        busy = true
        error = false
        scope.launch {
            try { task() } catch (e: CancellationException) { throw e }
            catch (_: Exception) { error = true } finally { busy = false }
        }
    }
    val load = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) runIo {
            rules = withContext(Dispatchers.IO) {
                context.contentResolver.openInputStream(uri)!!.bufferedReader().use { reader ->
                    val buffer = CharArray(8192)
                    PacketColorRule.decode(buildString {
                        while (true) {
                            val n = reader.read(buffer)
                            if (n < 0) break
                            require(length + n <= 524288)
                            append(buffer, 0, n)
                        }
                    })
                }
            }
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri != null) runIo { withContext(Dispatchers.IO) {
            context.contentResolver.openOutputStream(uri, "wt")!!.bufferedWriter().use { it.write(PacketColorRule.encode(rules)) }
        } }
    }
    AlertDialog(onDismissRequest = { open = false }, title = { Text(stringResource(R.string.color_rules)) }, text = {
        Column {
            Row(Modifier.horizontalScroll(rememberScrollState())) {
                TextButton({ edit = rules.size }, enabled = rules.size < PacketColorRule.MAX) { Text("+") }
                TextButton({ rules = PacketColorRule.defaults(context) }) { Text(stringResource(R.string.tool_reset)) }
                TextButton({ load.launch(arrayOf("*/*")) }) { Text(stringResource(R.string.tool_import)) }
                TextButton({ save.launch("coloring_rules.json") }) { Text(stringResource(R.string.tool_export)) }
            }
            Text(stringResource(R.string.rule_io), style = MaterialTheme.typography.labelSmall)
            Row(Modifier.horizontalScroll(rememberScrollState())) {
                PacketColorRule.presets.forEach { (group, preset) ->
                    TextButton({ rules = (preset + rules).distinctBy { it.filter } },
                        enabled = rules.size + preset.size <= PacketColorRule.MAX) { Text("+ $group") }
                }
            }
            if (error) Text(stringResource(R.string.rule_error), color = MaterialTheme.colorScheme.error)
            if (busy) LinearProgressIndicator()
            LazyColumn(Modifier.heightIn(max = 350.dp)) {
                items(rules.size) { i ->
                    val rule = rules[i]
                    val (bg, fg) = rule.palette(MaterialTheme.colorScheme.surface)
                    Row(Modifier.background(bg), verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(rule.enabled, { rules = rules.toMutableList().apply { set(i, rule.copy(enabled = it)) } })
                        Text(rule.name, Modifier.weight(1f).clickable { edit = i }.padding(vertical = 10.dp), color = fg)
                        OrderButtons(i, rules.size, { j -> rules = rules.toMutableList().apply { add(j, removeAt(i)) } },
                            { rules = rules.toMutableList().apply { removeAt(i) } })
                    }
                }
            }
        }
    }, confirmButton = {
        Button(enabled = !busy, onClick = {
            val candidate = rules
            runIo {
                val token = app.sessionCoordinator.currentToken()
                withContext(Dispatchers.IO) {
                    candidate.filter { it.enabled }.forEach {
                        app.sessionCoordinator.validateDisplayFilter(it.filter, token).getOrThrow()
                    }
                }
                change(candidate)
                open = false
            }
        }) { Text(stringResource(R.string.tool_save)) }
    }, dismissButton = { TextButton({ open = false }) { Text(stringResource(R.string.cancel)) } })
    edit?.let { i ->
        var r by remember(i) { mutableStateOf(rules.getOrNull(i) ?: PacketColorRule("", "")) }
        AlertDialog(onDismissRequest = { edit = null }, text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(r.name, { r = r.copy(name = it) }, label = { Text(stringResource(R.string.tool_name)) })
                OutlinedTextField(r.filter, { r = r.copy(filter = it) }, label = { Text(stringResource(R.string.display_filter)) })
                OutlinedTextField(r.foreground, { r = r.copy(foreground = it) }, label = { Text(stringResource(R.string.rule_fg)) })
                OutlinedTextField(r.background, { r = r.copy(background = it) }, label = { Text(stringResource(R.string.rule_bg)) })
            }
        }, confirmButton = { Button({
            rules = rules.toMutableList().apply { if (i == size) add(0, r) else set(i, r) }
            edit = null
        }, enabled = r.valid()) { Text(stringResource(R.string.tool_save)) } })
    }
}
