package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.LayerAnalyzerApplication
import com.example.layanalyzer.NativeEngine
import com.example.layanalyzer.R
import com.example.layanalyzer.ai.reference.ProtocolLearningRequest
import com.example.layanalyzer.ai.reference.ProtocolLearningResponse
import com.example.layanalyzer.model.AgentPrivacyMode
import kotlinx.coroutines.*
import org.json.JSONArray
import java.util.UUID

internal fun filterChoices(base: String, term: String) = buildList {
    add(R.string.filter_replace to term)
    if (base.isNotBlank()) {
        add(R.string.filter_and to "($base) && ($term)")
        add(R.string.filter_or to "($base) || ($term)")
        add(R.string.filter_and_not to "($base) && !($term)")
        add(R.string.filter_or_not to "($base) || !($term)")
    }
}

@Composable
internal fun FilterActions(
    base: String, term: String, apply: (String) -> Unit, prepare: (String) -> Unit, close: () -> Unit
) {
    var draft by remember { mutableStateOf(false) }
    DropdownMenuItem(
        text = { Text(stringResource(R.string.prepare_filter)) },
        trailingIcon = { Checkbox(draft, null) }, onClick = { draft = !draft }
    )
    filterChoices(base, term).forEach { (label, expression) ->
        DropdownMenuItem(text = {
            Column {
                Text(stringResource(label))
                Text(expression, maxLines = 1, style = MaterialTheme.typography.labelSmall)
            }
        }, onClick = {
            close()
            if (draft) prepare(expression) else apply(expression)
        })
    }
}

@Composable
internal fun FilterActionMenu(base: String, term: String, apply: (String) -> Unit, prepare: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        TextButton({ open = true }) { Text(stringResource(R.string.prepare_filter)) }
        DropdownMenu(open, { open = false }) { FilterActions(base, term, apply, prepare) { open = false } }
    }
}

private val suffix = Regex("(?:^|[\\s(!&|])([a-zA-Z][a-zA-Z0-9_.-]{1,255})(\\s*==\\s*)?$")
internal fun suggestions(text: String, lookup: (String, Int, Boolean) -> String): List<Pair<String, String>> {
    val match = suffix.find(text) ?: return emptyList()
    if (text.count { it == '"' } % 2 != 0) return emptyList()
    val field = match.groupValues[1]
    val values = match.groups[2] != null
    val fields = JSONArray(lookup(field, 24, values))
    return buildList {
        for (i in 0 until fields.length()) {
            val item = fields.getJSONObject(i)
            if (values) {
                val hints = item.getJSONArray("valueHints")
                for (j in 0 until hints.length()) {
                    val hint = hints.getJSONObject(j)
                    val value = hint.getString("value")
                    add("$value · " + hint.getString("label") to text.trimEnd() + " " + value)
                }
            } else {
                val name = item.getString("abbrev")
                val title = item.optString("blurb").ifBlank { item.optString("name") }
                add("$name · " + item.optString("type") + "\n" + title to text.dropLast(field.length) + name)
            }
        }
    }
}

@Composable
internal fun FilterSuggestions(text: String, change: (String) -> Unit) {
    var rows by remember(text) { mutableStateOf(emptyList<Pair<String, String>>()) }
    LaunchedEffect(text) {
        delay(180)
        rows = withContext(Dispatchers.Default) { suggestions(text, NativeEngine::suggestDisplayFilterFields) }
    }
    LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        items(rows) { (label, result) ->
            AssistChip({ change(result) }, { Text(label, Modifier.widthIn(max = 275.dp), maxLines = 2) })
        }
    }
}

@Composable
internal fun GenerateFilterButton(change: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    TextButton({ open = true }) { Text("AI · " + stringResource(R.string.ai_filter)) }
    if (!open) return
    val app = LocalContext.current.applicationContext as LayerAnalyzerApplication
    var intent by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableIntStateOf(0) }
    val scope = rememberCoroutineScope()
    AlertDialog(onDismissRequest = { open = false }, title = { Text(stringResource(R.string.ai_filter)) }, text = {
        Column {
            Text(stringResource(R.string.ai_filter_hint))
            OutlinedTextField(intent, { intent = it.take(512) }, enabled = !busy, maxLines = 4)
            if (busy) LinearProgressIndicator()
            if (error != 0) Text(stringResource(error), color = MaterialTheme.colorScheme.error)
        }
    }, dismissButton = { TextButton({ open = false }) { Text(stringResource(R.string.cancel)) } }, confirmButton = {
        Button(enabled = !busy && intent.isNotBlank(), onClick = {
            val token = app.sessionCoordinator.currentToken()
            busy = true
            error = 0
            scope.launch {
                try {
                    val settings = app.agentSettings.settings.normalized()
                    val client = withContext(Dispatchers.IO) { app.createProtocolLearningClient(settings) }
                    if (client == null || settings.privacyMode == AgentPrivacyMode.Unknown) {
                        error = R.string.ai_filter_config
                        return@launch
                    }
                    val request = ProtocolLearningRequest(UUID.randomUUID().toString(),
                        "Return one Wireshark display filter only. No prose, markdown, or code fences.",
                        intent.trim(), settings.privacyMode, client.capabilities.clampOutputTokens(512),
                        settings.maxModelRequestTimeoutSeconds * 1000L)
                    val valid = withContext(Dispatchers.IO) {
                        val response = client.answer(request) {}
                        (response as? ProtocolLearningResponse.Markdown)?.text?.trim()?.takeIf {
                            it.length in 1..2048 && app.sessionCoordinator.validateDisplayFilter(it, token).isSuccess
                        }
                    }
                    if (valid != null && app.sessionCoordinator.currentToken() == token) {
                        change(valid)
                        open = false
                    } else error = R.string.ai_filter_error
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    error = R.string.ai_filter_error
                } finally {
                    busy = false
                }
            }
        }) { Text(stringResource(R.string.ai_filter)) }
    })
}
