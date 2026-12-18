package com.example.layanalyzer.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.BitmapFactory
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.*
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.data.WebExchange
import com.example.layanalyzer.data.WebMessage
import kotlinx.coroutines.*
import org.json.JSONObject
import org.json.JSONArray

@Composable
internal fun WebExchangeBrowser(rows: List<WebExchange>, limited: Boolean, query: String, jump: (Long) -> Unit) {
    var selected by remember(rows) { mutableStateOf<WebExchange?>(null) }
    var action by remember(selected) { mutableStateOf("") }
    var pending by remember(rows) { mutableStateOf<WebExchange?>(null) }
    var failed by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val resolver = context.contentResolver
    val scope = rememberCoroutineScope()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        val item = pending
        pending = null
        if (uri != null) scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val bytes = requireNotNull(item).har().toByteArray()
                    ensureActive()
                    requireNotNull(resolver.openOutputStream(uri, "wt")).use { it.write(bytes) }
                    ensureActive()
                }
            } catch (error: Exception) {
                withContext(NonCancellable + Dispatchers.IO) { runCatching { resolver.delete(uri, null, null) } }
                if (error is CancellationException) throw error
                failed = true
            }
        }
    }
    if (failed) Text(stringResource(R.string.tls_capture_export_failed), color = MaterialTheme.colorScheme.error)
    if (limited) Text(stringResource(R.string.web_limited))
    LazyColumn {
        items(rows.filter { it.title.contains(query, true) }) { item ->
            TextButton({ selected = item }) { Text("#" + item.frame + "  " + item.title, maxLines = 3) }
        }
    }
    val item = selected ?: return
    if (action.isNotBlank()) {
        SensitivePlaintextExportDialog(stringResource(R.string.web_scope, action, item.frame), {
            runCatching {
                if (action == "HAR") {
                    pending = item
                    picker.launch("request-" + item.frame + ".har")
                } else {
                    val clip = ClipData.newPlainText("cURL", item.curl())
                    if (android.os.Build.VERSION.SDK_INT >= 33) clip.description.extras = android.os.PersistableBundle().apply {
                        putBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, true)
                    }
                    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
                }
            }.onFailure { failed = true }
            action = ""
        }, { action = "" })
        return
    }
    AlertDialog(onDismissRequest = { selected = null }, title = { Text(item.title, maxLines = 3) }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            if (item.limited) Text(stringResource(R.string.web_limited))
            if (item.query().isNotEmpty()) Text("Query\n" + item.query().joinToString("\n") { it.first + " = " + it.second })
            TextButton({ jump(item.frame) }) { Text("#" + item.frame + "  " + item.method) }
            MessageBody(item.request)
            if (item.responseFrame > 0) {
                TextButton({ jump(item.responseFrame) }) { Text("#" + item.responseFrame + "  " + item.status) }
                MessageBody(item.response)
            }
        }
    }, confirmButton = {
        TextButton({ selected = null }) { Text(stringResource(android.R.string.ok)) }
    }, dismissButton = {
        if (item.method.isNotBlank() && !item.limited && !limited) Row {
            TextButton({ action = "HAR" }) { Text("HAR") }
            TextButton({ action = "cURL" }) { Text("cURL") }
        }
    })
}

@Composable
private fun MessageBody(message: WebMessage) {
    if (message.headers.isNotEmpty()) Text("Headers\n" + message.headers.joinToString("\n") { it.first + " = " + it.second })
    if (message.cookies().isNotEmpty()) Text("Cookies\n" + message.cookies().joinToString("\n") { it.first + " = " + it.second })
    if (message.bytes.size() == 0) return
    var expanded by remember(message) { mutableStateOf(false) }
    TextButton({ expanded = !expanded }) { Text(if (expanded) "− Body" else "+ Body") }
    if (!expanded) return
    val data by produceState<ByteArray?>(null, message) {
        value = withContext(Dispatchers.Default) { runCatching { message.preview() }.getOrDefault(message.bytes.toByteArray()) }
    }
    val bytes = data ?: return
    if (message.header("content-type").startsWith("image/")) {
        val bitmap = remember(bytes) {
            val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)
            if (options.outWidth.toLong() * options.outHeight in 1L..4000000L)
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size) else null
        }
        if (bitmap != null) Image(bitmap.asImageBitmap(), null, Modifier.fillMaxWidth().heightIn(max = 300.dp))
        else Text(stringResource(R.string.web_limited))
        return
    }
    val color = MaterialTheme.colorScheme.primary
    val body = remember(bytes, color) {
        val raw = bytes.decodeToString(0, minOf(bytes.size, 32768)).trim()
        val formatted = runCatching {
            if (raw.count { it == '{' || it == '[' } > 128) raw
            else when (raw.firstOrNull()) {
                '{' -> JSONObject(raw).toString(2)
                '[' -> JSONArray(raw).toString(2)
                '<' -> raw.replace("><", ">\n<")
                else -> raw
            }
        }.getOrDefault(raw).take(32768)
        buildAnnotatedString {
            append(formatted)
            Regex("<[^<>]{1,512}>|\"[^\"\\n]{1,256}\"\\s*:").findAll(formatted).take(512).forEach {
                addStyle(SpanStyle(color = color), it.range.first, it.range.last + 1)
            }
        }
    }
    Text(body)
    if (bytes.size > 32768) Text(stringResource(R.string.web_limited))
}
