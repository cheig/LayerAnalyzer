package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.example.layanalyzer.R
import com.example.layanalyzer.data.CAPTURE_NAME_LIMIT
import com.example.layanalyzer.data.CellularRawRepository
import com.example.layanalyzer.data.normalizedCaptureName
import com.example.layanalyzer.model.RecentCapture
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun CellularCaptureHistory(
    captures: List<RecentCapture>,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier,
    actions: CaptureHistoryActions = remember { CaptureHistoryActions() },
    onRename: (suspend (RecentCapture, String) -> Unit)? = null,
    onDelete: (suspend (List<RecentCapture>) -> com.example.layanalyzer.model.CaptureHistoryDeleteResult)? = null
) {
    Column(modifier.fillMaxWidth()) {
        if (onDelete != null) {
            CaptureHistorySelectionButton(actions, captures.isNotEmpty())
            CaptureHistoryProgress(actions)
        }
        ManagedCaptureHistoryList(captures, cellular = true, onOpen = { onSelect(requireNotNull(it.cellularRaw).captureId) },
            actions = actions, onDelete = onDelete, onRename = onRename, modifier = Modifier.weight(1f))
    }
}

@Composable
internal fun CellularCaptureRenameDialog(captureId: String, displayName: String, onSaved: (String) -> Unit, onDismiss: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val repository = remember(context) { CellularRawRepository(context) }
    CaptureRenameDialog(captureId, displayName,
        onRename = { withContext(Dispatchers.IO) { repository.rename(captureId, it) } },
        onSaved = onSaved, onDismiss = onDismiss)
}

@Composable
internal fun CaptureRenameDialog(
    key: String,
    displayName: String,
    onRename: suspend (String) -> Unit,
    onSaved: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var name by rememberSaveable(key) { mutableStateOf(displayName) }
    var saving by remember(key) { mutableStateOf(false) }
    var failed by remember(key) { mutableStateOf(false) }
    val normalized = normalizedCaptureName(name)
    AlertDialog(
        onDismissRequest = { if (!saving) onDismiss() },
        title = { Text(stringResource(R.string.cell_capture_rename)) },
        text = {
            Column {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it; failed = false },
                    label = { Text(stringResource(R.string.cell_capture_name)) },
                    singleLine = true,
                    enabled = !saving,
                    isError = normalized == null && name.isNotBlank(),
                    supportingText = { Text(stringResource(R.string.cell_capture_name_limit, CAPTURE_NAME_LIMIT)) },
                    modifier = Modifier.fillMaxWidth().testTag("history-rename-name")
                )
                if (failed) Text(stringResource(R.string.cell_capture_rename_failed), color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = {
            TextButton(enabled = !saving && normalized != null, onClick = {
                val newName = normalized ?: return@TextButton
                if (saving) return@TextButton
                saving = true
                failed = false
                scope.launch {
                    try { onRename(newName); onSaved(newName) }
                    catch (_: IOException) { failed = true }
                    finally { saving = false }
                }
            }) { Text(stringResource(R.string.save)) }
        },
        dismissButton = {
            TextButton(enabled = !saving, onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        }
    )
}
