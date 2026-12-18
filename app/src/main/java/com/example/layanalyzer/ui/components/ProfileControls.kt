package com.example.layanalyzer.ui.components

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import com.example.layanalyzer.R
import com.example.layanalyzer.model.AnalyzerPreferences
import com.example.layanalyzer.model.PacketColorRule

@Composable
internal fun ProfileControls(profiles: Map<String, AnalyzerPreferences>, p: AnalyzerPreferences, change: (AnalyzerPreferences) -> Unit) {
    val context = LocalContext.current
    val names = mapOf("Default" to R.string.profile_default, "Web" to R.string.profile_web,
        "VoIP" to R.string.profile_voip, "5G" to R.string.profile_5g)
    var name by remember { mutableStateOf("") }
    var expanded by remember { mutableStateOf(false) }
    fun select(profile: AnalyzerPreferences) = change(profile.copy(uiLanguage = p.uiLanguage,
        offlineFeatures = p.offlineFeatures, defaultTreeExpansionDepth = p.defaultTreeExpansionDepth))
    Text(stringResource(R.string.profiles), style = MaterialTheme.typography.titleSmall)
    Box {
        TextButton({ expanded = true }) { Text((names[p.profile]?.let { stringResource(it) } ?: p.profile) + " ▾") }
        DropdownMenu(expanded, { expanded = false }) {
            profiles.forEach { (key, profile) ->
                DropdownMenuItem(text = { Text(names[key]?.let { stringResource(it) } ?: key) },
                    onClick = { expanded = false; select(profile) })
            }
        }
    }
    OutlinedTextField(name, { name = it.take(48) }, singleLine = true, label = { Text(stringResource(R.string.tool_name)) })
    val valid = name.isNotBlank() && name.trim() !in profiles
    Row {
        TextButton({ select(AnalyzerPreferences(profile = name.trim(), rules = PacketColorRule.defaults(context))); name = "" },
            enabled = valid) { Text(stringResource(R.string.profile_new)) }
        TextButton({ change(p.copy(profile = name.trim())); name = "" }, enabled = valid) { Text(stringResource(R.string.profile_copy)) }
    }
    Text(stringResource(R.string.columns), style = MaterialTheme.typography.titleSmall)
    p.columns.forEachIndexed { i, field ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(field !in p.hiddenColumns, { visible -> change(p.copy(hiddenColumns =
                if (visible) p.hiddenColumns - field else p.hiddenColumns + field)) })
            Text(field, Modifier.weight(1f).horizontalScroll(rememberScrollState()))
            OrderButtons(i, p.columns.size, { j -> change(p.copy(columns = p.columns.toMutableList().apply { add(j, removeAt(i)) })) },
                { change(p.copy(columns = p.columns - field, hiddenColumns = p.hiddenColumns - field)) })
        }
    }
}
