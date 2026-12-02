// Copyright (c) 2026 cheig; GPL-3.0.
package com.example.layanalyzer.ui.components

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R

/** Manual instructions only: opening help never reads or changes device trust. */
@Composable
internal fun RootCaHelpButton() {
    var expanded by rememberSaveable { mutableStateOf(false) }
    TextButton(onClick = { expanded = true }) {
        Text(stringResource(R.string.root_ca_help_title))
    }
    if (expanded) RootCaHelpDialog { expanded = false }
}

@Composable
private fun RootCaHelpDialog(onDismiss: () -> Unit) {
    val uriHandler = LocalUriHandler.current
    val context = LocalContext.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.root_ca_help_title)) },
        text = {
            SelectionContainer {
                Column(
                    Modifier.fillMaxWidth().heightIn(max = 480.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(stringResource(R.string.root_ca_help_intro))
                    listOf(
                        R.string.root_ca_help_prepare_title to R.string.root_ca_help_prepare,
                        R.string.root_ca_help_module_title to R.string.root_ca_help_module,
                        R.string.root_ca_help_single_title to R.string.root_ca_help_single,
                        R.string.root_ca_help_commands_title to R.string.root_ca_help_commands,
                        R.string.root_ca_help_verify_title to R.string.root_ca_help_verify,
                        R.string.root_ca_help_remove_title to R.string.root_ca_help_remove
                    ).forEach { (title, body) ->
                        Text(stringResource(title), style = MaterialTheme.typography.titleSmall)
                        Text(stringResource(body), style = MaterialTheme.typography.bodyMedium)
                    }
                    listOf(
                        R.string.root_ca_help_project to "https://github.com/NVISOsecurity/AlwaysTrustUserCerts",
                        R.string.root_ca_help_magisk to "https://topjohnwu.github.io/Magisk/guides.html"
                    ).forEach { (label, url) ->
                        Text(url, style = MaterialTheme.typography.bodySmall)
                        TextButton(onClick = {
                            runCatching { uriHandler.openUri(url) }.onFailure {
                                Toast.makeText(context, R.string.root_ca_help_link_failed, Toast.LENGTH_LONG).show()
                            }
                        }) { Text(stringResource(label)) }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
        }
    )
}
