// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ui.components

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.security.KeyChain
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.capture.tls.TlsCaExportPlan
import com.example.layanalyzer.capture.tls.TlsCaInstallObservation
import com.example.layanalyzer.capture.tls.TlsCaInstallPlan
import com.example.layanalyzer.capture.tls.TlsCaInstallRoute
import com.example.layanalyzer.capture.tls.TlsCaManagerHolder
import com.example.layanalyzer.capture.tls.TlsCaPublicExport
import com.example.layanalyzer.capture.tls.TlsCaState
import com.example.layanalyzer.capture.tls.TlsCaStatus
import com.example.layanalyzer.capture.tls.TlsCaUiOperations
import com.example.layanalyzer.capture.tls.TlsCertificateErrorCode
import com.example.layanalyzer.capture.tls.TlsCertificateException
import com.example.layanalyzer.capture.tls.TlsFixtureTestStatus
import com.example.layanalyzer.capture.tls.TlsTargetAppStatus
import java.io.ByteArrayOutputStream
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The MIME type SAF is asked to suggest for the exported `.cer` file. */
private const val TLS_CA_MIME_TYPE = "application/x-x509-ca-cert"
private const val TLS_CA_BACKUP_MIME_TYPE = "application/x-pkcs12"

/**
 * The CA install wizard (design §7.3, TLS-305).
 *
 * It shows the published CA's name, fingerprint and validity, exports only the
 * public `.cer`, installs via the system certificate installer on API 26–29 or
 * guides the user to settings on API 30+, and reports what was actually observed.
 *
 * It never claims more than it knows:
 *  - a completed system installer is "the dialog was completed", not "trusted"
 *    (the system user-CA store is not queryable and a completed dialog is not a
 *    trust decision by any app, §7.3.3);
 *  - the in-app fixture test and the target-app connection are shown as
 *    not-run/unknown because nothing here observes them;
 *  - `reset` still goes through the process-wide manager, so it is refused
 *    (`CAPTURE_ACTIVE`) while a capture holds a lease.
 */
@Composable
internal fun TlsCertificateSetupDialog(
    captureRunning: Boolean,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val operations = remember(context) {
        TlsCaUiOperations(TlsCaManagerHolder.get(context))
    }

    var status by remember { mutableStateOf<TlsCaStatus?>(null) }
    var exported by remember { mutableStateOf<TlsCaPublicExport?>(null) }
    var busy by remember { mutableStateOf(false) }
    var errorCode by remember { mutableStateOf<TlsCertificateErrorCode?>(null) }
    var installObservation by remember { mutableStateOf(TlsCaInstallObservation.NOT_ATTEMPTED) }
    var exportMessage by remember { mutableStateOf<Int?>(null) }
    var backupMessage by remember { mutableStateOf<Int?>(null) }
    var pendingBackupBytes by remember { mutableStateOf<ByteArray?>(null) }
    var pendingImportBytes by remember { mutableStateOf<ByteArray?>(null) }
    var showingExportPasswordDialog by remember { mutableStateOf(false) }
    var showingImportPasswordDialog by remember { mutableStateOf(false) }
    var confirmingReset by remember { mutableStateOf(false) }

    fun clearPendingBackup() {
        pendingBackupBytes?.fill(0)
        pendingBackupBytes = null
    }

    fun clearPendingImport() {
        pendingImportBytes?.fill(0)
        pendingImportBytes = null
    }

    DisposableEffect(Unit) {
        onDispose {
            clearPendingBackup()
            clearPendingImport()
        }
    }

    // The CA read touches the filesystem and the Keystore, so it is off the main
    // thread. A read never generates or resets anything.
    LaunchedEffect(Unit) {
        status = try {
            operations.refresh()
        } catch (error: TlsCertificateException) {
            errorCode = error.code
            null
        }
    }

    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(TLS_CA_MIME_TYPE)
    ) { uri ->
        val data = exported
        if (uri == null || data == null) return@rememberLauncherForActivityResult
        val written = runCatching {
            context.contentResolver.openOutputStream(uri)?.use { output ->
                // Public DER only; TlsCertificateManager.exportPublicCertificate
                // returns no private key. Nothing else ever reaches this output.
                output.write(data.certificateDer)
                output.flush()
            } != null
        }.getOrDefault(false)
        exportMessage = if (written) R.string.tls_ca_setup_export_done else R.string.tls_ca_setup_export_failed
        if (written) exported = null
    }

    val installLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        // RESULT_OK is "the system dialog completed", nothing more (§7.3.3).
        installObservation = TlsCaInstallPlan.observationForResult(result.resultCode == Activity.RESULT_OK)
    }

    fun run(block: suspend () -> Unit) {
        scope.launch {
            busy = true
            errorCode = null
            try {
                block()
            } catch (error: TlsCertificateException) {
                errorCode = error.code
            } finally {
                busy = false
            }
        }
    }

    val backupCreateLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(TLS_CA_BACKUP_MIME_TYPE)
    ) { uri ->
        val data = pendingBackupBytes
        if (uri == null || data == null) {
            clearPendingBackup()
            return@rememberLauncherForActivityResult
        }
        run {
            val written = withContext(Dispatchers.IO) {
                try {
                    runCatching {
                        context.contentResolver.openOutputStream(uri)?.use { output ->
                            output.write(data)
                            output.flush()
                        } != null
                    }.getOrDefault(false)
                } finally {
                    data.fill(0)
                    pendingBackupBytes = null
                }
            }
            backupMessage = if (written) R.string.tls_ca_setup_backup_done else R.string.tls_ca_setup_backup_failed
        }
    }

    val backupOpenLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        run {
            backupMessage = null
            val bytes = withContext(Dispatchers.IO) {
                readBoundedBackupBytes(context, uri, TlsCaExportPlan.MAX_BACKUP_FILE_BYTES)
            }
            clearPendingImport()
            pendingImportBytes = bytes
            showingImportPasswordDialog = true
        }
    }

    fun launchExport() = run {
        exportMessage = null
        val data = operations.export()
        exported = data
        exportLauncher.safeLaunch(TlsCaExportPlan.suggestedFileName(data.caId), context)
    }

    fun launchInstall() = run {
        when (TlsCaInstallPlan.routeFor(Build.VERSION.SDK_INT)) {
            TlsCaInstallRoute.SystemInstallIntent -> {
                val data = exported ?: operations.export().also { exported = it }
                val intent = KeyChain.createInstallIntent().apply {
                    putExtra(KeyChain.EXTRA_CERTIFICATE, data.certificateDer)
                    putExtra(KeyChain.EXTRA_NAME, data.subjectName)
                }
                if (intent.resolveActivity(context.packageManager) != null) {
                    if (!installLauncher.safeLaunch(intent, context)) {
                        installObservation = TlsCaInstallPlan.observationForGuidance()
                    }
                } else {
                    // No installer resolved: report the honest "no result", never
                    // "installed". The user can still install from settings.
                    installObservation = TlsCaInstallPlan.observationForGuidance()
                }
            }
            // API 30+ must not call createInstallIntent() to pretend to install a
            // CA; the system settings is the only route, and it has no result.
            TlsCaInstallRoute.SettingsGuidance ->
                installObservation = TlsCaInstallPlan.observationForGuidance()
        }
    }

    val state = status?.state
    val exportable = state != null && state != TlsCaState.MISSING

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(stringResource(R.string.tls_ca_setup_title)) },
        text = {
            Column(
                Modifier.fillMaxWidth().heightIn(max = 520.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(stringResource(R.string.tls_ca_setup_description), style = MaterialTheme.typography.bodySmall)
                RootCaHelpButton()

                HorizontalDivider(Modifier.padding(vertical = 4.dp))
                TlsCaStatusBlock(status)

                HorizontalDivider(Modifier.padding(vertical = 4.dp))
                Button(
                    onClick = { run { status = operations.generate() } },
                    // Only a missing CA is generated; a damaged or unusable one is
                    // recovered with reset, exactly like TlsCertificateManager says.
                    enabled = !busy && (state == null || state == TlsCaState.MISSING),
                    modifier = Modifier.fillMaxWidth()
                ) { Text(stringResource(R.string.tls_ca_setup_generate)) }

                OutlinedButton(
                    onClick = { launchExport() },
                    enabled = !busy && exportable,
                    modifier = Modifier.fillMaxWidth()
                ) { Text(stringResource(R.string.tls_ca_setup_export)) }
                Text(
                    stringResource(R.string.tls_ca_setup_export_description),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                exportMessage?.let { Text(stringResource(it), style = MaterialTheme.typography.labelSmall) }

                HorizontalDivider(Modifier.padding(vertical = 4.dp))
                Text(stringResource(R.string.tls_ca_setup_backup_title), style = MaterialTheme.typography.labelLarge)
                Text(
                    stringResource(R.string.tls_ca_setup_backup_description),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedButton(
                    onClick = {
                        backupMessage = null
                        errorCode = null
                        showingExportPasswordDialog = true
                    },
                    enabled = !busy && state == TlsCaState.READY,
                    modifier = Modifier.fillMaxWidth()
                ) { Text(stringResource(R.string.tls_ca_setup_backup)) }
                OutlinedButton(
                    onClick = {
                        backupMessage = null
                        errorCode = null
                        // 使用 */* 避免部分 Android 文件管理器过滤 .p12/.pfx 导致无法选择。
                        backupOpenLauncher.safeLaunch(arrayOf("*/*"), context)
                    },
                    enabled = !busy && !captureRunning,
                    modifier = Modifier.fillMaxWidth()
                ) { Text(stringResource(R.string.tls_ca_setup_import)) }
                backupMessage?.let { Text(stringResource(it), style = MaterialTheme.typography.labelSmall) }

                OutlinedButton(
                    onClick = { launchInstall() },
                    enabled = !busy && exportable,
                    modifier = Modifier.fillMaxWidth()
                ) { Text(stringResource(R.string.tls_ca_setup_install)) }
                Text(
                    stringResource(
                        when (TlsCaInstallPlan.routeFor(Build.VERSION.SDK_INT)) {
                            TlsCaInstallRoute.SystemInstallIntent -> R.string.tls_ca_setup_install_legacy_hint
                            TlsCaInstallRoute.SettingsGuidance -> R.string.tls_ca_setup_install_modern_hint
                        }
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                TextButton(
                    onClick = { runCatching { context.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) } },
                    enabled = !busy
                ) { Text(stringResource(R.string.tls_ca_setup_open_settings)) }

                HorizontalDivider(Modifier.padding(vertical = 4.dp))
                TlsCaReturnedStatuses(
                    installObservation = installObservation,
                    fixture = TlsFixtureTestStatus.NOT_RUN,
                    target = TlsTargetAppStatus.UNKNOWN
                )

                HorizontalDivider(Modifier.padding(vertical = 4.dp))
                Text(
                    stringResource(R.string.tls_ca_setup_trust_scope_notice),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                status?.let { current ->
                    if (current.systemStoreRemovalRequired) {
                        Text(
                            stringResource(R.string.tls_ca_setup_previous_ca_notice),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }

                // A running capture freezes its own configuration, so the CA must
                // not be replaced under it: the button is disabled here *and* the
                // manager refuses with CAPTURE_ACTIVE below. Disabling it matters
                // because a capture without TLS interception holds no lease, so
                // the manager alone would let the reset through while the notice
                // above still claimed it was blocked.
                TextButton(onClick = { confirmingReset = true }, enabled = !busy && !captureRunning) {
                    Text(stringResource(R.string.tls_ca_setup_reset))
                }
                if (captureRunning) {
                    Text(
                        stringResource(R.string.tls_ca_setup_reset_blocked),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                errorCode?.let { code ->
                    Text(
                        tlsCaErrorText(code),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                if (busy) Text(stringResource(R.string.tls_ca_setup_busy), style = MaterialTheme.typography.labelSmall)
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss, enabled = !busy) { Text(stringResource(R.string.close)) }
        }
    )

    if (confirmingReset) {
        AlertDialog(
            onDismissRequest = { confirmingReset = false },
            title = { Text(stringResource(R.string.tls_ca_setup_reset_confirm_title)) },
            text = { Text(stringResource(R.string.tls_ca_setup_reset_confirm)) },
            confirmButton = {
                Button(onClick = {
                    confirmingReset = false
                    run {
                        status = operations.reset()
                        exported = null
                        exportMessage = null
                        backupMessage = null
                        installObservation = TlsCaInstallObservation.NOT_ATTEMPTED
                    }
                }) { Text(stringResource(R.string.tls_ca_setup_reset)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmingReset = false }) { Text(stringResource(R.string.cancel)) }
            }
        )
    }

    if (showingExportPasswordDialog) {
        TlsCaExportPasswordDialog(
            busy = busy,
            onConfirm = { passwordChars ->
                showingExportPasswordDialog = false
                run {
                    try {
                        val bytes = operations.exportBackup(passwordChars)
                        clearPendingBackup()
                        pendingBackupBytes = bytes
                        if (!backupCreateLauncher.safeLaunch(
                                TlsCaExportPlan.suggestedBackupFileName(status?.caId),
                                context
                            )
                        ) {
                            clearPendingBackup()
                            backupMessage = R.string.tls_ca_setup_backup_failed
                        }
                    } finally {
                        passwordChars.fill('\u0000')
                    }
                }
            },
            onDismiss = { showingExportPasswordDialog = false }
        )
    }

    if (showingImportPasswordDialog) {
        TlsCaImportPasswordDialog(
            busy = busy,
            hasExistingCa = state != null && state != TlsCaState.MISSING,
            onConfirm = { passwordChars, onWrongPassword ->
                val bytes = pendingImportBytes
                if (bytes == null) {
                    passwordChars.fill('\u0000')
                    showingImportPasswordDialog = false
                } else {
                    run {
                        try {
                            val imported = operations.importBackup(bytes, passwordChars)
                            clearPendingImport()
                            showingImportPasswordDialog = false
                            status = imported
                            exported = null
                            exportMessage = null
                            backupMessage = R.string.tls_ca_setup_import_done
                            installObservation = TlsCaInstallObservation.NOT_ATTEMPTED
                        } catch (error: TlsCertificateException) {
                            if (error.code == TlsCertificateErrorCode.WRONG_PASSWORD) {
                                onWrongPassword()
                            } else {
                                clearPendingImport()
                                showingImportPasswordDialog = false
                                throw error
                            }
                        } finally {
                            passwordChars.fill('\u0000')
                        }
                    }
                }
            },
            onDismiss = {
                clearPendingImport()
                showingImportPasswordDialog = false
            }
        )
    }
}

@Composable
private fun TlsCaExportPasswordDialog(
    busy: Boolean,
    onConfirm: (CharArray) -> Unit,
    onDismiss: () -> Unit
) {
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var mismatch by remember { mutableStateOf(false) }
    var invalid by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = {
            if (!busy) {
                password = ""
                confirmPassword = ""
                onDismiss()
            }
        },
        title = { Text(stringResource(R.string.tls_ca_setup_backup_dialog_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.tls_ca_setup_backup_warning), style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        mismatch = false
                        invalid = false
                    },
                    label = { Text(stringResource(R.string.tls_ca_setup_backup_password_label)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = confirmPassword,
                    onValueChange = {
                        confirmPassword = it
                        mismatch = false
                    },
                    label = { Text(stringResource(R.string.tls_ca_setup_backup_password_confirm_label)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                if (invalid) {
                    Text(
                        stringResource(
                            R.string.tls_ca_setup_backup_password_invalid,
                            TlsCaExportPlan.MIN_BACKUP_PASSWORD_LENGTH
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                if (mismatch) {
                    Text(
                        stringResource(R.string.tls_ca_setup_backup_password_mismatch),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !busy,
                onClick = {
                    if (password != confirmPassword) {
                        mismatch = true
                        return@Button
                    }
                    val chars = password.toCharArray()
                    if (!TlsCaExportPlan.isExportPasswordValid(chars)) {
                        chars.fill('\u0000')
                        invalid = true
                        return@Button
                    }
                    password = ""
                    confirmPassword = ""
                    onConfirm(chars)
                }
            ) { Text(stringResource(R.string.tls_ca_setup_backup_confirm)) }
        },
        dismissButton = {
            TextButton(
                enabled = !busy,
                onClick = {
                    password = ""
                    confirmPassword = ""
                    onDismiss()
                }
            ) { Text(stringResource(R.string.cancel)) }
        }
    )
}

@Composable
private fun TlsCaImportPasswordDialog(
    busy: Boolean,
    hasExistingCa: Boolean,
    onConfirm: (CharArray, onWrongPassword: () -> Unit) -> Unit,
    onDismiss: () -> Unit
) {
    var password by remember { mutableStateOf("") }
    var wrongPassword by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = {
            if (!busy) {
                password = ""
                onDismiss()
            }
        },
        title = { Text(stringResource(R.string.tls_ca_setup_import_dialog_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.tls_ca_setup_import_dialog_hint), style = MaterialTheme.typography.bodySmall)
                if (hasExistingCa) {
                    Text(
                        stringResource(R.string.tls_ca_setup_import_replace_notice),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        wrongPassword = false
                    },
                    label = { Text(stringResource(R.string.tls_ca_setup_import_password_label)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                if (wrongPassword) {
                    Text(
                        stringResource(R.string.tls_ca_setup_error_wrong_password),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !busy,
                onClick = {
                    val chars = password.toCharArray()
                    password = ""
                    wrongPassword = false
                    onConfirm(chars) { wrongPassword = true }
                }
            ) { Text(stringResource(R.string.tls_ca_setup_import_confirm)) }
        },
        dismissButton = {
            TextButton(
                enabled = !busy,
                onClick = {
                    password = ""
                    onDismiss()
                }
            ) { Text(stringResource(R.string.cancel)) }
        }
    )
}

private fun readBoundedBackupBytes(context: Context, uri: Uri, maxBytes: Int): ByteArray {
    val stream = context.contentResolver.openInputStream(uri)
        ?: throw TlsCertificateException(TlsCertificateErrorCode.IO_ERROR)
    return stream.use { input ->
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        var total = 0
        while (true) {
            val count = input.read(buffer)
            if (count == -1) break
            if (count == 0) throw TlsCertificateException(TlsCertificateErrorCode.IO_ERROR)
            total += count
            if (total > maxBytes) {
                throw TlsCertificateException(TlsCertificateErrorCode.INVALID_ARGUMENT)
            }
            output.write(buffer, 0, count)
        }
        val bytes = output.toByteArray()
        if (bytes.isEmpty()) throw TlsCertificateException(TlsCertificateErrorCode.INVALID_FORMAT)
        bytes
    }
}

@Composable
private fun tlsCaErrorText(code: TlsCertificateErrorCode): String = when (code) {
    TlsCertificateErrorCode.CAPTURE_ACTIVE -> stringResource(R.string.tls_ca_setup_reset_blocked)
    TlsCertificateErrorCode.WRONG_PASSWORD -> stringResource(R.string.tls_ca_setup_error_wrong_password)
    TlsCertificateErrorCode.UNSUPPORTED -> stringResource(R.string.tls_ca_setup_error_unsupported)
    TlsCertificateErrorCode.EXPIRED -> stringResource(R.string.tls_ca_setup_error_expired)
    TlsCertificateErrorCode.NOT_YET_VALID -> stringResource(R.string.tls_ca_setup_error_not_yet_valid)
    TlsCertificateErrorCode.INVALID_FORMAT -> stringResource(R.string.tls_ca_setup_error_invalid_format)
    else -> stringResource(R.string.tls_ca_setup_error, code.name)
}

@Composable
private fun TlsCaStatusBlock(status: TlsCaStatus?) {
    val state = status?.state
    Row(Modifier.fillMaxWidth()) {
        Text(
            stringResource(R.string.tls_ca_setup_state_label),
            modifier = Modifier.weight(1f),
            style = MaterialTheme.typography.labelLarge
        )
        Text(tlsCaStateText(state), style = MaterialTheme.typography.bodySmall)
    }
    if (status == null) return
    status.subjectName?.let {
        Text(
            stringResource(R.string.tls_ca_setup_subject, it),
            style = MaterialTheme.typography.labelSmall,
            fontFamily = FontFamily.Monospace
        )
    }
    status.certificateSha256?.let {
        Text(
            stringResource(R.string.tls_ca_setup_fingerprint, formatFingerprint(it)),
            style = MaterialTheme.typography.labelSmall,
            fontFamily = FontFamily.Monospace
        )
    }
    if (status.notBeforeMillis != null && status.notAfterMillis != null) {
        Text(
            stringResource(
                R.string.tls_ca_setup_validity,
                formatDate(status.notBeforeMillis), formatDate(status.notAfterMillis)
            ),
            style = MaterialTheme.typography.labelSmall
        )
    }
}

@Composable
private fun TlsCaReturnedStatuses(
    installObservation: TlsCaInstallObservation,
    fixture: TlsFixtureTestStatus,
    target: TlsTargetAppStatus
) {
    TlsCaStatusLine(R.string.tls_ca_setup_install_label, installObservationText(installObservation))
    TlsCaStatusLine(
        R.string.tls_ca_setup_fixture_label,
        stringResource(when (fixture) {
            TlsFixtureTestStatus.NOT_RUN -> R.string.tls_ca_setup_fixture_not_run
            TlsFixtureTestStatus.PASSED -> R.string.tls_ca_setup_fixture_passed
            TlsFixtureTestStatus.FAILED -> R.string.tls_ca_setup_fixture_failed
        })
    )
    TlsCaStatusLine(
        R.string.tls_ca_setup_target_label,
        stringResource(when (target) {
            TlsTargetAppStatus.UNKNOWN -> R.string.tls_ca_setup_target_unknown
            TlsTargetAppStatus.CONNECTED -> R.string.tls_ca_setup_target_connected
            TlsTargetAppStatus.FAILED -> R.string.tls_ca_setup_target_failed
        })
    )
}

@Composable
private fun TlsCaStatusLine(labelRes: Int, value: String) {
    Column(Modifier.fillMaxWidth().padding(vertical = 1.dp)) {
        Text(stringResource(labelRes), style = MaterialTheme.typography.labelMedium)
        Text(value, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun tlsCaStateText(state: TlsCaState?): String = stringResource(
    when (state) {
        null, TlsCaState.MISSING -> R.string.tls_capture_ca_missing
        TlsCaState.READY -> R.string.tls_ca_setup_state_ready
        TlsCaState.EXPIRED -> R.string.tls_capture_ca_expired
        TlsCaState.NOT_YET_VALID -> R.string.tls_capture_ca_not_yet_valid
        TlsCaState.KEY_UNAVAILABLE -> R.string.tls_capture_ca_key_unavailable
        TlsCaState.INVALID_FORMAT -> R.string.tls_capture_ca_invalid_format
        TlsCaState.IO_ERROR -> R.string.tls_capture_ca_io_error
    }
)

@Composable
private fun installObservationText(observation: TlsCaInstallObservation): String = stringResource(
    when (observation) {
        TlsCaInstallObservation.NOT_ATTEMPTED -> R.string.tls_ca_setup_install_not_attempted
        TlsCaInstallObservation.SYSTEM_DIALOG_COMPLETED -> R.string.tls_ca_setup_install_completed
        TlsCaInstallObservation.SYSTEM_DIALOG_CANCELLED -> R.string.tls_ca_setup_install_cancelled
        TlsCaInstallObservation.NO_OBSERVABLE_RESULT -> R.string.tls_ca_setup_install_no_result
    }
)

private fun formatFingerprint(hex: String): String =
    hex.lowercase(Locale.ROOT).chunked(2).joinToString(":").uppercase(Locale.ROOT)

private val CERTIFICATE_DATE_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd", Locale.US).withZone(ZoneId.systemDefault())

private fun formatDate(millis: Long): String =
    CERTIFICATE_DATE_FORMATTER.format(Instant.ofEpochMilli(millis))
