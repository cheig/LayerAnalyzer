package com.example.layanalyzer.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withLink
import androidx.compose.ui.unit.dp
import com.example.layanalyzer.R
import com.example.layanalyzer.ai.reference.DocumentCitation
import com.example.layanalyzer.ai.reference.LEARNING_REFERENCE_MARKER
import com.example.layanalyzer.ai.reference.LearningEdition
import com.example.layanalyzer.ai.reference.LearningSourceScope
import com.example.layanalyzer.ai.reference.ProtocolLearningTurn
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.model.AgentErrorCode
import com.example.layanalyzer.model.AgentPrivacyMode
import com.example.layanalyzer.viewmodel.LearningQuestion
import com.example.layanalyzer.viewmodel.LearningScreenError
import com.example.layanalyzer.viewmodel.ProtocolLearningState
import com.example.layanalyzer.viewmodel.ProtocolLearningViewModel

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ProtocolLearningScreen(
    model: ProtocolLearningViewModel, onClose: () -> Unit, onOpenReference: (ReferenceReaderRequest) -> Unit
) {
    val state by model.state.collectAsState()
    val list = rememberLazyListState()
    val language = LocalConfiguration.current.locales[0].toLanguageTag()
    val defaultQuestion = stringResource(R.string.reference_learning_default_question, model.field.fieldAbbreviation)
    var confirmClear by remember { mutableStateOf(false) }
    LaunchedEffect(state.history.turns.lastOrNull()?.turn?.id, state.activeQuestion) {
        val last = state.history.turns.size + if (state.activeQuestion != null) 1 else 0
        if (last > 0) list.scrollToItem(last)
    }
    Surface(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(stringResource(R.string.reference_explain_field), Modifier.weight(1f).padding(top = 10.dp),
                    style = MaterialTheme.typography.titleLarge)
                TextButton(onClick = onClose) { Text(stringResource(R.string.close)) }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(model.field.fieldName ?: model.field.fieldAbbreviation, Modifier.weight(1f),
                    style = MaterialTheme.typography.titleMedium)
                LearningVersionPicker(state, model)
            }
            if (model.field.fieldName != null) Text(model.field.fieldAbbreviation, style = MaterialTheme.typography.bodySmall)
            HorizontalDivider()
            LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = list,
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                item {
                    LearningDocumentControls(state, model)
                    model.field.fieldBlurb?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                    if (state.loading) CircularProgressIndicator()
                }
                items(state.history.turns, key = { it.turn.id }) { entry ->
                    LearningAnswer(entry.turn, onOpenReference)
                }
                state.activeQuestion?.let { active ->
                    item(key = "current") {
                        Text(active.text, style = MaterialTheme.typography.titleSmall)
                        val progress = state.progress
                        if (progress != null) {
                            Text(learningScopeLabel(progress.sourceScope), style = MaterialTheme.typography.bodySmall)
                            Text(learningPacketLabel(progress.includesPacket), style = MaterialTheme.typography.bodySmall)
                            if (progress.markdown.isNotBlank()) AgentMarkdownText(progress.markdown, Modifier.testTag("learning_preview"))
                        } else CircularProgressIndicator()
                    }
                }
            }
            state.error?.let { Text(stringResource(it.message()), color = MaterialTheme.colorScheme.error) }
            val busy = state.activeQuestion != null
            OutlinedTextField(state.questionDraft, model::edit, Modifier.fillMaxWidth().testTag("learning_question"),
                label = { Text(stringResource(R.string.reference_learning_question)) }, maxLines = 3)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (busy) {
                    Button(model::stop) { Text(stringResource(R.string.reference_learning_stop)) }
                } else {
                    val question = state.questionDraft.ifBlank { defaultQuestion }
                    Button({ model.ask(LearningQuestion(question, false, language)) }, enabled = !state.loading,
                        modifier = Modifier.testTag("learning_ask")) {
                        Text(stringResource(if (state.questionDraft.isBlank()) R.string.reference_explain_field else R.string.reference_learning_ask))
                    }
                    TextButton({ model.ask(LearningQuestion(question, true, language)) },
                        enabled = !state.loading && model.packetAvailable) { Text(stringResource(R.string.reference_learning_with_packet)) }
                    if (state.canRetry) TextButton(model::retry) { Text(stringResource(R.string.retry)) }
                }
                if (state.history.turns.isNotEmpty() || state.error == LearningScreenError.History) {
                    TextButton(onClick = { confirmClear = true }) { Text(stringResource(R.string.reference_learning_clear)) }
                }
            }
        }
    }
    state.consent?.let { question ->
        AlertDialog(onDismissRequest = model::dismissConsent,
            title = { Text(stringResource(R.string.agent_consent_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.agent_consent_provider,
                        state.settings.activeProvider?.name ?: state.settings.providerId,
                        state.settings.activeModel?.name ?: state.settings.modelId))
                    Text(stringResource(R.string.reference_learning_consent))
                    Text(learningPacketLabel(question.withPacket))
                    if (question.withPacket && state.settings.privacyMode == AgentPrivacyMode.UnredactedMetadata) {
                        Text(stringResource(R.string.agent_consent_unredacted_notice))
                    }
                    Text(stringResource(R.string.agent_consent_cost_notice))
                }
            },
            confirmButton = { TextButton(model::acceptConsent) { Text(stringResource(R.string.reference_learning_continue)) } },
            dismissButton = { TextButton(model::dismissConsent) { Text(stringResource(R.string.cancel)) } })
    }
    if (confirmClear) {
        AlertDialog(onDismissRequest = { confirmClear = false },
            title = { Text(stringResource(R.string.reference_learning_clear)) },
            text = { Text(stringResource(R.string.reference_learning_clear_detail)) },
            confirmButton = { TextButton({ confirmClear = false; model.clear() }) {
                Text(stringResource(R.string.reference_learning_clear))
            } },
            dismissButton = { TextButton({ confirmClear = false }) { Text(stringResource(R.string.cancel)) } })
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LearningDocumentControls(state: ProtocolLearningState, model: ProtocolLearningViewModel) {
    val target = state.target
    val document = target.document
    val unavailable = state.history.selected?.takeIf { document == null }
    val title = document?.let { "${it.title} ${it.version}" }
        ?: unavailable?.let { stringResource(R.string.reference_version_unavailable) + " · " + it.editionId }
        ?: stringResource(R.string.reference_learning_no_document)
    Text(title, style = MaterialTheme.typography.titleSmall)
    val scope = when {
        document == null -> LearningSourceScope.NoDocument
        target.mode == null -> LearningSourceScope.BodyMissing
        !document.aiContextAllowed -> LearningSourceScope.RightsRestricted
        target.mode != ReferenceOpenMode.Sections -> LearningSourceScope.NoRelevantExcerpt
        else -> null
    }
    Text(scope?.let { learningScopeLabel(it) } ?: stringResource(R.string.reference_installed_offline),
        style = MaterialTheme.typography.bodySmall)
    if (state.activeQuestion == null) Text(learningPacketLabel(false), style = MaterialTheme.typography.bodySmall)
    FlowRow {
        val download = state.download
        if (download?.terminal == false) {
            TextButton(model::cancelDownload) { Text(stringResource(R.string.cancel)) }
        } else if (document?.downloadAvailable == true && target.mode == null) {
            TextButton(model::download) { Text(stringResource(R.string.reference_learning_download)) }
        }
    }
    state.download?.let { Text(referenceDownloadLabel(it), style = MaterialTheme.typography.bodySmall) }
}

@Composable
private fun LearningVersionPicker(state: ProtocolLearningState, model: ProtocolLearningViewModel) {
    val target = state.target
    if (target.choices.size <= 1 && target.choices.all { it.identity == target.document?.identity }) return
    var expanded by remember { mutableStateOf(false) }
    Box {
        TextButton(onClick = { expanded = true }, enabled = !state.loading) {
            Text(stringResource(R.string.reference_learning_version))
        }
        DropdownMenu(expanded, onDismissRequest = { expanded = false }) {
            target.choices.forEach { choice ->
                DropdownMenuItem(text = { Text("${choice.version} · ${choice.format} · ${choice.identity.indexRevision}") },
                    onClick = { expanded = false; model.select(choice.identity) })
            }
        }
    }
}

@Composable
private fun LearningAnswer(turn: ProtocolLearningTurn, onOpenReference: (ReferenceReaderRequest) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        HorizontalDivider()
        Text(turn.question, style = MaterialTheme.typography.titleSmall)
        val edition = turn.edition
        if (edition != null) Text("${edition.title} ${edition.version}", style = MaterialTheme.typography.bodySmall)
        Text(learningScopeLabel(turn.sourceScope), style = MaterialTheme.typography.bodySmall)
        if (turn.packetContextSha256 != null) Text(learningPacketLabel(true), style = MaterialTheme.typography.bodySmall)
        val linkStyle = TextLinkStyles(style = SpanStyle(color = MaterialTheme.colorScheme.primary,
            textDecoration = TextDecoration.Underline))
        val sources = turn.answer.citations.associateBy { it.sourceId }
        val inline: AnnotatedString.Builder.(String) -> Unit = { text ->
            var start = 0
            for (match in LEARNING_REFERENCE_MARKER.findAll(text)) {
                append(text.substring(start, match.range.first))
                val request = sources[match.groupValues[1]]?.let { edition?.readerRequest(it) }
                if (request != null) {
                    val id = match.groupValues[1]
                    withLink(LinkAnnotation.Clickable(id, linkStyle) { onOpenReference(request) }) { append("[$id]") }
                }
                start = match.range.last + 1
            }
            append(text.substring(start))
        }
        AgentMarkdownText(turn.answer.markdown, Modifier.testTag("learning_answer"), inlineText = inline)
        if (turn.answer.warnings.isNotEmpty()) {
            Text(stringResource(R.string.reference_learning_citations_rejected), style = MaterialTheme.typography.bodySmall)
        }
    }
}

internal fun LearningEdition.readerRequest(citation: DocumentCitation): ReferenceReaderRequest? =
    if (citation.index != index) null else ReferenceReaderRequest(index, title, version, citation.sectionId,
        citation.title, citation.fileKey, citation.anchor, expectedSliceSha256 = citation.sliceSha256)

@Composable
private fun learningScopeLabel(scope: LearningSourceScope) = stringResource(when (scope) {
    LearningSourceScope.LocalExcerpts -> R.string.reference_learning_local_sources
    LearningSourceScope.NoDocument -> R.string.reference_learning_no_document
    LearningSourceScope.BodyMissing -> R.string.reference_learning_no_body
    LearningSourceScope.RightsRestricted -> R.string.reference_learning_source_restricted
    LearningSourceScope.NoRelevantExcerpt -> R.string.reference_learning_no_excerpt
})

@Composable
private fun learningPacketLabel(withPacket: Boolean) = stringResource(
    if (withPacket) R.string.reference_learning_packet_scope else R.string.reference_learning_document_scope
)

private fun LearningScreenError.message(): Int = when (this) {
    LearningScreenError.History -> R.string.reference_learning_history_error
    LearningScreenError.ModelSettings -> R.string.reference_learning_model_settings
    LearningScreenError.LocalOnly -> R.string.reference_learning_local_only
    LearningScreenError.Cancelled -> R.string.reference_learning_cancelled
    is LearningScreenError.Request -> when (code) {
        AgentErrorCode.MODEL_OUTPUT_TRUNCATED, AgentErrorCode.MODEL_RESPONSE_TOO_LARGE ->
            R.string.reference_learning_truncated
        AgentErrorCode.MODEL_INPUT_CONTEXT_LIMIT -> R.string.reference_learning_input_limit
        AgentErrorCode.MODEL_TIMEOUT -> R.string.reference_learning_timeout
        AgentErrorCode.PRIVACY_BLOCKED -> R.string.reference_learning_local_only
        AgentErrorCode.CANCELLED -> R.string.reference_learning_cancelled
        else -> R.string.reference_learning_failed
    }
}
