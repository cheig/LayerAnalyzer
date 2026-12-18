package com.example.layanalyzer.ui.components

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.example.layanalyzer.LayerAnalyzerApplication
import com.example.layanalyzer.ai.reference.LearningPacketObservation
import com.example.layanalyzer.ai.reference.learningField
import com.example.layanalyzer.ai.reference.learningRecord
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme
import com.example.layanalyzer.viewmodel.ProtocolLearningViewModel
import com.example.layanalyzer.viewmodel.findProtocolLearningTarget
import java.util.UUID
import org.json.JSONObject

internal class ProtocolLearningActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val field = runCatching { JSONObject(intent.getStringExtra(FIELD).orEmpty()).learningField() }.getOrNull()
        val app = application as LayerAnalyzerApplication
        val catalog = app.protocolReferenceCatalog
        if (field == null || catalog == null) {
            finish()
            return
        }
        val packet = synchronized(pendingPackets) {
            intent.getStringExtra(PACKET_ID)?.let(pendingPackets::remove)
                ?.takeIf { SystemClock.elapsedRealtime() - it.created < PACKET_HANDOFF_MS }?.packet
        }
        val factory = viewModelFactory {
            initializer {
                ProtocolLearningViewModel(field, packet, app.agentSettings, app.protocolLearningService,
                    app.protocolLearningHistory, app::createProtocolLearningClient,
                    { index -> findProtocolLearningTarget(field, index, catalog, app.protocolReferenceDocuments,
                        app.protocolReferencePreferences::preferredEdition) },
                    app.protocolReferenceDownloads::request)
            }
        }
        val model = ViewModelProvider(this, factory)[ProtocolLearningViewModel::class.java]
        val close = {
            model.stop()
            finish()
        }
        setContent {
            LayerAnalyzerTheme {
                BackHandler(onBack = close)
                ProtocolLearningScreen(model, onClose = close,
                    onOpenReference = { ProtocolDocumentActivity.open(this, it) })
            }
        }
    }

    companion object {
        private const val FIELD = "field"
        private const val PACKET_ID = "packetId"
        private const val PACKET_HANDOFF_MS = 60_000L
        private data class PendingPacket(val packet: LearningPacketObservation, val created: Long)
        private val pendingPackets = linkedMapOf<String, PendingPacket>()

        fun open(context: Context, field: FieldReferenceContext, packet: LearningPacketObservation?) {
            val intent = Intent(context, ProtocolLearningActivity::class.java).putExtra(FIELD, field.learningRecord().toString())
            val token = packet?.let {
                val id = UUID.randomUUID().toString()
                val now = SystemClock.elapsedRealtime()
                synchronized(pendingPackets) {
                    pendingPackets.entries.removeAll { entry -> now - entry.value.created >= PACKET_HANDOFF_MS }
                    if (pendingPackets.size >= 8) pendingPackets.remove(pendingPackets.keys.first())
                    pendingPackets[id] = PendingPacket(it, now)
                }
                intent.putExtra(PACKET_ID, id)
                id
            }
            try {
                context.startActivity(intent)
            } catch (failure: RuntimeException) {
                if (token != null) synchronized(pendingPackets) { pendingPackets.remove(token) }
                throw failure
            }
        }
    }
}
