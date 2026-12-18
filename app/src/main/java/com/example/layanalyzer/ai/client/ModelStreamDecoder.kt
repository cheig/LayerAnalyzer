// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ai.client

import com.example.layanalyzer.model.AgentModelResponse
import com.example.layanalyzer.model.AgentTokenUsage

/** Provider decoder fed one complete SSE `data` event at a time. */
internal interface ModelStreamDecoder {
    suspend fun accept(data: String, onChunk: suspend (StreamChunk) -> Unit)

    fun finish(): DirectModelReply
}

/** Final text is decoded by the caller's report or learning contract. */
internal sealed interface DirectModelReply {
    data class FinalContent(
        val text: String,
        val finishReason: String?,
        val usage: AgentTokenUsage?,
        val complete: Boolean,
        val reasoningContent: String? = null
    ) : DirectModelReply

    data class Normalized(val response: AgentModelResponse) : DirectModelReply
}

internal fun AgentModelResponse.asDirectReply() = DirectModelReply.Normalized(this)

/** Incremental SSE framing that tolerates arbitrary transport chunk boundaries. */
internal class ServerSentEventDecoder(
    private val onEvent: suspend (String) -> Unit
) {
    private val line = StringBuilder()
    private val dataLines = mutableListOf<String>()

    suspend fun accept(chunk: String) {
        chunk.forEach { character ->
            when (character) {
                '\n' -> consumeLine()
                else -> line.append(character)
            }
        }
    }

    suspend fun finish() {
        if (line.isNotEmpty()) consumeLine()
        emitEvent()
    }

    private suspend fun consumeLine() {
        val value = line.toString().removeSuffix("\r")
        line.setLength(0)
        if (value.isEmpty()) {
            emitEvent()
            return
        }
        if (value.startsWith(":")) return
        if (value.startsWith("data:")) {
            dataLines += value.removePrefix("data:").removePrefix(" ")
        }
    }

    private suspend fun emitEvent() {
        if (dataLines.isEmpty()) return
        val data = dataLines.joinToString("\n")
        dataLines.clear()
        if (data != "[DONE]") onEvent(data)
    }
}
