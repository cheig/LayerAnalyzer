package com.example.layanalyzer.ai.reference

import com.example.layanalyzer.ai.client.AiModelCapabilities
import com.example.layanalyzer.ai.client.AiModelErrors
import com.example.layanalyzer.ai.client.DirectApiModelClient
import com.example.layanalyzer.ai.client.DirectModelReply
import com.example.layanalyzer.ai.client.StreamChunk
import com.example.layanalyzer.model.AgentError
import com.example.layanalyzer.model.AgentModelMessage
import com.example.layanalyzer.model.AgentModelRequest
import com.example.layanalyzer.model.AgentModelResponse
import com.example.layanalyzer.model.AgentPrivacyMode

internal data class ProtocolLearningRequest(
    val requestId: String,
    val instructions: String,
    val input: String,
    val privacyMode: AgentPrivacyMode,
    val maxOutputTokens: Int,
    val timeoutMillis: Long = 120_000
)

internal sealed interface ProtocolLearningResponse {
    data class Markdown(val text: String) : ProtocolLearningResponse
    data class Failure(val error: AgentError) : ProtocolLearningResponse
}

internal interface ProtocolLearningClient {
    val id: String
    val capabilities: AiModelCapabilities

    suspend fun answer(
        request: ProtocolLearningRequest,
        onDelta: suspend (String) -> Unit
    ): ProtocolLearningResponse

    fun cancel(requestId: String)
}

internal class DirectProtocolLearningClient(private val adapter: DirectApiModelClient) : ProtocolLearningClient {
    override val id get() = adapter.id
    override val capabilities get() = adapter.capabilities

    override suspend fun answer(
        request: ProtocolLearningRequest,
        onDelta: suspend (String) -> Unit
    ): ProtocolLearningResponse {
        var previewBytes = 0
        var exceededLimit = false
        val stream: (suspend (StreamChunk) -> Unit)? = if (capabilities.streaming) {
            { chunk ->
                if (chunk is StreamChunk.TextDelta && !exceededLimit) {
                    val remaining = MAX_MARKDOWN_BYTES - previewBytes
                    val delta = takeUtf8Prefix(chunk.text, remaining)
                    val deltaBytes = delta.toByteArray(Charsets.UTF_8).size
                    if (delta.isNotEmpty()) {
                        previewBytes += deltaBytes
                        onDelta(delta)
                    }
                    if (delta.length < chunk.text.length) {
                        exceededLimit = true
                        adapter.cancel(request.requestId)
                    }
                }
            }
        } else null
        val reply = adapter.requestContent(
            AgentModelRequest(
                requestId = request.requestId,
                messages = listOf(AgentModelMessage.system(request.instructions), AgentModelMessage.user(request.input)),
                timeoutMillis = request.timeoutMillis,
                maxOutputTokens = request.maxOutputTokens,
                privacyMode = request.privacyMode
            ),
            stream
        )
        if (exceededLimit) return ProtocolLearningResponse.Failure(AiModelErrors.responseTooLarge())
        return when (reply) {
            is DirectModelReply.FinalContent -> when {
                !reply.complete -> ProtocolLearningResponse.Failure(AiModelErrors.malformed("incomplete_learning_answer"))
                reply.text.isBlank() -> ProtocolLearningResponse.Failure(AiModelErrors.malformed("empty_learning_answer"))
                reply.text.toByteArray(Charsets.UTF_8).size > MAX_MARKDOWN_BYTES ->
                    ProtocolLearningResponse.Failure(AiModelErrors.responseTooLarge())
                else -> ProtocolLearningResponse.Markdown(reply.text)
            }
            is DirectModelReply.Normalized -> ProtocolLearningResponse.Failure(
                when (val response = reply.response) {
                    is AgentModelResponse.Failure -> response.error
                    is AgentModelResponse.Refusal -> response.error ?: AiModelErrors.unavailable("provider_refusal")
                    else -> AiModelErrors.malformed("unexpected_learning_response")
                }
            )
        }
    }

    override fun cancel(requestId: String) = adapter.cancel(requestId)

    private companion object {
        const val MAX_MARKDOWN_BYTES = 32 * 1024

        fun takeUtf8Prefix(text: String, maxBytes: Int): String {
            if (maxBytes <= 0 || text.isEmpty()) return ""
            var bytes = 0
            var index = 0
            while (index < text.length) {
                val cp = text.codePointAt(index)
                val cpBytes = when {
                    cp <= 0x7F -> 1
                    cp <= 0x7FF -> 2
                    cp <= 0xFFFF -> 3
                    else -> 4
                }
                if (bytes + cpBytes > maxBytes) break
                bytes += cpBytes
                index += Character.charCount(cp)
            }
            return text.substring(0, index)
        }
    }
}
