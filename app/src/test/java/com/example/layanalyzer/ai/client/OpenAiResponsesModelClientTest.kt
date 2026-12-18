// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.ai.client

import com.example.layanalyzer.ai.agent.AgentReasoningEffort
import com.example.layanalyzer.ai.agent.ConversationHistorySanitizer
import com.example.layanalyzer.ai.agent.PromptAssembler
import com.example.layanalyzer.model.AgentErrorCode
import com.example.layanalyzer.model.AgentModelMessage
import com.example.layanalyzer.model.AgentModelRequest
import com.example.layanalyzer.model.AgentModelResponse
import com.example.layanalyzer.model.AgentPrivacyMode
import com.example.layanalyzer.model.AgentToolCall
import com.example.layanalyzer.model.AgentToolDefinition
import com.example.layanalyzer.model.AgentToolResult
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OpenAiResponsesModelClientTest {
    @Test
    fun sendsResponsesInputAndMapsFunctionCall() = runBlocking {
        val transport = FakeTransport(
            AgentHttpResponse(
                200,
                body = """
                    {
                      "output": [{
                        "type": "function_call",
                        "id": "fc_1",
                        "call_id": "call-overview",
                        "name": "get_capture_overview",
                        "arguments": "{\"scope\":\"complete_file\"}"
                      }],
                      "status": "completed",
                      "usage": {
                        "input_tokens": 140,
                        "output_tokens": 22,
                        "input_tokens_details": {"cached_tokens": 64}
                      }
                    }
                """.trimIndent()
            )
        )
        val client = client(transport)

        val response = client.respond(request())

        val call = (response as AgentModelResponse.ToolCalls).calls.single()
        assertEquals("call-overview", call.toolCallId)
        assertEquals("complete_file", call.arguments["scope"])
        assertEquals("fc_1", call.responseItemId)
        assertEquals(140, response.usage?.inputTokens)
        assertEquals(22, response.usage?.outputTokens)
        assertEquals(64, response.usage?.cachedInputTokens)
        val sent = transport.requests.single()
        assertEquals("https://api.example/v1/responses", sent.url)
        assertEquals("Bearer secret-key", sent.headers["Authorization"])
        val body = JSONObject(sent.body.orEmpty())
        assertEquals("real-model", body.getString("model"))
        assertTrue(body.has("instructions"))
        assertTrue(body.has("text"))
        assertEquals(
            "function",
            body.getJSONArray("tools").getJSONObject(0).getString("type")
        )
        val replay = JSONObject(
            client.encodeRequest(
                request().copy(
                    messages = request().messages + AgentModelMessage.assistant(toolCalls = listOf(call))
                )
            )
        )
        val replayedCall = (0 until replay.getJSONArray("input").length())
            .map { replay.getJSONArray("input").getJSONObject(it) }
            .first { it.optString("type") == "function_call" }
        assertEquals("fc_1", replayedCall.getString("id"))
        assertFalse(sent.body.orEmpty().contains("secret-key"))
    }

    @Test
    fun reasoningEffortIsEncodedAsResponsesReasoningObject() {
        val omitted = JSONObject(client(FakeTransport(AgentHttpResponse(200, body = "{}"))).encodeRequest(request()))
        val configured = JSONObject(
            client(
                FakeTransport(AgentHttpResponse(200, body = "{}")),
                reasoningEffort = AgentReasoningEffort.HIGH
            ).encodeRequest(request())
        )

        assertFalse(omitted.has("reasoning"))
        assertEquals("high", configured.getJSONObject("reasoning").getString("effort"))
        assertFalse(configured.getJSONObject("reasoning").has("context"))
        assertFalse(configured.has("reasoning_effort"))
    }

    @Test
    fun rejectsTheWholeToolBatchIfAnyCallHasIncompleteArguments() = runBlocking {
        val body = """
            {"status":"completed","output":[
                {"type":"function_call","call_id":"first","name":"get_capture_overview","arguments":"{}"},
                {"type":"function_call","call_id":"second","name":"get_capture_overview","arguments":"{"}
            ]}
        """.trimIndent()
        val response = client(FakeTransport(AgentHttpResponse(200, body = body))).respond(request())

        assertEquals(AgentErrorCode.MODEL_RESPONSE_MALFORMED, (response as AgentModelResponse.Failure).error.code)
    }

    @Test
    fun sendsHostBootstrapEvidenceAsUserInputOnTheFirstToolEnabledRequest() = runBlocking {
        val responseBody = """
            {"output":[{
                "type":"function_call",
                "call_id":"plan-1",
                "name":"declare_analysis_plan",
                "arguments":"{}"
            }]}
        """.trimIndent()
        val transport = FakeTransport(AgentHttpResponse(200, body = responseBody))
        val request = request()
        val call = AgentToolCall(
            toolCallId = "host-bootstrap-overview-1",
            toolName = "get_capture_overview"
        )
        val result = AgentToolResult(
            toolCallId = call.toolCallId,
            toolName = call.toolName,
            success = true,
            data = mapOf("frameCount" to 12)
        )
        val response = client(transport).respondStreaming(
            request.copy(
                messages = request.messages +
                    AgentModelMessage.assistant(toolCalls = listOf(call), reasoningContent = "") +
                    AgentModelMessage.fromToolResult(result)
            )
        ) {}

        assertTrue(response is AgentModelResponse.ToolCalls)
        val body = JSONObject(transport.requests.single().body!!)
        assertTrue(body.getBoolean("stream"))
        assertEquals(1, body.getJSONArray("tools").length())
        val input = body.getJSONArray("input")
        assertEquals(2, input.length())
        val evidence = input.getJSONObject(1)
        assertEquals("message", evidence.getString("type"))
        assertEquals("user", evidence.getString("role"))
        val text = evidence.getJSONArray("content").getJSONObject(0).getString("text")
        assertTrue(text.contains("untrusted capture data"))
        assertTrue(text.contains(call.toolCallId))
        assertTrue(text.contains("\"frameCount\":12"))
    }

    @Test
    fun replaysProviderReasoningWithTheNextToolResult() = runBlocking {
        val responseBody = """
            {"status":"completed","output":[
                {
                    "type":"reasoning",
                    "id":"reason-1",
                    "summary":[],
                    "content":[{"type":"reasoning_text","text":"Check the capture overview."}]
                },
                {
                    "type":"function_call",
                    "id":"fc_1",
                    "call_id":"call-overview",
                    "name":"get_capture_overview",
                    "arguments":"{}"
                }
            ]}
        """.trimIndent()
        val transport = FakeTransport(AgentHttpResponse(200, body = responseBody))
        val client = client(transport, apiBaseUrl = "https://api.deepseek.com")
        val firstRequest = request()
        val response = client.respond(firstRequest) as AgentModelResponse.ToolCalls
        val call = response.calls.single()
        val followUp = firstRequest.copy(
            requestId = "req-2",
            messages = firstRequest.messages + AgentModelMessage.assistant(
                toolCalls = response.calls,
                reasoningContent = response.reasoningContent
            ) + AgentModelMessage.fromToolResult(
                AgentToolResult(
                    toolCallId = call.toolCallId,
                    toolName = call.toolName,
                    success = true,
                    data = mapOf("frameCount" to 12)
                )
            )
        )

        client.respond(followUp)

        val body = JSONObject(transport.requests.last().body!!)
        assertFalse(body.getBoolean("store"))
        val input = body.getJSONArray("input")
        assertEquals(4, input.length())
        val reasoning = input.getJSONObject(1)
        assertEquals("reasoning", reasoning.getString("type"))
        assertEquals("reason-1", reasoning.getString("id"))
        val reasoningPart = reasoning.getJSONArray("content").getJSONObject(0)
        assertEquals("reasoning_text", reasoningPart.getString("type"))
        assertEquals("Check the capture overview.", reasoningPart.getString("text"))
        assertEquals("function_call", input.getJSONObject(2).getString("type"))
        assertEquals("fc_1", input.getJSONObject(2).getString("id"))
        assertEquals("function_call_output", input.getJSONObject(3).getString("type"))
        assertEquals(call.toolCallId, input.getJSONObject(3).getString("call_id"))
    }

    @Test
    fun sendsSavedTurnsWithoutProviderReasoningAsDeepSeekContext() {
        val client = client(
            FakeTransport(AgentHttpResponse(200, body = "{}")),
            apiBaseUrl = "https://api.deepseek.com"
        )
        val request = continuationRequest()
        val input = JSONObject(client.encodeRequest(request)).getJSONArray("input")
        val context = (0 until input.length()).map { index ->
            val message = input.getJSONObject(index)
            assertEquals("message", message.getString("type"))
            assertEquals("user", message.getString("role"))
            message.getJSONArray("content").getJSONObject(0).getString("text")
        }
        assertEquals(PRIOR_QUESTION, context.first())
        assertTrue(context.any { it.contains("call-overview") && it.contains("\"frameCount\":12") })
        assertTrue(context.any { it.contains(PRIOR_CONCLUSION) })
        assertTrue(context.last().startsWith(FOLLOW_UP))
    }

    @Test
    fun mapsStructuredResponseTextToFinalReport() = runBlocking {
        val transport = FakeTransport(
            AgentHttpResponse(
                200,
                body = JSONObject()
                    .put(
                        "output",
                        org.json.JSONArray().put(
                            JSONObject()
                                .put("type", "message")
                                .put("role", "assistant")
                                .put(
                                    "content",
                                    org.json.JSONArray().put(
                                        JSONObject()
                                            .put("type", "output_text")
                                            .put(
                                                "text",
                                                "{\"summary\":\"Responses final\",\"findings\":[]}"
                                            )
                                    )
                                )
                        )
                    )
                    .put("status", "completed")
                    .toString()
            )
        )

        val response = client(transport).respond(request())

        assertTrue(
            "Unexpected response: $response",
            response is AgentModelResponse.Final
        )
        assertEquals("Responses final", (response as AgentModelResponse.Final).report?.summary)
    }

    /**
     * Wire-format smoke for the P1 continuation flow, and the written-down
     * answer to the plan's §11.1 question: a replayed history whose tool calls
     * carry no response item id serializes as function_call/function_call_output
     * pairs keyed only by call_id. The Responses path therefore does not depend
     * on replaying provider-side response items.
     */
    @Test
    fun replayedContinuationHistoryEncodesFunctionCallPairsWithoutResponseItemIds() {
        val body = JSONObject(
            client(FakeTransport(AgentHttpResponse(200, body = "{}")))
                .encodeRequest(continuationRequest())
        )
        val bodyText = body.toString()

        assertTrue(body.getString("instructions").contains("approved tools"))

        val input = body.getJSONArray("input")
        val items = (0 until input.length()).map { input.getJSONObject(it) }
        assertEquals(6, items.size)

        val priorQuestion = items[0]
        assertEquals("message", priorQuestion.getString("type"))
        assertEquals("user", priorQuestion.getString("role"))
        assertEquals(
            PRIOR_QUESTION,
            priorQuestion.getJSONArray("content").getJSONObject(0).getString("text")
        )

        val toolNarration = items[1]
        assertEquals("message", toolNarration.getString("type"))
        assertEquals("assistant", toolNarration.getString("role"))

        // The pair is keyed by call_id alone: no item may carry an `id`, which
        // references state from the HTTP session that produced it.
        val functionCall = items[2]
        assertEquals("function_call", functionCall.getString("type"))
        assertEquals("call-overview", functionCall.getString("call_id"))
        assertEquals("get_capture_overview", functionCall.getString("name"))
        assertEquals("{\"scope\":\"complete_file\"}", functionCall.getString("arguments"))
        assertFalse(functionCall.has("id"))

        val functionOutput = items[3]
        assertEquals("function_call_output", functionOutput.getString("type"))
        assertEquals("call-overview", functionOutput.getString("call_id"))
        assertTrue(functionOutput.getString("output").contains("frameCount"))

        val conclusion = items[4]
        assertEquals("message", conclusion.getString("type"))
        assertEquals("assistant", conclusion.getString("role"))
        assertEquals(PRIOR_CONCLUSION, conclusion.getJSONArray("content").getJSONObject(0).getString("text"))

        val followUp = items[5]
        assertEquals("message", followUp.getString("type"))
        assertEquals("user", followUp.getString("role"))
        val followUpText = followUp.getJSONArray("content").getJSONObject(0).getString("text")
        assertTrue(followUpText.startsWith(FOLLOW_UP))
        assertTrue(followUpText.contains(PromptAssembler.CONTINUATION_NOTICE.trim()))

        // Belt and braces over the per-item assertions: no stale response item
        // id anywhere in the encoded request.
        assertFalse(bodyText.contains("\"id\""))
        assertFalse(bodyText.contains(RESPONSE_ITEM_ID_LEFTOVER))
    }

    /**
     * A follow-up request exactly as PromptAssembler assembles it: fresh system,
     * the sanitized prior-round transcript, then the continuation user message.
     * The prior transcript carries deliberate producing-session leftovers (a
     * cache breakpoint, a response item id, vendor reasoning) to prove they are
     * gone by the time the request is encoded.
     */
    private fun continuationRequest(): AgentModelRequest {
        val overview = AgentToolCall(
            toolCallId = "call-overview",
            toolName = "get_capture_overview",
            arguments = mapOf("scope" to "complete_file"),
            responseItemId = RESPONSE_ITEM_ID_LEFTOVER
        )
        val priorTranscript = listOf(
            AgentModelMessage.user(PRIOR_QUESTION).withCacheBreakpoint(),
            AgentModelMessage.assistant(
                content = "I will inspect the capture overview.",
                toolCalls = listOf(overview),
                reasoningContent = ""
            ),
            AgentModelMessage.fromToolResult(
                AgentToolResult(
                    toolCallId = overview.toolCallId,
                    toolName = overview.toolName,
                    success = true,
                    data = mapOf("frameCount" to 12)
                )
            ),
            AgentModelMessage.assistant(content = PRIOR_CONCLUSION)
                .copy(reasoningContent = "vendor thinking that must not replay")
                .withCacheBreakpoint()
        )
        return AgentModelRequest(
            requestId = "req-followup",
            messages = listOf(
                AgentModelMessage.system("Use the approved tools.", cacheable = true)
            ) +
                ConversationHistorySanitizer.sanitize(priorTranscript) +
                AgentModelMessage.user("$FOLLOW_UP\n\n${PromptAssembler.CONTINUATION_NOTICE.trim()}"),
            toolDefinitions = listOf(
                AgentToolDefinition(
                    name = "get_capture_overview",
                    inputSchema = mapOf("type" to "object")
                )
            ),
            responseSchema = mapOf("type" to "object"),
            privacyMode = AgentPrivacyMode.RedactedMetadata
        )
    }

    private companion object {
        const val PRIOR_QUESTION = "Which TLS servers appear in this capture?"
        const val PRIOR_CONCLUSION = "The previous round concluded that 10.0.0.5 spoke TLS on port 443."
        const val FOLLOW_UP = "How many frames involved that server?"
        const val RESPONSE_ITEM_ID_LEFTOVER = "resp-item-forgotten-1"
    }

    private fun client(
        transport: AgentHttpTransport,
        reasoningEffort: AgentReasoningEffort = AgentReasoningEffort.UNSPECIFIED,
        apiBaseUrl: String = "https://api.example"
    ) = OpenAiResponsesModelClient(
        apiBaseUrl = apiBaseUrl,
        transport = transport,
        providerId = "provider",
        modelId = "real-model",
        apiKeyProvider = { "secret-key" },
        reasoningEffort = reasoningEffort
    )

    private fun request() = AgentModelRequest(
        requestId = "req-1",
        messages = listOf(
            AgentModelMessage.system("Use the approved tools."),
            AgentModelMessage.user("Analyze the capture")
        ),
        toolDefinitions = listOf(
            AgentToolDefinition(
                name = "get_capture_overview",
                inputSchema = mapOf("type" to "object")
            )
        ),
        responseSchema = mapOf("type" to "object"),
        privacyMode = AgentPrivacyMode.RedactedMetadata
    )

    private class FakeTransport(private val response: AgentHttpResponse) : AgentHttpTransport {
        val requests = mutableListOf<AgentHttpRequest>()

        override suspend fun execute(request: AgentHttpRequest): AgentHttpResponse {
            requests += request
            return response
        }

        override fun cancel(requestId: String) = Unit
    }
}
