package com.example.layanalyzer.ai.reference

import com.example.layanalyzer.ai.client.AnthropicModelClient
import com.example.layanalyzer.ai.client.OpenAiCompatibleModelClient
import com.example.layanalyzer.ai.client.OpenAiResponsesModelClient
import com.example.layanalyzer.ai.client.OkHttpAgentHttpTransport
import com.example.layanalyzer.model.AgentErrorCode
import com.example.layanalyzer.model.AgentModelRequest
import com.example.layanalyzer.model.AgentModelResponse
import com.example.layanalyzer.model.AgentPrivacyMode
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolLearningClientTest {
    @Test
    fun chatKeepsPlainMarkdownAndLeavesReportsStrict() = runBlocking {
        MockWebServer().use { server ->
            val adapter = chat(server)
            val learning = DirectProtocolLearningClient(adapter)
            server.enqueue(chatJson("### Header\nWindow [ref:S1]"))
            server.enqueue(chatJson("### Header\nWindow [ref:S1]"))
            val answer = learning.answer(request()) {}
            assertEquals(ProtocolLearningResponse.Markdown("### Header\nWindow [ref:S1]"), answer)
            val sent = JSONObject(server.takeRequest().body.readUtf8())
            assertFalse(sent.has("response_format"))
            assertFalse(sent.has("tools"))
            assertTrue(sent.getBoolean("stream"))
            assertTrue(adapter.respond(AgentModelRequest("strict-report")) is AgentModelResponse.Failure)
        }
    }

    @Test
    fun chatStreamsTextAndRejectsTruncatedOrUnterminatedAnswers() = runBlocking {
        MockWebServer().use { server ->
            val learning = DirectProtocolLearningClient(chat(server))
            val beginning = """{"choices":[{"delta":{"content":"Window "}}]}"""
            val deltas = mutableListOf<String>()
            server.enqueue(sse(beginning, """{"choices":[{"delta":{"content":"[ref:S1]"},"finish_reason":"stop"}]}"""))
            assertEquals(ProtocolLearningResponse.Markdown("Window [ref:S1]"), learning.answer(request()) { deltas += it })
            assertEquals(listOf("Window ", "[ref:S1]"), deltas)
            server.enqueue(sse(beginning, """{"choices":[{"delta":{},"finish_reason":"length"}]}"""))
            val truncated = learning.answer(request("limit")) {} as ProtocolLearningResponse.Failure
            assertEquals(AgentErrorCode.MODEL_OUTPUT_TRUNCATED, truncated.error.code)
            server.enqueue(sse(beginning))
            val disconnected = learning.answer(request("disconnected")) {} as ProtocolLearningResponse.Failure
            assertEquals("incomplete_learning_answer", disconnected.error.details["reason"])
        }
    }

    @Test
    fun anthropicPlainAndStreamingShareTheFinalContract() = runBlocking {
        MockWebServer().use { server ->
            val adapter = AnthropicModelClient(server.url("/v1").toString(), localTransport(),
                "fixture", "claude", { "fixture-key" }, allowInsecureHttpForTests = true)
            val learning = DirectProtocolLearningClient(adapter)
            val existing = """{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Window [ref:S1]"}}"""
            val stop = """{"type":"message_delta","delta":{"stop_reason":"end_turn"}}"""
            val expected = ProtocolLearningResponse.Markdown("Window [ref:S1]")
            server.enqueue(MockResponse().setHeader("Content-Type", "application/json").setBody(
                """{"content":[{"type":"text","text":"Window [ref:S1]"}],"stop_reason":"end_turn"}"""
            ))
            assertEquals(expected, learning.answer(request("plain")) {})
            val sent = server.takeRequest()
            assertEquals("/v1/messages", sent.path)
            assertEquals("fixture-key", sent.getHeader("x-api-key"))
            assertFalse(JSONObject(sent.body.readUtf8()).has("tools"))
            server.enqueue(sse(existing, stop, """{"type":"message_stop"}"""))
            val deltas = mutableListOf<String>()
            assertEquals(expected, learning.answer(request()) { deltas += it })
            assertEquals(listOf(expected.text), deltas)
            server.enqueue(sse(existing, stop))
            assertTrue(learning.answer(request("missing-message-stop")) {} is ProtocolLearningResponse.Failure)
        }
    }

    @Test
    fun responsesUsesCompletedBodyInsteadOfPartialText() = runBlocking {
        MockWebServer().use { server ->
            val adapter = OpenAiResponsesModelClient(server.url("/v1").toString(), localTransport(),
                "fixture", "gpt", { "fixture-key" }, allowInsecureHttpForTests = true)
            val learning = DirectProtocolLearningClient(adapter)
            val delta = """{"type":"response.output_text.delta","delta":"Window"}"""
            server.enqueue(sse(delta, """{"type":"response.completed","response":{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"Window [ref:S1]"}]}]}}"""))
            assertEquals(ProtocolLearningResponse.Markdown("Window [ref:S1]"), learning.answer(request()) {})
            val sent = server.takeRequest()
            assertEquals("/v1/responses", sent.path)
            assertFalse(JSONObject(sent.body.readUtf8()).getBoolean("store"))
            server.enqueue(sse(delta))
            assertTrue(learning.answer(request("missing-completed")) {} is ProtocolLearningResponse.Failure)
        }
    }

    @Test
    fun cancelOnlyStopsTheNamedRequestDuringConcurrentAnalysis() = runBlocking {
        MockWebServer().use { server ->
            val transport = localTransport()
            val adapter = chat(server, transport)
            val learning = DirectProtocolLearningClient(chat(server, transport))
            server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
            val pending = async { learning.answer(request("cancel-learning")) {} }
            assertNotNull(withContext(Dispatchers.IO) { server.takeRequest(5, TimeUnit.SECONDS) })
            server.enqueue(chatJson("""{"summary":"report result","findings":[]}"""))
            val analysis = async { adapter.respond(AgentModelRequest("another-report")) }
            learning.cancel("cancel-learning")
            pending.cancelAndJoin()
            assertEquals("report result", (analysis.await() as AgentModelResponse.Final).report?.summary)
        }
    }

    @Test
    fun localOnlyCannotSendLearningRequestsToRemoteProviders() = runBlocking {
        MockWebServer().use { server ->
            val learning = DirectProtocolLearningClient(chat(server))
            val answer = learning.answer(request().copy(privacyMode = AgentPrivacyMode.LocalOnly)) {}
            assertEquals(AgentErrorCode.PRIVACY_BLOCKED, (answer as ProtocolLearningResponse.Failure).error.code)
            assertEquals(0, server.requestCount)
        }
    }

    @Test
    fun oversizedMultibyteStreamAbortsEarlyWithResponseTooLarge() = runBlocking {
        MockWebServer().use { server ->
            val learning = DirectProtocolLearningClient(chat(server))
            val bigChunk = "协议".repeat(6000) // ~36KB UTF-8 across 12000 chars
            server.enqueue(
                sse(
                    """{"choices":[{"delta":{"content":${JSONObject.quote(bigChunk)}}}]}""",
                    """{"choices":[{"delta":{"content":"tail"},"finish_reason":"stop"}]}"""
                )
            )
            var seenBytes = 0
            val result = learning.answer(request("oversized-utf8")) { delta ->
                seenBytes += delta.toByteArray(Charsets.UTF_8).size
            } as ProtocolLearningResponse.Failure
            assertEquals(AgentErrorCode.MODEL_RESPONSE_TOO_LARGE, result.error.code)
            assertTrue(seenBytes <= 32 * 1024)
        }
    }

    private fun localTransport() = OkHttpAgentHttpTransport(allowInsecureHttpForTests = true)

    private fun chat(server: MockWebServer, transport: OkHttpAgentHttpTransport = localTransport()) =
        OpenAiCompatibleModelClient(server.url("/v1").toString(), transport,
            "fixture", "chat", { "fixture-key" }, allowInsecureHttpForTests = true)

    private fun request(id: String = "learn") =
        ProtocolLearningRequest(id, "Explain the field in Markdown.", "What is the TCP window?",
            AgentPrivacyMode.RedactedMetadata, 256)

    private fun chatJson(text: String) = MockResponse().setHeader("Content-Type", "application/json").setBody(
        """{"choices":[{"message":{"content":${JSONObject.quote(text)},"refusal":null},"finish_reason":"stop"}]}"""
    )

    private fun sse(vararg data: String) = MockResponse().setHeader("Content-Type", "text/event-stream")
        .setBody(data.joinToString("") { "data: $it\n\n" })
}
