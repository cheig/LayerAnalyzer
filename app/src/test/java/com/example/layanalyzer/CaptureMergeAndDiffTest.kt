// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer

import com.example.layanalyzer.ai.agent.AgentPolicy
import com.example.layanalyzer.ai.agent.PromptAssembler
import com.example.layanalyzer.ai.playbook.AgentPlaybook
import com.example.layanalyzer.ai.playbook.AgentPlaybookStore
import com.example.layanalyzer.ai.playbook.TestScenarioPackages
import com.example.layanalyzer.ai.playbook.VersionedScenarioPackageStore
import com.example.layanalyzer.data.CaptureMergeInspection
import com.example.layanalyzer.data.CaptureMergeService
import com.example.layanalyzer.data.MergeOrderMode
import com.example.layanalyzer.data.MergeOutputFormat
import com.example.layanalyzer.data.recipe.CaptureDiffBootstrap
import com.example.layanalyzer.data.recipe.DiffMetricReading
import com.example.layanalyzer.data.recipe.DiffMissingReason
import com.example.layanalyzer.data.recipe.DiffRecipeDefinition
import com.example.layanalyzer.data.recipe.DiffRecipeKind
import com.example.layanalyzer.data.recipe.DiffRecipeReport
import com.example.layanalyzer.data.recipe.DiffRecipeSummaryLine
import com.example.layanalyzer.data.recipe.diffValue
import com.example.layanalyzer.model.AgentCaptureSnapshot
import com.example.layanalyzer.model.AgentModelMessage
import com.example.layanalyzer.model.AgentModelMessageRole
import com.example.layanalyzer.model.AgentPrivacyMode
import com.example.layanalyzer.model.AgentToolDefinition
import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CaptureMergeAndDiffTest {

    private val repoRoot = generateSequence(File("").absoluteFile) { it.parentFile }
        .first { File(it, "settings.gradle.kts").exists() }

    @Test
    fun mergePlanForcesPcapngOnMixedEncapsulations() {
        val inspection = CaptureMergeInspection(
            valid = true,
            mixedEncapsulations = true,
            hasSecrets = false,
            recommendedExtension = "pcapng",
            totalBytes = 4096L,
            encapsulations = listOf("ether", "rawip")
        )
        val plan = CaptureMergeService.determineMergePlan(
            inputPaths = listOf("/data/a.pcap", "/data/b.pcapng"),
            inspection = inspection,
            requestedFormat = MergeOutputFormat.Pcap,
            orderMode = MergeOrderMode.Chronological,
            includeTlsSecrets = false
        )
        assertTrue(plan.valid)
        assertEquals(MergeOutputFormat.PcapNg, plan.outputFormat)
        assertTrue(plan.forcedPcapNg)
        assertTrue(plan.stripSecrets)
        assertFalse(plan.appendMode)
    }

    @Test
    fun mergePlanSupportsPcapOrPcapngWhenEncapsulationsMatchAndHandlesSecretsDefault() {
        val inspection = CaptureMergeInspection(
            valid = true,
            mixedEncapsulations = false,
            hasSecrets = true,
            recommendedExtension = "pcap",
            totalBytes = 2048L,
            encapsulations = listOf("ether")
        )

        val defaultPlan = CaptureMergeService.determineMergePlan(
            inputPaths = listOf("/data/a.pcap", "/data/b.pcap"),
            inspection = inspection,
            requestedFormat = MergeOutputFormat.Pcap,
            orderMode = MergeOrderMode.Append,
            includeTlsSecrets = false
        )
        assertTrue(defaultPlan.valid)
        assertEquals(MergeOutputFormat.Pcap, defaultPlan.outputFormat)
        assertFalse(defaultPlan.forcedPcapNg)
        assertTrue(defaultPlan.stripSecrets)
        assertTrue(defaultPlan.appendMode)

        val confirmedSecretsPlan = CaptureMergeService.determineMergePlan(
            inputPaths = listOf("/data/a.pcap", "/data/b.pcap"),
            inspection = inspection,
            requestedFormat = MergeOutputFormat.PcapNg,
            orderMode = MergeOrderMode.Chronological,
            includeTlsSecrets = true
        )
        assertTrue(confirmedSecretsPlan.valid)
        assertEquals(MergeOutputFormat.PcapNg, confirmedSecretsPlan.outputFormat)
        assertFalse(confirmedSecretsPlan.stripSecrets)
    }

    @Test
    fun mergePlanRejectsInsufficientOrDuplicateInputs() {
        val okInspection = CaptureMergeInspection(valid = true)

        val tooFew = CaptureMergeService.determineMergePlan(
            inputPaths = listOf("/data/only_one.pcap"),
            inspection = okInspection,
            requestedFormat = null,
            orderMode = MergeOrderMode.Chronological,
            includeTlsSecrets = false
        )
        assertFalse(tooFew.valid)

        val duplicate = CaptureMergeService.determineMergePlan(
            inputPaths = listOf("/data/same.pcap", "/data/same.pcap"),
            inspection = okInspection,
            requestedFormat = null,
            orderMode = MergeOrderMode.Chronological,
            includeTlsSecrets = false
        )
        assertFalse(duplicate.valid)

        assertEquals(
            "bundle.pcapng",
            CaptureMergeService.buildMergedFileName("bundle.pcap", MergeOutputFormat.PcapNg)
        )
        assertEquals(
            "bundle.pcap",
            CaptureMergeService.buildMergedFileName("bundle.pcapng", MergeOutputFormat.Pcap)
        )
    }

    @Test
    fun extendedRecipeAssetsLoadAndComputeDiffsWithMissingReasons() {
        val kinds = listOf(
            DiffRecipeKind.WebHttps to 5,
            DiffRecipeKind.DnsQuality to 5,
            DiffRecipeKind.CellularSignaling to 4
        )
        val definitions = kinds.associate { (kind, expectedCount) ->
            val raw = File(repoRoot, "app/src/main/assets/${kind.assetPath}").readText()
            val def = DiffRecipeDefinition.fromJson(JSONObject(raw))
            assertEquals(kind.id, def.id)
            assertEquals("whole-capture", def.inputScope)
            assertEquals(expectedCount, def.metrics.size)
            kind to def
        }

        val webDef = definitions.getValue(DiffRecipeKind.WebHttps)
        val nativeA = JSONObject()
            .put("schemaVersion", 1)
            .put("recipeId", webDef.id)
            .put("engine", DiffRecipeReport.NATIVE_ENGINE)
            .put("physicalFrameCount", 40)
            .put("cancelled", false)
            .put("error", "")
            .put(
                "metrics",
                JSONObject()
                    .put("tcp_syn_rtt_ms", JSONObject().put("value", 12.5).put("unit", "ms").put("reason", JSONObject.NULL).put("frames", JSONArray(listOf(1, 2))))
                    .put("tls_handshake_ms", JSONObject().put("value", 34.0).put("unit", "ms").put("reason", JSONObject.NULL).put("frames", JSONArray(listOf(3, 6))))
                    .put("http_ttfb_ms", JSONObject().put("value", 45.25).put("unit", "ms").put("reason", JSONObject.NULL).put("frames", JSONArray(listOf(8, 9))))
                    .put("http_4xx_5xx_count", JSONObject().put("value", 0.0).put("unit", "count").put("reason", JSONObject.NULL).put("frames", JSONArray()))
                    .put("tls_alert_count", JSONObject().put("value", 0.0).put("unit", "count").put("reason", JSONObject.NULL).put("frames", JSONArray()))
            )
            .put("summaryLines", JSONArray())

        val nativeB = JSONObject()
            .put("schemaVersion", 1)
            .put("recipeId", webDef.id)
            .put("engine", DiffRecipeReport.NATIVE_ENGINE)
            .put("physicalFrameCount", 50)
            .put("cancelled", false)
            .put("error", "")
            .put(
                "metrics",
                JSONObject()
                    .put("tcp_syn_rtt_ms", JSONObject().put("value", 28.0).put("unit", "ms").put("reason", JSONObject.NULL).put("frames", JSONArray(listOf(1, 2))))
                    .put("tls_handshake_ms", JSONObject().put("value", JSONObject.NULL).put("unit", "ms").put("reason", "incomplete").put("frames", JSONArray()))
                    .put("http_ttfb_ms", JSONObject().put("value", JSONObject.NULL).put("unit", "ms").put("reason", "unavailable").put("frames", JSONArray()))
                    .put(
                        "http_4xx_5xx_count",
                        JSONObject()
                            .put("value", 2.0)
                            .put("unit", "count")
                            .put("reason", JSONObject.NULL)
                            .put("frames", JSONArray(listOf(14, 21)))
                            .put("distribution", JSONObject().put("502", 2))
                    )
                    .put(
                        "tls_alert_count",
                        JSONObject()
                            .put("value", 1.0)
                            .put("unit", "count")
                            .put("reason", JSONObject.NULL)
                            .put("frames", JSONArray(listOf(7)))
                            .put("distribution", JSONObject().put("fatal(2)/handshake_failure(40)", 1))
                    )
            )
            .put(
                "summaryLines",
                JSONArray().put(
                    JSONObject()
                        .put("key", "http_4xx_5xx_distribution")
                        .put("distribution", JSONObject().put("502", 2))
                )
            )

        val reportA = DiffRecipeReport.fromNativeMetricsJson(nativeA, webDef, "a".repeat(64))
        val reportB = DiffRecipeReport.fromNativeMetricsJson(nativeB, webDef, "b".repeat(64))
        val roundTrip = DiffRecipeReport.fromJson(reportB.toJson())
        assertEquals(reportB, roundTrip)

        assertEquals(15.5, diffValue(reportA.readings["tcp_syn_rtt_ms"], reportB.readings["tcp_syn_rtt_ms"])!!, 0.001)
        assertNull(diffValue(reportA.readings["tls_handshake_ms"], reportB.readings["tls_handshake_ms"]))
        assertEquals(DiffMissingReason.incomplete, reportB.readings["tls_handshake_ms"]?.reason)
        assertEquals(DiffMissingReason.unavailable, reportB.readings["http_ttfb_ms"]?.reason)
        assertEquals(2.0, diffValue(reportA.readings["http_4xx_5xx_count"], reportB.readings["http_4xx_5xx_count"])!!, 0.001)
    }

    @Test
    fun captureDiffBootstrapIsSanitizedAndCarriesComparisonMetrics() {
        val sideA = DiffRecipeReport(
            recipeId = "dns-quality-v1",
            engine = DiffRecipeReport.NATIVE_ENGINE,
            fingerprint = "1".repeat(64),
            frameCount = 20,
            readings = mapOf(
                "dns_success_rate_pct" to DiffMetricReading("dns_success_rate_pct", 100.0, "%", listOf(2, 4)),
                "dns_rtt_p95_ms" to DiffMetricReading("dns_rtt_p95_ms", 14.0, "ms", listOf(4))
            ),
            summaryLines = listOf(DiffRecipeSummaryLine("dns_rcode_distribution", mapOf("0 (NOERROR)" to 10)))
        )
        val sideB = DiffRecipeReport(
            recipeId = "dns-quality-v1",
            engine = DiffRecipeReport.NATIVE_ENGINE,
            fingerprint = "2".repeat(64),
            frameCount = 25,
            readings = mapOf(
                "dns_success_rate_pct" to DiffMetricReading("dns_success_rate_pct", 60.0, "%", listOf(2, 6)),
                "dns_rtt_p95_ms" to DiffMetricReading("dns_rtt_p95_ms", 220.0, "ms", listOf(6))
            ),
            summaryLines = listOf(
                DiffRecipeSummaryLine(
                    "dns_rcode_distribution",
                    mapOf("0 (NOERROR)" to 6, "2 (SERVFAIL)" to 4, "192.168.1.10" to 1, "api.example.com" to 1)
                )
            )
        )

        val bootstrap = CaptureDiffBootstrap.build("DNS Quality", sideA, sideB)
        assertTrue(bootstrap.startsWith(CaptureDiffBootstrap.HOST_AB_DIFF_HEADER))
        assertTrue(bootstrap.contains("111111111111"))
        assertTrue(bootstrap.contains("222222222222"))
        assertTrue(bootstrap.contains("delta(B-A)=-40"))
        assertTrue(bootstrap.contains("delta(B-A)=+206"))
        assertFalse(bootstrap.contains("192.168.1.10"))
        assertFalse(bootstrap.contains("api.example.com"))
        assertFalse(bootstrap.contains("CLIENT_RANDOM"))
    }

    @Test
    fun playbookStoreSelectsCaptureAbDiffExplicitlyWithoutMutatingBuiltInCount() {
        val playbooksJson = TestScenarioPackages.builtInAsset(VersionedScenarioPackageStore.PLAYBOOKS_FILE)
        val store = AgentPlaybookStore(
            assetLoader = { playbooksJson },
            availableTools = TestScenarioPackages.availableTools
        )

        assertEquals(12, store.load().size)
        val selected = store.select(
            question = "Compare A and B",
            explicitPlaybookId = AgentPlaybook.CAPTURE_AB_DIFF_ID
        )
        assertEquals(AgentPlaybook.CAPTURE_AB_DIFF_ID, selected.id)
        assertTrue(selected.initialTools.all { it in TestScenarioPackages.availableTools })
        assertTrue(selected.checks.all { check ->
            check.recommendedTools.all { it in TestScenarioPackages.availableTools }
        })
    }

    @Test
    fun promptAssemblerInjectsAbDiffBootstrapOnlyWhenPresent() {
        val assembler = PromptAssembler()
        val snapshot = AgentCaptureSnapshot(frameCount = 80, displayFilter = "")
        val policy = AgentPolicy()
        val tools = listOf(AgentToolDefinition("get_capture_overview"))
        val playbook = AgentPlaybook.captureAbDiff()

        val withoutSection = assembler.initialMessages(
            question = "Compare A vs B",
            snapshot = snapshot,
            policy = policy,
            privacyMode = AgentPrivacyMode.RedactedMetadata,
            tools = tools,
            playbook = playbook,
            abDiffBootstrapSection = null
        )
        val expectedBaseline = listOf(
            AgentModelMessage.system(
                content = listOf(
                    PromptAssembler.SYSTEM_CONSTRAINTS,
                    assembler.productContext(snapshot, policy, AgentPrivacyMode.RedactedMetadata, tools),
                    playbook.promptSection()
                ).joinToString("\n\n"),
                cacheable = true
            ),
            AgentModelMessage.user("Compare A vs B\n\n${PromptAssembler.ANALYSIS_QUESTION_END}")
        )
        assertEquals(expectedBaseline, withoutSection)

        val sectionText = "${CaptureDiffBootstrap.HOST_AB_DIFF_HEADER}\nrecipeId=web-https-v1"
        val withSection = assembler.initialMessages(
            question = "Compare A vs B",
            snapshot = snapshot,
            policy = policy,
            privacyMode = AgentPrivacyMode.RedactedMetadata,
            tools = tools,
            playbook = playbook,
            abDiffBootstrapSection = sectionText
        )
        assertEquals(3, withSection.size)
        assertEquals(AgentModelMessageRole.System, withSection[1].role)
        assertEquals(sectionText, withSection[1].content)
    }
}
