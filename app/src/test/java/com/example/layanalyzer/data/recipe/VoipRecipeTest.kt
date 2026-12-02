package com.example.layanalyzer.data.recipe

import com.example.layanalyzer.data.CaptureFingerprintCalculator
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.model.ScenarioStep
import com.example.layanalyzer.model.ScenarioTemplate
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class VoipRecipeTest {
    private val root = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "settings.gradle.kts").exists() }
    private fun json(path: String) = JSONObject(File(root, path).readText())
    private val examples = "docs/recipes/v1/examples"
    private val fingerprint = "a".repeat(64)

    // A schema-3 CommunicationJni projection of the two generated offline pcaps.
    private fun input(b: Boolean = false): JSONObject {
        fun sip(frame: Int, time: Double, response: Boolean = false) = JSONObject()
            .put("frameNumber", frame).put("time", time).put("method", if (response) "" else "INVITE")
            .put("status", if (response) "200" else "").put("callId", "private-id").put("viaBranch", "private-branch")
            .put("cSeqNumber", 1).put("cSeqMethod", "INVITE").put("requestUri", "private-uri")
        val messages = JSONArray().put(sip(2, 1000.010))
        if (b) messages.put(sip(3, 1000.050))
        messages.put(sip(4, if (b) 1000.260 else 1000.110, true))
        return JSONObject().put("schemaVersion", 3).put("sipMessages", messages).put("sipTotal", messages.length())
            .put("rtcpPackets", JSONArray().put(JSONObject().put("frameNumber", 5).put("senderSsrc", 22)
                .put("reportedSsrc", 11).put("cumulativeLost", if (b) 5 else 2))).put("rtcpTotal", 1)
    }
    private fun run(input: JSONObject, hash: String = fingerprint) =
        measureVoip(PacketRepository().parseCommunicationAnalysis(input), hash, 5)

    @Test fun goldenReportsMatchBoundCapturesAndNavigateOnlyPhysicalEvidence() {
        val reports = listOf("a", "b").map { side ->
            val hash = CaptureFingerprintCalculator().calculate(File(root, "$examples/$side.pcap"))
            val report = run(input(side == "b"), hash)
            val golden = json("$examples/$side.report.json")
            assertTrue(golden.similar(report.toJson()))
            assertEquals(report, RecipeReport.fromJson(golden))
            assertTrue(report.canOpen(hash, 4)); assertFalse(report.canOpen(hash, 1)); assertFalse(report.canOpen(fingerprint, 4))
            assertFalse(report.toJson().toString().contains("private"))
            report
        }
        assertEquals(listOf(150L, 1L, 3L), Metric.entries.map { delta(reports[0].readings[it], reports[1].readings[it]) })
    }

    @Test fun absentFieldsAndTruncationNeverMeanZero() {
        val json = input().put("sipTruncated", true)
        json.getJSONArray("rtcpPackets").getJSONObject(0).remove("cumulativeLost")
        val r = run(json).readings
        assertEquals(Missing.truncated, r[Metric.Retries]?.reason)
        assertEquals(Missing.unavailable, r[Metric.Loss]?.reason)
        assertNull(delta(r[Metric.Retries], run(input()).readings[Metric.Retries]))
        assertTrue(run(input().put("schemaVersion", 2)).readings.values.all { it.value == null })
    }

    @Test fun missingBoundaryWeakKeyAndMultipleContextsAreIndependent() {
        val j = input(); j.getJSONArray("sipMessages").getJSONObject(1).put("status", "486")
        assertEquals(Missing.incomplete, run(j).readings[Metric.Setup]?.reason)
        assertEquals(0L, run(j).readings[Metric.Retries]?.value)
        j.getJSONArray("sipMessages").getJSONObject(0).remove("viaBranch")
        assertNull(run(j).readings[Metric.Retries]?.value)
        j.getJSONArray("rtcpPackets").put(JSONObject().put("frameNumber", 1).put("senderSsrc", 99).put("reportedSsrc", 11).put("cumulativeLost", -1))
        assertEquals(Missing.ambiguous, run(j.put("rtcpTotal", 2)).readings[Metric.Loss]?.reason)
    }

    @Test fun contractPinsRealTemplateFiltersAndRejectsDrift() {
        val profile = json("app/src/main/assets/recipes/voip-v1.json")
        assertTrue(profile.similar(json("docs/recipes/v1/recipe.schema.json").getJSONObject("const")))
        val items = json("app/src/main/assets/scenario_templates.json").getJSONArray("templates")
        val templates = List(items.length()) { i -> items.getJSONObject(i).let { obj ->
            val steps = obj.getJSONArray("steps")
            ScenarioTemplate(obj.getString("id"), obj.getInt("version"), "", "", List(steps.length()) { n ->
                steps.getJSONObject(n).let { ScenarioStep(it.getString("id"), "", it.getString("filter"), "") }
            })
        } }
        assertEquals(profile.getString("displayFilter"), recipeFilter(profile, templates))
        assertThrows(IllegalArgumentException::class.java) { recipeFilter(profile.put("displayFilter", "tcp"), templates) }
    }

    @Test fun invalidReportScopeVersionOrEvidenceFailsClosed() {
        fun report() = run(input()).toJson()
        assertThrows(IllegalArgumentException::class.java) { RecipeReport.fromJson(report().put("schemaVersion", 2)) }
        assertThrows(IllegalArgumentException::class.java) { RecipeReport.fromJson(report().put("inputScope", "visible")) }
        assertThrows(IllegalArgumentException::class.java) { RecipeReport.fromJson(report().put("physicalFrameCount", 4)) }
    }
}
