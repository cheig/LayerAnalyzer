package com.example.layanalyzer

import com.example.layanalyzer.data.statisticsResponse
import org.json.JSONException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class StatisticsCancelSampleTest {
    private var t = 10L
    private fun sample(scoped: Boolean = true) = StatisticsCancelSample(scoped) { t }
    private val cancelled = """{"statisticsStatus":-4}"""

    @Test fun standaloneP95RequiresAllThirtyAttempts() {
        val descending = (30L downTo 1L).toList()
        assertEquals(29L, Cancel500k.p95Ns(descending))
        assertNull(Cancel500k.p95Ns(descending.drop(1)))
        assertNull(Cancel500k.p95Ns(descending.drop(1) + listOf(null)))
        assertNull(Cancel500k.p95Ns(descending + 31L))
    }

    @Test fun scopedLimitUsesNanosecondsWithoutTruncation() {
        Cancel500k.checkScopedLimit(300_000_000L)
        assertThrows(IllegalStateException::class.java) { Cancel500k.checkScopedLimit(300_000_001L) }
    }

    @Test fun ackBeforeOrAfterReturnIsNotTheReturn() {
        for (scoped in listOf(true, false)) {
            t = 10
            val s = sample(scoped)
            val raw = if (scoped) cancelled else """{"cancelled":true,"error":"Operation cancelled."}"""
            s.beforeCall()
            t = 15
            s.cancel {
                if (scoped) { t = 18; s.afterReturn() }
                t = 20
            }
            if (!scoped) { t = 25; s.afterReturn() }
            s.onResponse(org.json.JSONObject(raw))
            assertEquals(15L, s.requestNs)
            assertEquals(20L, s.ackNs)
            assertEquals(if (scoped) 18L else 25L, s.returnNs)
            assertEquals("valid", s.verdict(30, false))
            assertEquals("timeout", s.verdict(30, true))
            assertEquals("incomplete", s.verdict(null, false))
            assertEquals("incomplete", s.verdict(17, false))
        }
    }

    @Test fun noReturnOnThrowButReturnPrecedesJsonParsing() {
        val throwing = sample()
        assertThrows(IllegalStateException::class.java) { throwing.statisticsResponse { error("no return") } }
        assertNull(throwing.returnNs)
        assertEquals("no-return", throwing.verdict(30, false))
        val malformed = sample()
        assertThrows(JSONException::class.java) {
            malformed.statisticsResponse { t = 12; malformed.cancel {}; t = 15; "not JSON" }
        }
        assertEquals(15L, malformed.returnNs)
        assertEquals("unobserved", malformed.response)
        assertEquals("cancel-unconfirmed", malformed.verdict(30, false))
    }

    @Test fun requestMustFallStrictlyInsideThisCall() {
        for (request in listOf(9L, 10L, 20L, 21L)) {
            val s = sample()
            t = request; s.cancel {}
            t = 10; s.statisticsResponse { t = 20; cancelled }
            assertEquals("outside-call", s.verdict(30, false))
        }
        val previous = sample()
        val current = sample()
        t = 1; previous.statisticsResponse { t = 3; current.cancel {}; t = 4; cancelled }
        assertEquals("no-call", current.verdict(5, false))
        assertEquals("no-request", previous.verdict(5, false))
        assertThrows(IllegalStateException::class.java) { previous.statisticsResponse { cancelled } }
    }

    @Test fun requireCancellationFromSameRawResponseAndBackend() {
        for ((scoped, raw) in listOf(true to """{"packetCount":500000}""", true to """{"statisticsStatus":-1}""",
            true to """{"cancelled":true}""", false to cancelled, false to """{"packetCount":500000}""")) {
            t = 10
            val s = sample(scoped)
            s.statisticsResponse { t = 12; s.cancel {}; t = 14; raw }
            assertEquals("cancel-unconfirmed", s.verdict(20, false))
        }
    }
}
