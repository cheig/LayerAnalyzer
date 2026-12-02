package com.example.layanalyzer

import com.example.layanalyzer.data.StatisticsJniProbe
import org.json.JSONObject

/** Predeclared standalone cell: never compute a percentile from a subset of attempts. */
internal object Cancel500k {
    const val ATTEMPTS = 30

    fun p95Ns(returns: List<Long?>): Long? {
        if (returns.size != ATTEMPTS || null in returns) return null
        return returns.requireNoNulls().sorted()[28] // nearest rank: ceil(0.95 * 30) = 29
    }

    fun checkScopedLimit(p95Ns: Long) {
        check(p95Ns <= 300_000_000L) { "Scoped cancellation P95 ${p95Ns} ns exceeds 300 ms" }
    }
}

/** One instance captured only by one registration and its cancelling owner. Never look up a
 * 'latest' call by backend/session (all legacy calls in a session would share that key).
 */
internal class StatisticsCancelSample(private val scoped: Boolean, private val now: () -> Long) : StatisticsJniProbe {
    @Volatile var beforeNs: Long? = null
        private set
    @Volatile var returnNs: Long? = null
        private set
    @Volatile var response = "unobserved"
        private set
    var requestNs: Long? = null
        private set
    var ackNs: Long? = null
        private set

    override fun beforeCall() {
        check(beforeNs == null) { "Reused statistics sample" }
        beforeNs = now()
    }
    override fun afterReturn() { returnNs = now() }
    override fun onResponse(json: JSONObject) {
        response = when {
            scoped && json.has("statisticsStatus") -> "status:${json.getInt("statisticsStatus")}"
            !scoped && json.optBoolean("cancelled") -> "cancelled:true"
            json.has("error") || json.has("statisticsStatus") -> "error"
            json.has("packetCount") -> "normal"
            else -> "unknown"
        }
    }

    fun cancel(action: () -> Unit) {
        check(requestNs == null)
        requestNs = now()
        action()
        ackNs = now()
    }

    fun verdict(finishNs: Long?, timedOut: Boolean): String {
        if (timedOut) return "timeout"
        val before = beforeNs ?: return "no-call"
        val end = returnNs ?: return "no-return"
        val request = requestNs ?: return "no-request"
        if (request <= before || request >= end) return "outside-call"
        if (ackNs?.let { it >= request } != true || finishNs == null || finishNs < end) return "incomplete"
        if (response != (if (scoped) "status:-4" else "cancelled:true")) return "cancel-unconfirmed"
        return "valid"
    }
}
