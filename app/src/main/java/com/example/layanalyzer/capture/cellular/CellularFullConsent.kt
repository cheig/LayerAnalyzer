package com.example.layanalyzer.capture.cellular

import java.util.UUID

internal class CellularFullConsent(private val now: () -> Long) {
    private sealed interface Scope {
        data class Legacy(val selection: CellularFullSelection) : Scope
        data class Sources(val request: CellularSubscriptionRequest) : Scope
    }
    private data class Pending(val token: String, val scope: Scope, val expires: Long)
    private var pending: Pending? = null

    @Synchronized fun confirm(ids: Collection<String>, version: String): String? {
        pending = null
        if (version != VERSION) return null
        val selection = CellularFullSelection.resolve(ids) ?: return null
        return issue(Scope.Legacy(selection))
    }

    @Synchronized fun confirmSubscriptions(request: CellularSubscriptionRequest): String {
        return issue(Scope.Sources(request))
    }

    @Synchronized fun consume(token: String?): CellularFullSelection? =
        (take(token) as? Scope.Legacy)?.selection

    @Synchronized fun consumeSubscriptions(token: String?): CellularSubscriptionRequest? =
        (take(token) as? Scope.Sources)?.request

    private fun issue(scope: Scope): String =
        UUID.randomUUID().toString().also { pending = Pending(it, scope, now() + 300_000) }

    private fun take(token: String?): Scope? {
        val request = pending ?: return null
        pending = null
        return request.scope.takeIf { request.token == token && now() < request.expires }
    }

    @Synchronized fun cancel() { pending = null }

    companion object { const val VERSION = "full_content_v1" }
}
