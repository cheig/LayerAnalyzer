package com.example.layanalyzer.data.reference.runtime

import android.content.Context
import android.content.SharedPreferences
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

internal fun parseReferenceCatalogBaseUrl(value: String): HttpUrl? =
    value.trim().takeIf { it.length in 1..2048 }?.toHttpUrlOrNull()?.takeIf(HttpUrl::isReferenceCatalogBase)

internal fun HttpUrl.isReferenceCatalogBase() = isHttps && username.isEmpty() && password.isEmpty() &&
    query == null && fragment == null && port == 443

internal class ReferencePreferences(private val values: SharedPreferences) {
    constructor(context: Context) : this(context.getSharedPreferences("protocol-reference", Context.MODE_PRIVATE))

    val mirror: HttpUrl? get() = values.getString("catalogMirror", null)?.let(::parseReferenceCatalogBaseUrl)

    fun preferredEdition(protocol: String): String? = values.getString("$EDITION_PREFIX$protocol", null)

    fun preferredEditions(): Map<String, String> = values.all.mapNotNull { (key, value) ->
        if (key.startsWith(EDITION_PREFIX) && value is String) key.removePrefix(EDITION_PREFIX) to value else null
    }.toMap()

    suspend fun setMirror(baseUrl: HttpUrl?) {
        require(baseUrl == null || baseUrl.isReferenceCatalogBase())
        save("catalogMirror", baseUrl?.toString())
    }

    suspend fun setPreferredEdition(protocol: String, edition: String?) = save("$EDITION_PREFIX$protocol", edition)

    private suspend fun save(key: String, value: String?) = withContext(Dispatchers.IO) {
        val editor = values.edit()
        if (value == null) editor.remove(key) else editor.putString(key, value)
        if (!editor.commit()) throw IOException("Could not save reference preferences")
    }

    private companion object {
        const val EDITION_PREFIX = "edition."
    }
}

/** Single-specification routes retain their existing key, including stale version warnings. */
internal fun ReferenceCatalog.preferenceKey(protocol: String, editionId: String): String {
    val route = routes[protocol] ?: return protocol
    val documents = documents.values.filter { it.identity.editionId in route.editionIds }
    val specification = documents.firstOrNull { it.identity.editionId == editionId }?.specificationId ?: return protocol
    return if (documents.any { it.specificationId != specification }) "$protocol/$specification" else protocol
}
