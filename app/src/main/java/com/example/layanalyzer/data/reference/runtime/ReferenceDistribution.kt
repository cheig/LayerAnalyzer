package com.example.layanalyzer.data.reference.runtime

import android.content.Context
import com.example.layanalyzer.data.reference.ReferenceCatalogVerifier
import com.example.layanalyzer.data.reference.ReferenceJson
import com.example.layanalyzer.data.reference.keysExactly
import com.example.layanalyzer.data.reference.objectValue
import java.io.File
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient

/** The reviewed distribution is provisioned with the app, alongside its pinned public keys. */
internal fun packagedReferenceCatalog(
    context: Context, appVersion: String, mirror: HttpUrl?
): ReferenceCatalogRepository? = runCatching {
    val config = context.assets.open("protocol-reference/distribution.json").use { ReferenceJson.decode(it.readBytes()) }.objectValue()
    config.keysExactly("catalogBaseUrl publicKeys")
    val baseUrl = (config["catalogBaseUrl"] as String).toHttpUrl()
    val keys = config["publicKeys"].objectValue().mapValues { ReferenceCatalogVerifier.decodePublicKey(it.value as String) }
    ReferenceCatalogRepository(File(context.filesDir, "protocol-reference/catalog"), baseUrl, keys, appVersion,
        HttpReferenceContentSource(OkHttpClient()), initialMirror = mirror)
}.getOrNull()
