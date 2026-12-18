// Licensed under GNU GPL version 3; see LICENSE.
package com.example.layanalyzer.data.reference

import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

data class VerifiedReferenceCatalog(
    val catalogRevision: Long,
    val minimumAppVersion: String,
    val keyId: String,
    val canonicalSignedBytes: ByteArray
)

/** Pure contract verification; does not activate a catalog or create a UI entry. */
class ReferenceCatalogVerifier(private val pinnedKeys: Map<String, PublicKey>) {
    fun verify(bytes: ByteArray, lastRevision: Long, appVersion: String): VerifiedReferenceCatalog {
        require(lastRevision in 0..9007199254740991L)
        val root = ReferenceJson.decode(bytes).objectValue()
        root.keysExactly("schemaVersion catalogRevision publishedAt minimumAppVersion protocolRoutes documentArtifacts mappingPackages publicKeys signature build")
        require(root["schemaVersion"] == 1L) { "Unsupported catalog schema" }
        val revision = root["catalogRevision"] as? Long ?: error("Missing catalog revision")
        require(revision > lastRevision) { "Catalog revision must strictly increase" }
        val minimum = root["minimumAppVersion"] as? String ?: error("Missing app version")
        require(compareVersions(appVersion, minimum) >= 0) { "Catalog requires a newer app" }
        val signature = root["signature"].objectValue()
        signature.keysExactly("algorithm keyId value")
        require(signature["algorithm"] == "SHA256withRSA") { "Unsupported signature algorithm" }
        val keyId = signature["keyId"] as? String ?: error("Missing key ID")
        val key = pinnedKeys[keyId] as? RSAPublicKey ?: error("Unknown pinned signing key")
        require(key.modulus.bitLength() in 2048..4096) { "Unsupported RSA key size" }
        val canonical = ReferenceJson.encode(root.filterKeys { it != "signature" }).toByteArray(Charsets.UTF_8)
        val verifier = Signature.getInstance("SHA256withRSA")
        verifier.initVerify(key)
        verifier.update(canonical)
        require(verifier.verify(decodeBase64(signature["value"] as String))) { "Invalid catalog signature" }
        validateMetadata(root)
        return VerifiedReferenceCatalog(revision, minimum, keyId, canonical)
    }

    private fun validateMetadata(root: Map<String, Any?>) {
        java.time.OffsetDateTime.parse(root["publishedAt"] as String)
        val build = root["build"].objectValue()
        build.keysExactly("sourceMode inputHashes")
        require(build["sourceMode"] in setOf("fixture", "live_pinned_sources"))
        require(build["inputHashes"].objectValue().values.all { it is String && HASH.matches(it) })
        val keys = root["publicKeys"].arrayValue(16)
        val ids = keys.map {
            val entry = it.objectValue()
            entry.keysExactly("keyId algorithm spkiBase64")
            require(entry["algorithm"] == "SHA256withRSA")
            require((entry["keyId"] as String).length in 1..128)
            decodePublicKey(entry["spkiBase64"] as String)
            entry["keyId"]
        }
        require(ids.size == ids.toSet().size) { "Duplicate advertised key ID" }
        root["protocolRoutes"].arrayValue(4096, true).forEach {
            val route = it.objectValue()
            route.keysExactly("protocol fieldPrefixes mappingProtocol editionIds")
            require(route["protocol"] == route["mappingProtocol"])
            require(route["fieldPrefixes"].arrayValue(64) == listOf((route["protocol"] as String) + "."))
            require(route["editionIds"].arrayValue(128).all { id -> id is String && id.isNotEmpty() })
        }
        root["mappingPackages"].arrayValue(4096, true).forEach {
            val pkg = it.objectValue()
            pkg.keysExactly("protocolFamily mappingRevision nativeVersion nativeBuildId resource dependencies")
            require(pkg["mappingRevision"] is Long && (pkg["mappingRevision"] as Long) > 0)
            for (name in listOf("protocolFamily", "nativeVersion", "nativeBuildId")) require((pkg[name] as String).isNotEmpty())
            resource(pkg["resource"], false)
            pkg["dependencies"].arrayValue(4096).forEach { dependency ->
                val dep = dependency.objectValue()
                dep.keysExactly("editionId artifactSha256 indexRevision requiresLocalIndex")
                require((dep["editionId"] as String).isNotEmpty())
                require(HASH.matches(dep["artifactSha256"] as String))
                require((dep["indexRevision"] as Long) > 0 && dep["requiresLocalIndex"] == true)
            }
        }
        root["documentArtifacts"].arrayValue(4096, true).forEach {
            val doc = it.objectValue()
            doc.keysExactly("specificationId editionId publisher number title version release language publishedAt officialPage contentMode artifactId artifactSha256 sourceArchiveFormat archiveMember acquiredAt download indexRevision skeleton localIndexRequired availability status capabilities relationships")
            for (name in listOf("specificationId", "editionId", "publisher", "number", "title", "version", "language", "acquiredAt")) require((doc[name] as String).isNotEmpty())
            require((doc["title"] as String).length <= 512)
            require(doc["release"] == null || (doc["release"] is Long && (doc["release"] as Long) >= 0))
            require(doc["publishedAt"] == null || doc["publishedAt"] is String)
            require(doc["archiveMember"] == null || (doc["archiveMember"] is String && (doc["archiveMember"] as String).length <= 256))
            val page = java.net.URI(doc["officialPage"] as String)
            require(page.scheme == "https" && page.host in setOf("www.rfc-editor.org", "www.3gpp.org", "ftp.3gpp.org") && page.userInfo == null && page.fragment == null && page.port in setOf(-1, 443))
            require(HASH.matches(doc["artifactSha256"] as String) && doc["artifactId"] == doc["artifactSha256"])
            require(doc["availability"] in setOf("structure_only", "external_only", "pdf"))
            val fallback = doc["availability"] != "structure_only"
            require((doc["indexRevision"] as Long) > 0 && doc["localIndexRequired"] == !fallback)
            if (doc["sourceArchiveFormat"] == "legacy_doc_zip") require(doc["availability"] == "external_only")
            if (doc["sourceArchiveFormat"] == "pdf") require(doc["availability"] == "pdf")
            require(doc["sourceArchiveFormat"] in setOf("rfc_html", "rfc_txt", "3gpp_docx_zip", "legacy_doc_zip", "pdf"))
            require(doc["status"] in setOf("discovered", "document_available", "index_available", "source_unavailable"))
            require(doc["contentMode"] in setOf("official_direct_download", "permitted_mirror", "user_imported"))
            if (doc["publisher"] == "3GPP") require(doc["contentMode"] == "official_direct_download")
            resource(doc["download"], true)
            val capabilities = doc["capabilities"].objectValue()
            capabilities.keysExactly("structure bodyIncluded htmlRead textSearch aiContext rightsReviewRequired")
            require(capabilities.values.all { value -> value is Boolean } && capabilities["bodyIncluded"] == false)
            if (doc["publisher"] == "3GPP") {
                require(doc["skeleton"] == null && capabilities["structure"] == false) { "Restricted 3GPP skeleton forbidden" }
            } else {
                resource(doc["skeleton"], false)
            }
            if (fallback) require(listOf("structure", "htmlRead", "textSearch", "aiContext").all { name -> capabilities[name] == false })
            val relationships = doc["relationships"].objectValue()
            relationships.keysExactly("updates obsoletes errata")
            for (name in listOf("updates", "obsoletes")) require(relationships[name].arrayValue(128).all { id -> id is String })
            require(relationships["errata"] == null || relationships["errata"] is String)
        }
    }

    private fun resource(value: Any?, official: Boolean) {
        val resource = value.objectValue()
        resource.keysExactly("resourceId url mediaType compression downloadBytes maximumDownloadBytes downloadSha256 contentBytes maximumContentBytes contentSha256")
        val uri = java.net.URI(resource["url"] as String)
        require(uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.userInfo == null && uri.fragment == null && uri.port in setOf(-1, 443))
        val name = resource["resourceId"] as String
        require(Regex("[a-zA-Z0-9._-]{1,200}").matches(name) && !name.contains(".."))
        if (official) require(uri.host in setOf("www.rfc-editor.org", "www.3gpp.org", "ftp.3gpp.org"))
        else require(uri.path.substringAfterLast('/') == name && resource["mediaType"] == "application/json")
        require(resource["compression"] in if (official) setOf("none", "zip") else setOf("none", "gzip"))
        for (prefix in listOf("download", "content")) {
            val size = resource[prefix + "Bytes"] as Long
            val limit = resource["maximum" + prefix.replaceFirstChar { it.uppercase() } + "Bytes"] as Long
            require(size in 1..limit && limit <= if (official) 134217728L else if (prefix == "download") 16777216L else 67108864L)
            require(HASH.matches(resource[prefix + "Sha256"] as String))
        }
    }

    companion object {
        private val HASH = Regex("[0-9a-f]{64}")
        fun decodePublicKey(spkiBase64: String): PublicKey {
            val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(decodeBase64(spkiBase64))) as RSAPublicKey
            require(key.modulus.bitLength() in 2048..4096)
            return key
        }
        private fun decodeBase64(value: String): ByteArray {
            val decoded = Base64.getDecoder().decode(value)
            require(Base64.getEncoder().encodeToString(decoded) == value) { "Noncanonical base64" }
            return decoded
        }
        private fun compareVersions(a: String, b: String): Int {
            fun parts(value: String): List<Long> {
                require(Regex("[0-9]{1,9}(?:\\.[0-9]{1,9}){1,3}").matches(value))
                val parts = value.split('.').map { it.toLong() }
                return parts + List(4 - parts.size) { 0L }
            }
            val left = parts(a); val right = parts(b)
            for (i in left.indices) if (left[i] != right[i]) return left[i].compareTo(right[i])
            return 0
        }
    }
}

@Suppress("UNCHECKED_CAST")
internal fun Any?.objectValue(): Map<String, Any?> = this as? Map<String, Any?> ?: error("Expected object")
internal fun Map<String, Any?>.keysExactly(names: String) {
    require(keys == names.split(' ').toSet()) { "Unknown or missing catalog properties" }
}
internal fun Any?.arrayValue(maximum: Int, nonempty: Boolean = false): List<*> {
    val array = this as? List<*> ?: error("Expected array")
    require(array.size <= maximum && (!nonempty || array.isNotEmpty()))
    return array
}
