package com.example.layanalyzer.data.reference.runtime

import com.example.layanalyzer.data.reference.ReferenceJson
import com.example.layanalyzer.data.reference.VerifiedReferenceCatalog
import com.example.layanalyzer.data.reference.arrayValue
import com.example.layanalyzer.data.reference.keysExactly
import com.example.layanalyzer.data.reference.objectValue

internal data class ReferenceIndexIdentity(val editionId: String, val artifactSha256: String, val indexRevision: Long) {
    companion object {
        fun from(record: Map<String, Any?>) = ReferenceIndexIdentity(
            record["editionId"] as String, record["artifactSha256"] as String, record["indexRevision"] as Long
        )
    }
}

internal data class ReferenceDocumentArtifact(
    val identity: ReferenceIndexIdentity,
    val title: String,
    val version: String,
    val release: Long?,
    val format: String,
    val availability: String,
    val status: String,
    val download: ReferenceResource,
    val skeleton: ReferenceResource?,
    val archiveMember: String? = null,
    val aiContextAllowed: Boolean = false,
    val specificationId: String? = null,
    val publisher: String? = null,
    val number: String? = null
) {
    val downloadAvailable: Boolean get() = status == "document_available" || status == "index_available"

    fun record(): Map<String, Any?> = mapOf(
        "editionId" to identity.editionId, "artifactSha256" to identity.artifactSha256,
        "indexRevision" to identity.indexRevision, "title" to title, "version" to version,
        "release" to release, "sourceArchiveFormat" to format, "availability" to availability,
        "status" to status, "download" to download.record(), "skeleton" to skeleton?.record(),
        "archiveMember" to archiveMember, "aiContextAllowed" to aiContextAllowed,
        "specificationId" to specificationId, "publisher" to publisher, "number" to number
    )

    companion object {
        fun from(doc: Map<String, Any?>): ReferenceDocumentArtifact {
            val identity = ReferenceIndexIdentity.from(doc)
            val download = ReferenceResource.from(doc["download"])
            require(download.contentSha256 == identity.artifactSha256)
            val capabilities = doc["capabilities"] as? Map<*, *>
            val aiContextAllowed = if (capabilities != null) {
                capabilities["aiContext"] == true && capabilities["rightsReviewRequired"] == false
            } else doc["aiContextAllowed"] == true
            return ReferenceDocumentArtifact(identity, doc["title"] as String, doc["version"] as String,
                doc["release"] as? Long, doc["sourceArchiveFormat"] as String, doc["availability"] as String,
                doc["status"] as String, download, doc["skeleton"]?.let { ReferenceResource.from(it) },
                doc["archiveMember"] as String?, aiContextAllowed,
                doc["specificationId"] as String?, doc["publisher"] as String?, doc["number"] as String?)
        }
    }
}

internal data class ReferenceResource(
    val url: String,
    val compression: String,
    val downloadBytes: Int,
    val downloadSha256: String,
    val contentBytes: Int,
    val contentSha256: String
) {
    fun record(): Map<String, Any?> = mapOf(
        "url" to url, "compression" to compression, "downloadBytes" to downloadBytes.toLong(),
        "downloadSha256" to downloadSha256, "contentBytes" to contentBytes.toLong(), "contentSha256" to contentSha256
    )

    companion object {
        fun from(value: Any?): ReferenceResource {
            val data = value.objectValue()
            return ReferenceResource(
                data["url"] as String, data["compression"] as String,
                (data["downloadBytes"] as Long).toInt(), data["downloadSha256"] as String,
                (data["contentBytes"] as Long).toInt(), data["contentSha256"] as String
            )
        }
    }
}

internal data class ReferenceMappingPackage(
    val protocol: String,
    val mappingRevision: Long,
    val nativeVersion: String,
    val nativeBuildId: String,
    val resource: ReferenceResource,
    val dependencies: Set<ReferenceIndexIdentity>
)

internal data class ReferenceProtocolRoute(val protocol: String, val fieldPrefixes: List<String>, val editionIds: Set<String>)

internal data class ReferenceCatalog(
    val revision: Long,
    val routes: Map<String, ReferenceProtocolRoute>,
    val documents: Map<ReferenceIndexIdentity, ReferenceDocumentArtifact>,
    val packages: Map<String, ReferenceMappingPackage>
) {
    companion object {
        fun from(verified: VerifiedReferenceCatalog, allowFixture: Boolean): ReferenceCatalog {
            val data = ReferenceJson.decode(verified.canonicalSignedBytes).objectValue()
            require(allowFixture || data["build"].objectValue()["sourceMode"] == "live_pinned_sources")
            val documents = data["documentArtifacts"].arrayValue(4096).map { ReferenceDocumentArtifact.from(it.objectValue()) }
            val byIdentity = documents.associateBy { it.identity }
            require(byIdentity.size == documents.size)
            val packages = data["mappingPackages"].arrayValue(4096).map { value ->
                val pkg = value.objectValue()
                val dependencies = pkg["dependencies"].arrayValue(4096).map { ReferenceIndexIdentity.from(it.objectValue()) }
                require(dependencies.distinct().size == dependencies.size && dependencies.all { it in byIdentity })
                ReferenceMappingPackage(pkg["protocolFamily"] as String, pkg["mappingRevision"] as Long,
                    pkg["nativeVersion"] as String, pkg["nativeBuildId"] as String, ReferenceResource.from(pkg["resource"]),
                    dependencies.toSet())
            }
            val byProtocol = packages.associateBy { it.protocol }
            require(byProtocol.size == packages.size)
            val routes = data["protocolRoutes"].arrayValue(4096).map { value ->
                val route = value.objectValue()
                val protocol = route["mappingProtocol"] as String
                val pkg = checkNotNull(byProtocol[protocol])
                val editions = route["editionIds"].arrayValue(128).map { it as String }
                require(editions.distinct().size == editions.size && editions.toSet() == pkg.dependencies.map { it.editionId }.toSet())
                ReferenceProtocolRoute(protocol, route["fieldPrefixes"].arrayValue(64).map { it as String }, editions.toSet())
            }
            val routesByProtocol = routes.associateBy { it.protocol }
            require(routesByProtocol.size == routes.size && routesByProtocol.keys == byProtocol.keys)
            return ReferenceCatalog(verified.catalogRevision, routesByProtocol, byIdentity, byProtocol)
        }
    }
}

internal data class ReferenceMappingShard(
    val concepts: List<Map<String, Any?>>,
    val mappings: List<Map<String, Any?>>
) {
    companion object {
        fun from(bytes: ByteArray, descriptor: ReferenceMappingPackage): ReferenceMappingShard {
            val data = ReferenceJson.decode(bytes).objectValue()
            data.keysExactly("schemaVersion protocolFamily bundleRevision generatedAt nativeBuildId nativeVersion sourceLockSha256 concepts mappings")
            require(data["schemaVersion"] == 1L && data["protocolFamily"] == descriptor.protocol &&
                data["bundleRevision"] == descriptor.mappingRevision && data["nativeVersion"] == descriptor.nativeVersion &&
                data["nativeBuildId"] == descriptor.nativeBuildId)
            val concepts = data["concepts"].arrayValue(4096).map { it.objectValue() }
            val mappings = data["mappings"].arrayValue(4096).map { it.objectValue() }
            val required = mappings.flatMap { mapping ->
                mapping["targets"].arrayValue(256).map { target -> ReferenceIndexIdentity.from(target.objectValue()["location"].objectValue()) }
            }.toSet()
            require(required == descriptor.dependencies)
            return ReferenceMappingShard(concepts, mappings)
        }
    }
}
