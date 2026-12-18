package com.example.layanalyzer.data.reference.runtime

internal data class NormativeConcept(
    val id: String, val protocolFamily: String, val name: String, val aliases: List<String>, val semanticKind: String
)

internal data class EditionLocation(
    val index: ReferenceIndexIdentity,
    val id: String,
    val sectionId: String,
    val sectionTitle: String,
    val kind: String,
    val anchor: String?,
    val tableId: String?,
    val rowKey: String?,
    val bitRange: String?,
    val pageIndex: Long?,
    val textSha256: String,
    val normalizationRule: String?,
    val format: String?,
    val iei: String?
) {
    companion object {
        fun from(data: Map<String, Any?>): EditionLocation {
            require(data["schemaVersion"] == 1L)
            return EditionLocation(ReferenceIndexIdentity.from(data), data["locationId"] as String,
                data["sectionId"] as String, data["sectionTitle"] as String, data["targetKind"] as String,
                data["htmlAnchor"] as String?, data["tableId"] as String?, data["rowKey"] as String?,
                data["bitRange"] as String?, data["pageIndex"] as Long?, data["normalizedTextHash"] as String,
                data["normalizationRule"] as String?, data["sourceFormat"] as String?, data["iei"] as String?)
        }
    }
}

/** Null means the verified artifact/index pair is unavailable. A single matching row proves the requested position. */
internal fun interface ReferenceInstalledIndex {
    suspend fun locations(expected: EditionLocation): List<EditionLocation>?
}

internal enum class EditionSelectionReason { Pinned, ObservedRelease, CompatibleDefault }
internal data class ReferenceEditionSelection(val document: ReferenceDocumentArtifact, val reason: EditionSelectionReason)
internal enum class ReferenceReadiness { BodyMissing, PositionUnverified, Ready }

internal data class ResolvedReference(
    val concept: NormativeConcept,
    val mappingId: String,
    val mappingRevision: Long,
    val relation: String,
    val location: EditionLocation,
    val document: ReferenceDocumentArtifact,
    val readiness: ReferenceReadiness
)

internal sealed interface FieldReferenceResolution {
    data class Exact(val edition: ReferenceEditionSelection, val reference: ResolvedReference) : FieldReferenceResolution
    data class Candidates(val edition: ReferenceEditionSelection, val references: List<ResolvedReference>) : FieldReferenceResolution
    data class ChooseDocument(val documents: List<ReferenceDocumentArtifact>) : FieldReferenceResolution
    data class SearchRequired(val edition: ReferenceEditionSelection, val terms: List<String>) : FieldReferenceResolution
    data class VersionUnavailable(val requestedEditionId: String?, val knownEditionIds: Set<String>) : FieldReferenceResolution
    data class NoReference(val reason: Reason) : FieldReferenceResolution {
        enum class Reason { CatalogUnavailable, UnsupportedProtocol, ImplementationOnly }
    }
}
