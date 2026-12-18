package com.example.layanalyzer.ai.reference

import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.model.AgentReference

internal fun DocumentCitation.toAgentReference() = AgentReference(sourceId, index.editionId, index.artifactSha256,
    index.indexRevision, sectionId, title, fileKey, anchor, sliceSha256, excerptSha256)

internal fun AgentReference.source(text: String) = LearningSource(DocumentCitation(id,
    ReferenceIndexIdentity(edition, artifact, revision), fileKey, section, title, anchor, sliceHash, excerptHash), text)

internal fun validateFindingReferences(conclusion: String, sources: List<LearningSource>): Pair<String, List<AgentReference>> {
    if (!LEARNING_REFERENCE_MARKER.containsMatchIn(conclusion)) return conclusion to emptyList()
    val unique = sources.groupBy { it.citation.sourceId }.values.mapNotNull { it.singleOrNull() }
    val validated = validateCitationText(conclusion, unique) { true }
    return validated.markdown to validated.citations.map { it.toAgentReference() }
}
