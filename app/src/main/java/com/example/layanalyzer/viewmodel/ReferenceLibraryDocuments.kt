package com.example.layanalyzer.viewmodel

import com.example.layanalyzer.data.reference.runtime.ReferenceCatalog
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.storage.ReferenceStoredDocument

internal data class ReferenceLibraryDocument(
    val identity: ReferenceIndexIdentity,
    val descriptor: ReferenceDocumentArtifact?,
    val installed: ReferenceStoredDocument?,
    val protocols: Set<String>,
    val recommended: Boolean,
    val multipleFormats: Boolean
) {
    val title get() = descriptor?.title ?: identity.editionId
    val version get() = descriptor?.version.orEmpty()
    val format: String get() = when (val source = descriptor?.format) {
        "rfc_html" -> "HTML"
        "rfc_txt" -> "TXT"
        "3gpp_docx_zip" -> "DOCX"
        "legacy_doc_zip" -> "DOC"
        else -> source.orEmpty().uppercase()
    }

    val label: String get() = when {
        descriptor?.release != null -> "Release ${descriptor.release} · V$version" + if (multipleFormats) " · $format" else ""
        descriptor?.number == null || descriptor.number == "RFC $version" -> format
        else -> "V$version · $format"
    }
}

internal data class ReferenceLibraryGroup(val key: String, val heading: String, val rows: List<ReferenceLibraryDocument>)

internal fun referenceLibraryDocuments(
    catalog: ReferenceCatalog?, stored: List<ReferenceStoredDocument>
): List<ReferenceLibraryDocument> {
    val installed = stored.associateBy { it.identity }
    val documents = stored.mapNotNull { it.descriptor }.associateBy { it.identity } + catalog?.documents.orEmpty()
    val mapped = catalog?.packages.orEmpty().values.flatMap { it.dependencies }.toSet()
    val alternatives = documents.values.groupBy { it.identity.editionId }
        .filterValues { files -> files.map { it.format }.distinct().size > 1 }.keys
    return (documents.keys + installed.keys).map { identity ->
        val local = installed[identity]
        val descriptor = documents[identity]
        val protocols = catalog?.routes.orEmpty().values
            .filter { identity.editionId in it.editionIds }.map { it.protocol }.toSet()
        val multipleFormats = identity.editionId in alternatives
        val recommended = multipleFormats && identity in mapped && descriptor?.downloadAvailable == true
        ReferenceLibraryDocument(identity, descriptor, local, protocols, recommended, multipleFormats)
    }.sortedWith(compareBy<ReferenceLibraryDocument> { it.descriptor?.number ?: it.title }
        .thenByDescending { it.descriptor?.release }
        .thenComparator { left, right -> compareReferenceVersions(right.version, left.version) }
        .thenByDescending { it.recommended }
        .thenBy { it.format }
        .thenByDescending { it.identity.indexRevision })
}

internal fun referenceLibraryGroups(
    documents: List<ReferenceLibraryDocument>, protocol: String?, query: String
): List<ReferenceLibraryGroup> {
    val text = query.trim()
    return documents.filter { protocol == null || protocol in it.protocols }
        .groupBy { it.descriptor?.specificationId?.let { id -> "spec:$id" } ?: "edition:${it.identity.editionId}" }
        .mapNotNull { (key, rows) ->
            val first = rows.first()
            val source = first.descriptor
            val number = when {
                source?.number == null -> listOf(first.title, first.version).filter { it.isNotBlank() }.joinToString(" ")
                source.publisher == "3GPP" -> "3GPP ${source.number}"
                else -> source.number
            }
            val protocols = rows.flatMap { it.protocols }.distinct().sorted().joinToString(" / ") { it.uppercase() }
            val heading = if (protocols.isBlank()) number else "$protocols · $number"
            val matches = rows.filter { row ->
                listOf(heading, row.title, row.version, row.label, row.format, row.identity.editionId)
                    .any { it.contains(text, ignoreCase = true) }
            }
            if (matches.isEmpty()) null else ReferenceLibraryGroup(key, heading, matches)
        }
}
