package com.example.layanalyzer.data.reference.storage

import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity

internal enum class ReferenceDocumentPart { Source, Sections }

internal enum class ReferenceRemoval { Removed, AlreadyAbsent, InUse }

internal data class ReferenceStoredDocument(
    val identity: ReferenceIndexIdentity,
    val descriptor: ReferenceDocumentArtifact?,
    val mode: ReferenceOpenMode,
    val sourceBytes: Long,
    val sectionCount: Int
)

internal data class ReferenceStorageUsage(
    val sourceBytes: Long, val sectionBytes: Long, val databaseBytes: Long, val cacheBytes: Long
)

internal data class ReferenceBookmarkPosition(
    val fileKey: String? = null,
    val sectionId: String? = null,
    val sectionTitle: String? = null,
    val anchor: String? = null,
    val pageIndex: Int? = null
)

internal data class ReferenceBookmark(
    val id: Long,
    val identity: ReferenceIndexIdentity,
    val title: String,
    val version: String,
    val position: ReferenceBookmarkPosition
)

internal data class ClauseAnnotation(val note: String = "", val link: String = "", val highlighted: Boolean = false)
