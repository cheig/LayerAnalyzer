package com.example.layanalyzer.viewmodel

import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.runtime.ReferenceCatalog
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.ReferenceMappingPackage
import com.example.layanalyzer.data.reference.runtime.ReferenceProtocolRoute
import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import com.example.layanalyzer.data.reference.storage.ReferenceStoredDocument
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReferenceLibraryDocumentsTest {
    private val txt = document('a', "rfc_txt")
    private val html = document('b', "rfc_html")
    private val r17 = document('c', "3gpp_docx_zip", "17.12.0", 17)
    private val r18 = document('d', "3gpp_docx_zip", "18.8.0", 18)
    private val catalog = ReferenceCatalog(
        1,
        listOf(html to "tcp", r17 to "nas-5gs").associate { (source, protocol) ->
            val editions = if (source == html) listOf(html) else listOf(r17, r18)
            protocol to ReferenceProtocolRoute(protocol, listOf("$protocol."), editions.map { it.identity.editionId }.toSet())
        },
        listOf(txt, r17, html, r18).associateBy { it.identity },
        mapOf("tcp" to mapping("tcp", html), "nas-5gs" to mapping("nas-5gs", r17, r18))
    )
    private val local = ReferenceStoredDocument(html.identity, html, ReferenceOpenMode.Sections, 532829, 90)
    private val documents = referenceLibraryDocuments(catalog, listOf(local))

    @Test
    fun formatsAndReleasesShareHeadingsAndKeepFileIdentity() {
        val groups = referenceLibraryGroups(documents, null, "")
        assertEquals(listOf("TCP · RFC 9293", "NAS-5GS · 3GPP TS 24.501"), groups.map { it.heading })
        val tcp = groups.first().rows
        assertEquals(listOf("HTML", "TXT"), tcp.map { it.label })
        assertEquals(listOf(true, false), tcp.map { it.recommended })
        assertEquals(listOf(local, null), tcp.map { it.installed })
        val nas = groups.last().rows
        assertEquals(listOf("Release 18 · V18.8.0", "Release 17 · V17.12.0"), nas.map { it.label })
        assertFalse(nas.any { it.recommended })
        assertEquals(listOf(html, txt, r18, r17).map { it.identity }, groups.flatMap { it.rows }.map { it.identity })
    }

    @Test
    fun filtersMatchGroupAndIndividualLabelsWithoutEmptyHeadings() {
        fun results(query: String, protocol: String? = null) = referenceLibraryGroups(documents, protocol, query)
            .single().rows.map { it.descriptor }
        assertEquals(listOf(txt), results(" txt ", "tcp"))
        assertEquals(listOf(html, txt), results("rfc 9293"))
        assertEquals(listOf(r18, r17), results("NAS-5GS"))
        assertEquals(listOf(r17), results("Release 17"))
        assertEquals(listOf(r18), results("18.8.0"))
        assertEquals(listOf(r18, r17), results("24.501", "nas-5gs"))
        assertTrue(referenceLibraryGroups(documents, "tcp", "24.501").isEmpty())
    }

    @Test
    fun versionsSortNumericallyAndFormatsAreExplicitWhenAReleaseHasAlternatives() {
        val newer = document('e', "3gpp_docx_zip", "18.10.0", 18)
        val pdf = document('f', "pdf", "18.10.0", 18)
        val files = listOf(r18, pdf, newer).map { local.copy(identity = it.identity, descriptor = it) }
        val rows = referenceLibraryDocuments(null, files)
        assertEquals(listOf("Release 18 · V18.10.0 · DOCX", "Release 18 · V18.10.0 · PDF", "Release 18 · V18.8.0"),
            referenceLibraryGroups(rows, null, "").single().rows.map { it.label })
        assertEquals(pdf, referenceLibraryGroups(rows, null, "pdf").single().rows.single().descriptor)
        assertFalse(rows.any { it.recommended })
    }

    @Test
    fun catalogMetadataTakesPriorityOverLegacyLocalFilesAndUnavailableFormatsAreNotRecommended() {
        val old = html.copy(number = null, specificationId = null, publisher = null)
        val unavailable = html.copy(status = "source_unavailable")
        val current = catalog.copy(documents = catalog.documents + (html.identity to unavailable))
        val rows = referenceLibraryDocuments(current, listOf(local.copy(descriptor = old)))
        val group = referenceLibraryGroups(rows, "tcp", "").single()
        assertEquals("TCP · RFC 9293", group.heading)
        assertEquals(listOf(unavailable, txt), group.rows.map { it.descriptor })
        assertFalse(group.rows.any { it.recommended })
        assertEquals(local.sourceBytes, group.rows.first().installed?.sourceBytes)
    }

    @Test
    fun offlineDescriptorsRoundTripAndLegacyRecordsRetainTheirTitle() {
        assertEquals(r18, ReferenceDocumentArtifact.from(r18.record()))
        val old = ReferenceDocumentArtifact.from(html.record() - setOf("number", "specificationId", "publisher"))
        val rows = referenceLibraryDocuments(null, listOf(local.copy(descriptor = old)))
        val group = referenceLibraryGroups(rows, null, "Transmission").single()
        assertEquals("Transmission Control Protocol (TCP) 9293", group.heading)
        assertEquals("HTML", group.rows.single().label)
    }

    private fun mapping(protocol: String, vararg files: ReferenceDocumentArtifact) =
        ReferenceMappingPackage(protocol, 1, "native", "build", files.first().download, files.map { it.identity }.toSet())

    private fun document(digit: Char, format: String, version: String = "9293", release: Long? = null): ReferenceDocumentArtifact {
        val hash = digit.toString().repeat(64)
        val spec = if (release == null) "ietf-rfc-9293" else "3gpp-ts-24.501"
        val edition = if (release == null) "$spec-en" else "$spec-$version-en"
        return ReferenceDocumentArtifact(
            ReferenceIndexIdentity(edition, hash, 1),
            if (release == null) "Transmission Control Protocol (TCP)" else "NAS",
            version, release, format, "structure_only", "document_available",
            ReferenceResource("https://example.invalid/test", "none", 1, hash, 1, hash), null,
            specificationId = spec, publisher = if (release == null) "RFC Editor / IETF" else "3GPP",
            number = if (release == null) "RFC 9293" else "TS 24.501"
        )
    }
}
