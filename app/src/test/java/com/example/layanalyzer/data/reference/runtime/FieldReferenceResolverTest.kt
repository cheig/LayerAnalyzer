package com.example.layanalyzer.data.reference.runtime

import com.example.layanalyzer.data.reference.ReferenceJson
import com.example.layanalyzer.data.reference.arrayValue
import com.example.layanalyzer.data.reference.objectValue
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FieldReferenceResolverTest {
    @Test
    fun tcpExactBindsReviewedConceptToOneInstalledPosition() = runBlocking {
        val fixture = fixture("tcp")
        val expected = fixture.primary("tcp.pilot.tcp.flags.syn").single()
        val result = fixture.resolve(tcp, expected) as FieldReferenceResolution.Exact

        assertEquals(expected, result.reference.location)
        assertEquals(expected.index, result.reference.document.identity)
        assertEquals("tcp", result.reference.concept.protocolFamily)
        assertEquals(ReferenceReadiness.Ready, result.reference.readiness)

        val candidate = fixture.resolve(tcp) as FieldReferenceResolution.Candidates
        assertTrue(candidate.references.all { it.readiness == ReferenceReadiness.BodyMissing })
    }

    @Test
    fun wrongIndexHashAndDuplicatePositionsRemainCandidates() = runBlocking {
        val fixture = fixture("tcp")
        val expected = fixture.primary("tcp.pilot.tcp.flags.syn").single()
        for (proof in listOf(
            listOf(expected.copy(index = expected.index.copy(indexRevision = 2))),
            listOf(expected.copy(index = expected.index.copy(artifactSha256 = "3".repeat(64)))),
            listOf(expected.copy(textSha256 = "2".repeat(64))),
            listOf(expected, expected)
        )) {
            val resolver = FieldReferenceResolver { proof }
            val result = resolver.resolve(tcp, fixture.catalog, fixture.shard) as FieldReferenceResolution.Candidates
            assertTrue(result.references.all { it.readiness == ReferenceReadiness.PositionUnverified })
        }
    }

    @Test
    fun nasSameFieldUsesMessageAndIeiAndPreservesUnknownConditions() = runBlocking {
        val fixture = fixture("nas-5gs")
        val current = fixture.primary("nas_5gs.pilot.pdu_session_id.ul_transport_current")
        val old = fixture.primary("nas_5gs.pilot.pdu_session_id.ul_transport_old")
        val header = fixture.primary("nas_5gs.pilot.pdu_session_id.5gsm_header")
        val pinnedEdition = current.minBy { it.index.editionId }.index.editionId
        val expected = current.single { it.index.editionId == pinnedEdition }
        val previous = old.single { it.index.editionId == pinnedEdition }
        val context = nas.copy(referenceEditionId = pinnedEdition)
        val a = fixture.resolve(context, expected, previous) as FieldReferenceResolution.Exact
        assertEquals(expected, a.reference.location)
        assertEquals(EditionSelectionReason.Pinned, a.edition.reason)

        val b = fixture.resolve(context.copy(iei = "0x59", parentIeLabels = listOf("PDU session identity 2 - Old PDU session ID")),
            expected, previous) as FieldReferenceResolution.Exact
        assertEquals(previous, b.reference.location)

        val unknown = fixture.resolve(context.copy(iei = null, parentIeLabels = emptyList()), expected, previous)
            as FieldReferenceResolution.Candidates
        assertTrue(unknown.references.any { it.location.iei == "0x12" })
        assertTrue(unknown.references.any { it.location.iei == "0x59" })

        val smHeader = context.copy(messageType = "0xc1", messageTypeField = "nas-5gs.sm.message_type",
            extendedProtocolDiscriminator = "0x2e", iei = null, parentIeLabels = emptyList())
        val c = fixture.resolve(smHeader, *header.toTypedArray()) as FieldReferenceResolution.Exact
        assertEquals("nas_5gs.pilot.pdu_session_id.5gsm_header", c.reference.mappingId)
    }

    @Test
    fun editionSelectionUsesExplicitReleaseAndReportsMissingVersion() = runBlocking {
        val fixture = fixture("nas-5gs")
        val result = fixture.resolve(nas.copy(release = 17)) as FieldReferenceResolution.Candidates
        assertEquals(17L, result.edition.document.release)
        assertEquals(EditionSelectionReason.ObservedRelease, result.edition.reason)
        val unknown = fixture.resolve(nas.copy(referenceEditionId = "missing-edition"))
            as FieldReferenceResolution.VersionUnavailable
        assertEquals("missing-edition", unknown.requestedEditionId)
        assertEquals(2, unknown.knownEditionIds.size)
    }

    @Test
    fun libraryPinAppliesToNewSelectionsAndAnExplicitSessionEditionTakesPriority() = runBlocking {
        val fixture = fixture("nas-5gs")
        val r17 = fixture.catalog.documents.values.first { it.release == 17L }.identity.editionId
        val r18 = fixture.catalog.documents.values.first { it.release == 18L }.identity.editionId
        val resolver = FieldReferenceResolver()
        val selected = resolver.resolve(nas.copy(release = 18), fixture.catalog, fixture.shard) { protocol ->
            assertEquals("nas-5gs", protocol)
            r17
        } as FieldReferenceResolution.Candidates
        assertEquals(r17, selected.edition.document.identity.editionId)
        assertEquals(EditionSelectionReason.Pinned, selected.edition.reason)
        val session = resolver.resolve(nas.copy(referenceEditionId = r18), fixture.catalog, fixture.shard) { error("Session already set") }
            as FieldReferenceResolution.Candidates
        assertEquals(r18, session.edition.document.identity.editionId)
        val missing = resolver.resolve(nas, fixture.catalog, fixture.shard) { "old-edition" } as FieldReferenceResolution.VersionUnavailable
        assertEquals("old-edition", missing.requestedEditionId)
    }

    @Test
    fun explicitAliasesKeepIdentityAndAnUnreviewedMappingStaysCandidate() = runBlocking {
        val fixture = fixture("tcp")
        val id = "tcp.pilot.tcp.flags.syn"
        val original = fixture.shard.mappings.single { it["mappingId"] == id }
        val expected = fixture.primary(id).single()
        val alias = "tcp.flags.old_syn"
        val aliased = original + ("selector" to (original["selector"].objectValue() + ("aliases" to listOf(alias))))
        val changed = fixture.copy(shard = fixture.shard.copy(mappings = listOf(aliased)))
        val context = tcp.copy(fieldAbbreviation = alias)
        assertTrue(changed.resolve(context, expected) is FieldReferenceResolution.Exact)
        val candidate = changed.copy(shard = changed.shard.copy(mappings = listOf(aliased + ("status" to "candidate"))))
        assertTrue(candidate.resolve(context, expected) is FieldReferenceResolution.Candidates)
        val pending = aliased["review"].objectValue() + ("protocolReview" to mapOf("status" to "pending"))
        val unreviewed = changed.copy(shard = changed.shard.copy(mappings = listOf(aliased + ("review" to pending))))
        assertTrue(unreviewed.resolve(context, expected) is FieldReferenceResolution.Candidates)
    }

    @Test
    fun mismatchedNativeAndSourceFailureDegradeWhileInstalledProofRemainsUsable() = runBlocking {
        val fixture = fixture("tcp")
        val expected = fixture.primary("tcp.pilot.tcp.flags.syn").single()
        assertTrue(fixture.resolve(tcp.copy(nativeIdentity = identity.copy(buildId = "other")), expected)
            is FieldReferenceResolution.VersionUnavailable)
        val stale = fixture.copy(catalog = fixture.catalog.copy(documents = fixture.catalog.documents.mapValues {
            it.value.copy(status = "source_unavailable")
        }))
        assertTrue(stale.resolve(tcp) is FieldReferenceResolution.VersionUnavailable)
        assertTrue(stale.resolve(tcp, expected) is FieldReferenceResolution.Exact)
    }

    @Test
    fun unmatchedAndGeneratedFieldsKeepDistinctFallbacks() = runBlocking {
        val fixture = fixture("tcp")
        assertTrue(fixture.resolve(tcp.copy(fieldAbbreviation = "tcp.unknown")) is FieldReferenceResolution.SearchRequired)
        assertEquals(FieldReferenceResolution.NoReference(FieldReferenceResolution.NoReference.Reason.ImplementationOnly),
            fixture.resolve(tcp.copy(generated = true)))
        assertEquals(FieldReferenceResolution.NoReference(FieldReferenceResolution.NoReference.Reason.UnsupportedProtocol),
            fixture.resolve(tcp.copy(protocolFamily = "aaa", fieldAbbreviation = "aaa.unknown")))
    }

    @Test
    fun prefersDependencyRfcHtmlOverRfcTxtForSameEdition() = runBlocking {
        val fixture = fixture("tcp")
        val htmlDoc = fixture.catalog.documents.values.single { it.format == "rfc_html" }
        val txtIdentity = htmlDoc.identity.copy(artifactSha256 = "f".repeat(64))
        val txtDoc = htmlDoc.copy(
            identity = txtIdentity,
            format = "rfc_txt",
            download = htmlDoc.download.copy(contentSha256 = txtIdentity.artifactSha256)
        )
        val catalogWithTxt = fixture.catalog.copy(documents = fixture.catalog.documents + (txtIdentity to txtDoc))
        val resolution = FieldReferenceResolver().resolve(
            tcp.copy(fieldAbbreviation = "tcp.unknown"),
            catalogWithTxt,
            fixture.shard
        ) as FieldReferenceResolution.SearchRequired
        assertEquals("rfc_html", resolution.edition.document.format)
        assertEquals(htmlDoc.identity, resolution.edition.document.identity)
    }

    @Test
    fun dnsSelectsTheApplicableSpecificationBeforePinsAndFailsClosed() = runBlocking {
        val fixture = fixture("dns")
        val resolver = FieldReferenceResolver { listOf(it) }
        val header = "ietf-rfc-1035-en"
        val opt = "ietf-rfc-6891-en"
        val base = tcp.copy(protocolFamily = "dns", fieldAbbreviation = "dns.flags.rcode", fieldType = "FT_UINT16",
            semanticParentPath = listOf("dns", "dns.flags"))
        val ext = base.copy(fieldAbbreviation = "dns.resp.ext_rcode", fieldType = "FT_UINT8", semanticParentPath = listOf("dns"))
        val pins = mapOf("dns/ietf-rfc-1035" to header, "dns/ietf-rfc-6891" to opt)
        for ((field, edition) in listOf(base to header, ext to opt)) {
            for (settings in listOf(pins, mapOf("dns" to header), mapOf("dns" to opt), emptyMap())) {
                val result = resolver.resolve(field, fixture.catalog, fixture.shard, settings::get) as FieldReferenceResolution.Exact
                assertEquals(edition, result.reference.document.identity.editionId)
            }
        }
        suspend fun resolveDns(field: FieldReferenceContext) = resolver.resolve(field, fixture.catalog, fixture.shard, pins::get)
        assertTrue(resolveDns(ext.copy(referenceEditionId = header)) is FieldReferenceResolution.VersionUnavailable)
        assertTrue(resolveDns(base.copy(semanticParentPath = listOf("dns"))) is FieldReferenceResolution.Candidates)
        assertTrue(resolveDns(base.copy(protocolFamily = "mdns")) !is FieldReferenceResolution.Exact)
        val other = base.copy(fieldAbbreviation = "dns.count.answers")
        assertEquals(2, (resolveDns(other) as FieldReferenceResolution.ChooseDocument).documents.size)
        assertTrue(resolveDns(other.copy(referenceEditionId = header)) is FieldReferenceResolution.SearchRequired)
        val ambiguous = fixture.shard.copy(mappings = fixture.shard.mappings + fixture.shard.mappings)
        assertTrue(resolver.resolve(ext, fixture.catalog, ambiguous) is FieldReferenceResolution.Candidates)
        val bad = FieldReferenceResolver { listOf(it.copy(textSha256 = "0".repeat(64))) }
        assertTrue(bad.resolve(base, fixture.catalog, fixture.shard) is FieldReferenceResolution.Candidates)
    }

    private val identity = NativeReferenceIdentity("5.0.0", "wireshark-5.0.0-r1:1cdbfdb40b21c414")
    private val tcp = FieldReferenceContext("tcp.flags.syn", "Syn", "FT_BOOLEAN", false, "tcp",
        listOf("tcp", "tcp.flags", "tcp.flags.syn"), listOf("tcp", "tcp.flags"), emptyList(), "0.0.1.4",
        FieldReferenceSource.Frame(1, 1, 1), identity)
    private val nas = FieldReferenceContext("nas-5gs.pdu_session_id", "PDU session identity", "FT_UINT8", false, "nas-5gs",
        listOf("nas-5gs", "text", "text", "nas-5gs.pdu_session_id"), listOf("nas-5gs"),
        listOf("PDU session identity 2 - PDU session ID"), "0.0.0.7.1",
        FieldReferenceSource.Cellular(9, 0, 1, 0, 0), identity, messageType = "0x67",
        messageTypeField = "nas-5gs.mm.message_type", extendedProtocolDiscriminator = "0x7e", iei = "0x12")

    private data class Fixture(val catalog: ReferenceCatalog, val shard: ReferenceMappingShard) {
        fun primary(mappingId: String) = shard.mappings.single { it["mappingId"] == mappingId }["targets"].arrayValue(256)
            .map { it.objectValue() }.filter { it["isPrimary"] == true }
            .map { EditionLocation.from(it["location"].objectValue()) }

        suspend fun resolve(context: FieldReferenceContext, vararg positions: EditionLocation): FieldReferenceResolution =
            FieldReferenceResolver { expected ->
                positions.filter { it.index == expected.index && it.id == expected.id }.takeIf { it.isNotEmpty() }
            }.resolve(context, catalog, shard)
    }

    private fun fixture(protocol: String): Fixture {
        val filename = protocol.replace('-', '_') + ".json"
        val bundle = listOf(File("../tools/protocol_reference/curated_mappings/$filename"),
            File("tools/protocol_reference/curated_mappings/$filename")).first { it.isFile }.readBytes()
        val data = ReferenceJson.decode(bundle).objectValue()
        val locations = data["mappings"].arrayValue(4096).flatMap { mapping ->
            mapping.objectValue()["targets"].arrayValue(256).map { EditionLocation.from(it.objectValue()["location"].objectValue()) }
        }
        val dependencies = locations.map { it.index }.toSet()
        val resource = ReferenceResource("https://example.invalid/fixture.json", "none", 1, "0".repeat(64), 1, "0".repeat(64))
        val documents = locations.associate { location ->
            val release = when {
                "17.12.0" in location.index.editionId -> 17L
                "18.8.0" in location.index.editionId -> 18L
                else -> null
            }
            location.index to ReferenceDocumentArtifact(location.index, "Fixture", release?.toString() ?: "9293", release,
                checkNotNull(location.format), "structure_only", "document_available", resource, resource,
                specificationId = location.index.editionId.removeSuffix("-en").takeIf { release == null })
        }
        val pkg = ReferenceMappingPackage(protocol, data["bundleRevision"] as Long, data["nativeVersion"] as String,
            data["nativeBuildId"] as String, resource, dependencies)
        val route = ReferenceProtocolRoute(protocol, listOf("$protocol."), dependencies.map { it.editionId }.toSet())
        return Fixture(ReferenceCatalog(1, mapOf(protocol to route), documents, mapOf(protocol to pkg)),
            ReferenceMappingShard.from(bundle, pkg))
    }
}
