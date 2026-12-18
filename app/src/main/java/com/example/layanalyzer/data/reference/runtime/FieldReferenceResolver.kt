package com.example.layanalyzer.data.reference.runtime

import com.example.layanalyzer.data.reference.arrayValue
import com.example.layanalyzer.data.reference.keysExactly
import com.example.layanalyzer.data.reference.objectValue
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.referenceOctet
import com.example.layanalyzer.model.referenceNumber
import kotlinx.coroutines.CancellationException
import java.io.IOException

internal class FieldReferenceResolver(
    private val installedIndex: ReferenceInstalledIndex = ReferenceInstalledIndex { null }
) {
    suspend fun resolve(
        field: FieldReferenceContext, repository: ReferenceCatalogRepository, preferredEdition: (String) -> String? = { null }
    ): FieldReferenceResolution {
        val catalog = repository.catalog()
            ?: return FieldReferenceResolution.NoReference(FieldReferenceResolution.NoReference.Reason.CatalogUnavailable)
        val route = route(field, catalog)
            ?: return FieldReferenceResolution.NoReference(FieldReferenceResolution.NoReference.Reason.UnsupportedProtocol)
        return resolve(field, catalog, repository.mapping(catalog, route.protocol), preferredEdition)
    }

    internal suspend fun resolve(
        field: FieldReferenceContext, catalog: ReferenceCatalog, shard: ReferenceMappingShard?,
        preferredEdition: (String) -> String? = { null }
    ): FieldReferenceResolution {
        val route = route(field, catalog)
            ?: return FieldReferenceResolution.NoReference(FieldReferenceResolution.NoReference.Reason.UnsupportedProtocol)
        if (route.protocol == "gtp" && !field.isGtpUserPlane) {
            return FieldReferenceResolution.NoReference(FieldReferenceResolution.NoReference.Reason.UnsupportedProtocol)
        }
        val descriptor = catalog.packages.getValue(route.protocol)
        var selectedId = field.referenceEditionId
        fun unavailable(known: Set<String> = route.editionIds) = FieldReferenceResolution.VersionUnavailable(selectedId, known)
        if (field.generated) return FieldReferenceResolution.NoReference(FieldReferenceResolution.NoReference.Reason.ImplementationOnly)
        if (field.nativeIdentity.version != descriptor.nativeVersion || field.nativeIdentity.buildId != descriptor.nativeBuildId) {
            return unavailable()
        }

        val concepts = shard?.concepts.orEmpty().mapNotNull { parseConcept(it, route.protocol) }.groupBy { it.id }
        val described = shard?.mappings.orEmpty().filter { entry ->
            val selector = entry["selector"] as? Map<*, *>
            selector?.get("fieldAbbreviation") == field.fieldAbbreviation ||
                (selector?.get("aliases") as? List<*>)?.contains(field.fieldAbbreviation) == true
        }
        val parsed = described.mapNotNull { parseMapping(it, field, route.protocol, concepts) }
        val mappings = parsed.filter { it.match == ContextMatch.Match || it.match == ContextMatch.Missing }
        if (mappings.isEmpty() && parsed.any { it.match == ContextMatch.WrongVersion }) return unavailable()
        if (mappings.isNotEmpty() && mappings.all { it.status == "implementation_only" }) {
            return FieldReferenceResolution.NoReference(FieldReferenceResolution.NoReference.Reason.ImplementationOnly)
        }
        val targeted = mappings.filter { it.status in selectableStatuses }
        val known = targeted.flatMap { mapping -> mapping.targets.map { it.location.index.editionId } }.toSet()
        val knownUnavailable = mappings.flatMap { it.unavailableEditions }.toSet()
        val routeDocuments = catalog.documents.values.filter { it.identity.editionId in route.editionIds }
        val eligible = routeDocuments.filter { it.identity.editionId in known ||
            (known.isEmpty() && it.identity.editionId !in knownUnavailable) }
        val specifications = eligible.groupBy { it.specificationId }
        val primarySpecs = targeted.flatMap { it.targets }.filter { it.primary }
            .mapNotNull { catalog.documents[it.location.index]?.specificationId }.distinct()
        val applicableDocuments = when {
            selectedId != null || specifications.size <= 1 -> eligible
            primarySpecs.size == 1 -> specifications[primarySpecs.single()].orEmpty()
            else -> return FieldReferenceResolution.ChooseDocument(specifications.values.map { documents ->
                documents.maxWith(documentOrder)
            })
        }
        if (selectedId == null && applicableDocuments.isNotEmpty()) {
            val first = applicableDocuments.first()
            val key = catalog.preferenceKey(route.protocol, first.identity.editionId)
            // A legacy protocol-wide pin only affects editions of its own specification.
            val saved = preferredEdition(key)
            selectedId = if (key == route.protocol) saved else {
                val pin = saved ?: preferredEdition(route.protocol)
                pin?.takeIf { id -> routeDocuments.any {
                    it.identity.editionId == id && it.specificationId == first.specificationId
                } || (saved != null && id !in route.editionIds) }
            }
        }
        if (selectedId != null && (selectedId !in route.editionIds || selectedId in knownUnavailable && selectedId !in known ||
                known.isNotEmpty() && selectedId !in known)) return unavailable(known.ifEmpty { route.editionIds })
        val documents = applicableDocuments.filter {
            (selectedId == null || it.identity.editionId == selectedId) &&
                (selectedId != null || field.release == null || it.release == field.release.toLong())
        }
        val preferredDocuments = documents.filter { it.identity in descriptor.dependencies }.ifEmpty { documents }
        val preferredDocument = preferredDocuments.maxWithOrNull(documentOrder) ?: return unavailable(known.ifEmpty { route.editionIds })
        val editionId = preferredDocument.identity.editionId
        val reason = when {
            selectedId != null -> EditionSelectionReason.Pinned
            field.release != null -> EditionSelectionReason.ObservedRelease
            else -> EditionSelectionReason.CompatibleDefault
        }
        val selected = ReferenceEditionSelection(preferredDocument, reason)
        val applicable = targeted.filter { mapping -> mapping.targets.any { it.location.index.editionId == editionId } ||
            mapping.status == "ambiguous" && mapping.targets.isEmpty() }
        val candidates = applicable.flatMap { mapping ->
            mapping.targets.filter { it.location.index.editionId == editionId }.mapNotNull { target ->
                val document = catalog.documents[target.location.index] ?: return@mapNotNull null
                if (target.location.index !in descriptor.dependencies) return@mapNotNull null
                ResolvedReference(mapping.concept, mapping.id, mapping.revision, target.relation, target.location, document,
                    readiness(target.location, document))
            }
        }
        if (candidates.isEmpty()) {
            if (documents.all { it.status == "source_unavailable" }) return unavailable()
            val terms = (listOfNotNull(field.fieldName, field.fieldAbbreviation) + mappings.flatMap { it.concept.aliases }).distinct()
            return FieldReferenceResolution.SearchRequired(selected, terms)
        }
        val unique = applicable.singleOrNull()
        val primary = unique?.targets?.filter { it.primary && it.location.index.editionId == editionId }?.singleOrNull()
        if (unique != null && primary != null && parsed.size == described.size && unique.match == ContextMatch.Match &&
            unique.status == "verified" && unique.reviewed(field, descriptor) && primary.isValid(field, unique.selector)) {
            val reference = candidates.singleOrNull { it.location == primary.location && it.readiness == ReferenceReadiness.Ready }
            if (reference != null) return FieldReferenceResolution.Exact(selected.copy(document = reference.document), reference)
        }
        if (candidates.all { it.document.status == "source_unavailable" && it.readiness == ReferenceReadiness.BodyMissing }) {
            return unavailable(known)
        }
        return FieldReferenceResolution.Candidates(selected, candidates)
    }

    private suspend fun readiness(location: EditionLocation, document: ReferenceDocumentArtifact): ReferenceReadiness {
        val entries = try { installedIndex.locations(location) }
        catch (cancellation: CancellationException) { throw cancellation }
        catch (_: IOException) { null }
        return when {
            entries == null -> ReferenceReadiness.BodyMissing
            document.availability != "external_only" && location.format == document.format &&
                entries.singleOrNull() == location -> ReferenceReadiness.Ready
            else -> ReferenceReadiness.PositionUnverified
        }
    }

    internal fun route(field: FieldReferenceContext, catalog: ReferenceCatalog): ReferenceProtocolRoute? =
        catalog.routes[field.protocolFamily] ?: catalog.routes.values.singleOrNull { route ->
            field.fieldAbbreviation == route.protocol || route.fieldPrefixes.any { field.fieldAbbreviation.startsWith(it) }
        }

    private fun parseConcept(record: Map<String, Any?>, protocol: String): NormativeConcept? = runCatching {
        require(record["schemaVersion"] == 1L && record["protocolFamily"] == protocol)
        NormativeConcept(record["conceptId"] as String, protocol, record["canonicalName"] as String,
            record.strings("aliases", 32), record["semanticKind"] as String)
    }.getOrNull()

    private fun parseMapping(
        record: Map<String, Any?>, field: FieldReferenceContext, protocol: String, concepts: Map<String, List<NormativeConcept>>
    ): Mapping? = runCatching {
        require(record["schemaVersion"] == 1L)
        val selector = record["selector"].objectValue()
        require((selector["fieldAbbreviation"] as String).isNotBlank())
        selector.strings("aliases", 32)
        require(selector["protocolFamily"] == protocol)
        val concept = concepts[record["conceptId"]]?.singleOrNull() ?: return null
        val status = record["status"] as String
        require(status in selectableStatuses || status in setOf("implementation_only", "unmapped"))
        Mapping(record["mappingId"] as String, record["mappingRevision"] as Long, status, record["relation"] as String, concept, selector,
            match(field, selector), record["targets"].arrayValue(256).map { value ->
                val target = value.objectValue()
                Target(EditionLocation.from(target["location"].objectValue()), target["relation"] as String, target["isPrimary"] as Boolean)
            }, record["unavailableEditions"].arrayValue(128).map { it.objectValue()["editionId"] as String },
            record["evidence"].objectValue(), record["review"].objectValue())
    }.getOrNull()

    private fun match(field: FieldReferenceContext, selector: Map<String, Any?>): ContextMatch {
        selector.keysExactly("fieldAbbreviation aliases protocolFamily semanticParentPath parentIeLabels messageConditions iei instance bitRange generated nativeVersionRanges")
        val parents = selector.strings("semanticParentPath", 32)
        val labels = selector.strings("parentIeLabels", 16)
        val expectedIei = (selector["iei"] as String?)?.let { checkNotNull(referenceOctet(it)) }
        val actualIei = field.iei?.let(::referenceOctet)
        val instance = (selector["instance"] as Long?)?.also { require(it >= 0) }
        val generated = selector["generated"] as Boolean?
        if (generated != null && generated != field.generated ||
            field.protocolFamily != null && field.protocolFamily != selector["protocolFamily"] ||
            expectedIei != null && actualIei != null && expectedIei != actualIei ||
            instance != null && field.instance != null && instance != field.instance.toLong()) return ContextMatch.Mismatch
        // Header fields can also appear inside options (e.g. IPv4 source routing).
        if (field.protocolFamily in setOf("udp", "ip", "ipv6", "sctp", "tls", "http", "http2", "quic",
                "sip", "rtp", "rtcp", "sdp", "nas-eps", "lte-rrc", "nr-rrc", "s1ap", "ngap", "gtp", "gtpv2", "pfcp") &&
            field.semanticParentPath.size > parents.size) return ContextMatch.Mismatch
        val common = minOf(parents.size, field.semanticParentPath.size)
        if (field.semanticParentPath.take(common) != parents.take(common)) return ContextMatch.Mismatch
        if (labels.isNotEmpty() && field.parentIeLabels.isNotEmpty() &&
            labels.none { label -> field.parentIeLabels.any { it.trim().equals(label.trim(), true) } }) return ContextMatch.Mismatch
        if (expectedIei != null && field.protocolFamily != null && field.protocolFamily != "nas-5gs") return ContextMatch.Mismatch
        val message = matchMessage(field, selector.strings("messageConditions", 32))
        if (message == ContextMatch.Mismatch) return message
        val ranges = selector["nativeVersionRanges"].arrayValue(16).map { it.objectValue() }
        val compatible = ranges.any { range ->
            val version = field.nativeIdentity.version ?: return@any false
            val minimum = range["minVersion"] as String
            val maximum = range["maxVersion"] as String?
            val nativeId = range["nativeBuildId"] as String?
            (nativeId == null || nativeId == field.nativeIdentity.buildId) &&
                (compareVersions(version, minimum) ?: -1) >= 0 && (maximum == null || (compareVersions(version, maximum) ?: 1) <= 0)
        }
        if (ranges.isNotEmpty() && !compatible) return ContextMatch.WrongVersion
        if (field.protocolFamily == null || !compatible || field.semanticParentPath.size < parents.size ||
            (labels.isNotEmpty() && field.parentIeLabels.isEmpty()) || (expectedIei != null && actualIei == null) ||
            (instance != null && field.instance == null) || message == ContextMatch.Missing) return ContextMatch.Missing
        return ContextMatch.Match
    }

    private fun matchMessage(field: FieldReferenceContext, conditions: List<String>): ContextMatch {
        fun parse(name: String, value: String) = referenceNumber(value, when (name) {
            "tls.selected_version" -> 16
            "quic.version" -> 32
            else -> 8
        })
        val parsed = conditions.map { condition ->
            val parts = condition.split("==", limit = 2)
            if (parts.size != 2) return ContextMatch.Missing
            parts[0] to (parse(parts[0], parts[1]) ?: return ContextMatch.Missing)
        }.groupBy({ it.first }, { it.second })
        var missing = false
        for ((name, values) in parsed) {
            val observed = when (name) {
                "nas-5gs.epd" -> field.extendedProtocolDiscriminator
                "tls.selected_version", "http2.type", "quic.version", "quic.header_form",
                "nas-eps.nas_msg_emm_type", "nas-eps.nas_msg_esm_type", "s1ap.procedureCode", "ngap.procedureCode",
                "gtp.message", "gtpv2.message_type", "pfcp.msg_type",
                "rtcp.pt", "sctp.chunk_type", "nas-5gs.mm.message_type", "nas-5gs.sm.message_type" -> {
                    if (field.messageTypeField != null && field.messageTypeField != name) return ContextMatch.Mismatch
                    field.messageType?.takeIf { field.messageTypeField == name }
                }
                else -> null
            }?.let { parse(name, it) }
            if (observed == null) missing = true else if (observed !in values) return ContextMatch.Mismatch
        }
        return if (missing) ContextMatch.Missing else ContextMatch.Match
    }

    private data class Mapping(
        val id: String, val revision: Long, val status: String, val relation: String, val concept: NormativeConcept,
        val selector: Map<String, Any?>, val match: ContextMatch, val targets: List<Target>,
        val unavailableEditions: List<String>, val evidence: Map<String, Any?>, val review: Map<String, Any?>
    ) {
        fun reviewed(field: FieldReferenceContext, pkg: ReferenceMappingPackage): Boolean = runCatching {
            val implementation = review["implementationReview"].objectValue()
            val protocol = review["protocolReview"].objectValue()
            val registration = evidence["wiresharkRegistration"].objectValue()
            val source = evidence["dissectorSource"].objectValue()
            val reviewers = listOf(implementation, protocol).map { it["reviewer"] as String }
            id.isNotBlank() && revision > 0 && relation in normativeRelations &&
                evidence["nativeBuildId"] == pkg.nativeBuildId && evidence["nativeVersion"] == pkg.nativeVersion &&
                implementation["status"] == "completed" && protocol["status"] == "approved" && review["proposedStatus"] == "verified" &&
                reviewers.all { it.isNotBlank() } && reviewers.distinct().size == reviewers.size &&
                registration["fieldAbbreviation"] == selector["fieldAbbreviation"] && field.fieldType != null &&
                field.fieldType == registration["fieldType"] && (source["registrationLine"] as Long) > 0 &&
                HASH.matches(source["fileSha256"] as String) && (evidence["selectionRationale"] as String).isNotBlank()
        }.getOrDefault(false)
    }

    private data class Target(val location: EditionLocation, val relation: String, val primary: Boolean) {
        fun isValid(field: FieldReferenceContext, selector: Map<String, Any?>): Boolean {
            val selectorIei = (selector["iei"] as? String)?.let(::referenceOctet)
            val targetIei = location.iei?.let(::referenceOctet)
            if (selectorIei != null && selectorIei != targetIei || location.iei != null &&
                (field.protocolFamily != "nas-5gs" || targetIei == null || field.iei?.let(::referenceOctet) != targetIei)) return false
            if (!validBitRange(selector["bitRange"] as? String) || !validBitRange(location.bitRange) ||
                !HASH.matches(location.textSha256) || location.normalizationRule.isNullOrBlank() ||
                location.id.isBlank() || location.sectionId.isBlank() || location.sectionTitle.isBlank()) return false
            if (location.kind !in targetKinds || relation !in normativeRelations) return false
            if (relation == "value_table" && location.kind !in setOf("table", "table_row")) return false
            if (location.kind in setOf("table", "table_row") && location.tableId.isNullOrBlank()) return false
            if (location.kind == "table_row" && location.rowKey.isNullOrBlank()) return false
            if (location.kind == "bitfield" && location.bitRange.isNullOrBlank()) return false
            return when (location.format) {
                "rfc_html" -> !location.anchor.isNullOrBlank() && location.pageIndex == null && location.kind != "page"
                "pdf" -> location.kind == "page" && location.pageIndex?.let { it >= 0 } == true
                "rfc_txt" -> location.kind == "section" && location.pageIndex == null && location.anchor == null &&
                    location.tableId == null && location.bitRange == null && selector["bitRange"] == null
                "3gpp_docx_zip" -> location.pageIndex == null && location.kind != "page"
                else -> false
            }
        }
    }

    private enum class ContextMatch { Match, Missing, Mismatch, WrongVersion }

    private companion object {
        val selectableStatuses = setOf("verified", "candidate", "needs_review", "ambiguous")
        val normativeRelations = setOf("definition", "encoding", "value_table", "procedure", "error_handling")
        val targetKinds = setOf("section", "subsection", "table", "table_row", "figure", "bitfield", "paragraph", "anchor", "page")
        val HASH = Regex("[0-9a-f]{64}")
        val bitRangePrefix = Regex("^(?:IE\\s+octet|option\\s+bytes?|octets?|bits?)\\s+\\d+", RegexOption.IGNORE_CASE)
        val reversedRange = Regex("(\\d+)\\.\\.(\\d+)")
        val negativeRange = Regex("-\\d+")
        val documentOrder = compareBy<ReferenceDocumentArtifact> { it.status != "source_unavailable" }
            .thenBy { formatPriority(it.format) }
            .thenComparator { left, right -> compareDocumentVersions(left.version, right.version) }
            .thenBy { it.identity.editionId }.thenBy { it.identity.indexRevision }.thenBy { it.identity.artifactSha256 }

        private fun formatPriority(format: String): Int = when (format) {
            "rfc_html" -> 4
            "3gpp_docx_zip" -> 3
            "rfc_txt" -> 2
            "pdf" -> 1
            else -> 0
        }

        private fun compareDocumentVersions(left: String, right: String): Int {
            val leftParsed = compareVersions(left, left) != null
            val rightParsed = compareVersions(right, right) != null
            if (leftParsed != rightParsed) return leftParsed.compareTo(rightParsed)
            return if (leftParsed) compareVersions(left, right) ?: 0 else left.compareTo(right)
        }

        fun validBitRange(value: String?): Boolean = value == null || value.length <= 64 &&
            bitRangePrefix.containsMatchIn(value.trim()) && !negativeRange.containsMatchIn(value) &&
            reversedRange.findAll(value).all { match ->
                val start = match.groupValues[1].toLongOrNull()
                val end = match.groupValues[2].toLongOrNull()
                start != null && end != null && start <= end
            }

        fun compareVersions(left: String, right: String): Int? {
            fun parts(value: String) = value.split('.').map { it.toIntOrNull()?.takeIf { number -> number >= 0 } }
            val a = parts(left)
            val b = parts(right)
            if (a.size !in 1..4 || b.size !in 1..4 || a.any { it == null } || b.any { it == null }) return null
            for (index in 0..3) {
                val result = (a.getOrNull(index) ?: 0).compareTo(b.getOrNull(index) ?: 0)
                if (result != 0) return result
            }
            return 0
        }
    }
}

private fun Map<String, Any?>.strings(name: String, limit: Int): List<String> = this[name].arrayValue(limit).map { it as String }
