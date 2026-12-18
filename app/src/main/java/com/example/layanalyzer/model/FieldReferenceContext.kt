package com.example.layanalyzer.model

import com.example.layanalyzer.NativeEngine

/** A selection in one protocol tree, using the same indices as the visible rows. */
class ProtocolFieldOccurrence private constructor(
    val occurrencePath: String,
    internal val lineage: List<ProtocolNode>
) {
    internal fun belongsTo(root: ProtocolNode): Boolean = lineage.first() === root

    internal companion object {
        fun from(root: ProtocolNode, path: String, expectedNode: ProtocolNode? = null): ProtocolFieldOccurrence? {
            val segments = path.split('.')
            if (segments.firstOrNull() != "0") return null
            val lineage = mutableListOf(root)
            for (segment in segments.drop(1)) {
                val index = segment.toIntOrNull() ?: return null
                val child = lineage.last().children.getOrNull(index) ?: return null
                lineage += child
            }
            if (expectedNode != null && lineage.last() !== expectedNode) return null
            return ProtocolFieldOccurrence(path, lineage)
        }
    }
}

internal data class NativeReferenceIdentity(val version: String?, val buildId: String?) {
    companion object {
        fun current() = NativeReferenceIdentity(
            NativeEngine.getVersion().takeUnless { it.isBlank() || it == "Unknown" },
            NativeEngine.getNativeBuildId()
        )
    }
}

internal sealed interface FieldReferenceSource {
    data class Frame(val frame: Long, val analysisRevision: Long, val dissectionGeneration: Long) : FieldReferenceSource
    data class Cellular(
        val recordId: Long,
        val subrecordIndex: Int,
        val windowGeneration: Long,
        val pduIndex: Int,
        val decodeAttempt: Int
    ) : FieldReferenceSource
}

internal data class FieldReferenceContext(
    val fieldAbbreviation: String,
    val fieldName: String?,
    val fieldType: String?,
    val generated: Boolean,
    val protocolFamily: String?,
    val protocolPath: List<String>,
    val semanticParentPath: List<String>,
    val parentIeLabels: List<String>,
    val occurrencePath: String,
    val sourceReference: FieldReferenceSource,
    val nativeIdentity: NativeReferenceIdentity,
    val messageType: String? = null,
    val messageTypeField: String? = null,
    val extendedProtocolDiscriminator: String? = null,
    val iei: String? = null,
    val instance: Int? = null,
    val fieldBlurb: String? = null,
    val referenceEditionId: String? = null,
    val release: Int? = null
) {
    val isGtpUserPlane: Boolean
        get() = protocolFamily == "gtp" && messageTypeField == "gtp.message" && messageType?.let(::referenceOctet) == 255

    companion object {
        fun from(
            occurrence: ProtocolFieldOccurrence,
            source: FieldReferenceSource,
            identity: NativeReferenceIdentity
        ): FieldReferenceContext? {
            val field = occurrence.lineage.last()
            val abbreviation = field.semanticAbbreviation() ?: return null
            val protocolIndex = occurrence.lineage.indexOfLast {
                it.semanticAbbreviation() in setOf("tcp", "nas-5gs", "lte-rrc.UL_DCCH_Message_element",
                    "nr-rrc.UL_DCCH_Message_element") ||
                    (it.fieldType == "FT_PROTOCOL" && it.semanticAbbreviation() != null)
            }
            // An exported UL-DCCH PDU can omit the protocol wrapper. Keep the actual ASN.1 parent path.
            val protocol = when (val root = occurrence.lineage.getOrNull(protocolIndex)?.semanticAbbreviation()) {
                "lte_rrc", "lte-rrc.UL_DCCH_Message_element" -> "lte-rrc"
                "nr-rrc.UL_DCCH_Message_element" -> "nr-rrc"
                else -> root
            }
            val lineage = occurrence.lineage.drop(protocolIndex.coerceAtLeast(0))
            val parents = lineage.dropLast(1)
            val nas = if (protocol == "nas-5gs") NasFieldContext.from(parents) else null
            val condition = when (protocol) {
                "nas-eps" -> epsCondition(parents)
                "s1ap", "ngap" -> {
                    val name = "$protocol.procedureCode"
                    parents.lastOrNull { it.filter in setOf("$protocol.initiatingMessage_element",
                        "$protocol.successfulOutcome_element", "$protocol.unsuccessfulOutcome_element") }
                        ?.wireValue(name, 32)?.takeIf { it in 0..255 }?.let { name to it }
                }
                "gtp", "gtpv2", "pfcp" -> tunnelCondition(protocol, parents, abbreviation)
                // Each member of a compound RTCP packet has its own protocol node.
                "rtcp" -> parents.firstOrNull()?.wireValue("rtcp.pt")?.let { "rtcp.pt" to it }
                "sctp" -> parents.lastOrNull()?.takeIf { it.filter == "sctp.chunk" }
                    ?.wireValue("sctp.chunk_type")?.let { "sctp.chunk_type" to it }
                "http2" -> parents.lastOrNull { it.filter == "http2.stream" }
                    ?.wireValue("http2.type")?.let { "http2.type" to it }
                "tls" -> selectedTlsVersion(parents, occurrence.occurrencePath, protocolIndex)?.let { "tls.selected_version" to it }
                "quic" -> quicCondition(parents)
                else -> null
            }
            return FieldReferenceContext(
                fieldAbbreviation = abbreviation,
                fieldName = field.fieldName,
                fieldType = field.fieldType,
                generated = field.generated,
                protocolFamily = protocol,
                protocolPath = lineage.mapNotNull { it.filter },
                semanticParentPath = parents.mapNotNull { it.semanticAbbreviation() },
                parentIeLabels = nas?.ieLabels.orEmpty(),
                occurrencePath = occurrence.occurrencePath,
                sourceReference = source,
                nativeIdentity = identity,
                messageType = nas?.messageType ?: condition?.second?.hex(),
                messageTypeField = nas?.messageTypeField ?: condition?.first,
                extendedProtocolDiscriminator = nas?.epd,
                iei = nas?.iei
            )
        }
    }
}

private fun ProtocolNode.semanticAbbreviation(): String? = filter?.takeUnless { it.isBlank() || it == "text" }

// Only use one observed value from this scope. A generated or duplicated sibling is ambiguous.
private fun ProtocolNode.wireValue(name: String, width: Int = 8): Int? {
    if (generated) return null
    val node = children.filter { it.filter == name }.singleOrNull() ?: return null
    if (node.generated || node.fieldType != "FT_UINT$width") return null
    return node.filterValue?.let { referenceNumber(it, width) }
}

private fun epsCondition(parents: List<ProtocolNode>): Pair<String, Int>? {
    val names = setOf("nas-eps.nas_msg_emm_type", "nas-eps.nas_msg_esm_type")
    val scope = parents.lastOrNull { node -> node.children.any { it.filter in names } } ?: return null
    val name = scope.children.singleOrNull { it.filter in names }?.filter ?: return null
    return scope.wireValue(name)?.let { name to it }
}

private fun tunnelCondition(protocol: String, parents: List<ProtocolNode>, field: String): Pair<String, Int>? {
    val root = parents.firstOrNull() ?: return null
    val flags = root.wireValue("$protocol.flags") ?: return null
    val name = when (protocol) {
        "gtp" -> "gtp.message"
        "gtpv2" -> "gtpv2.message_type"
        else -> "pfcp.msg_type"
    }
    // The same SEID and TEID abbreviations can occur inside unlabelled IE subtrees.
    if (parents.size != 1 && field != "$protocol.cause") return null
    val type = root.wireValue(name) ?: return null
    val valid = when (protocol) {
        "gtp" -> flags and 0xf0 == 0x30 && type == 255 // GTPv1, PT=1, G-PDU only
        "gtpv2" -> flags shr 5 == 2 && (flags and 8 != 0) == (type !in 1..3) &&
            (field != "gtpv2.teid" || flags and 8 != 0)
        else -> flags shr 5 == 1 && (flags and 1 != 0) == (type >= 50) &&
            (field != "pfcp.seid" || flags and 1 != 0)
    }
    return if (valid) name to type else null
}

// A ClientHello offer and the legacy record version do not establish the selected version.
// For alerts, require an immediately preceding selection inside this very TLS protocol node.
private fun selectedTlsVersion(parents: List<ProtocolNode>, path: String, protocolIndex: Int): Int? {
    val tls = parents.firstOrNull() ?: return null
    val record = parents.getOrNull(1)?.takeIf { it.filter == "tls.record" && !it.generated } ?: return null
    val message = parents.getOrNull(2) ?: return null
    val source = when (message.filter) {
        "tls.handshake" -> record
        "tls.alert_message" -> {
            if (record.wireValue("tls.record.content_type") != 21) return null
            val index = path.split('.').getOrNull(protocolIndex + 1)?.toIntOrNull() ?: return null
            if (tls.children.getOrNull(index) !== record) return null
            tls.children.getOrNull(index - 1)?.takeIf { it.filter == "tls.record" } ?: return null
        }
        else -> return null
    }
    if (tls.generated || message.generated || source.wireValue("tls.record.content_type") != 22) return null
    val hello = source.children.filter { it.filter == "tls.handshake" }.singleOrNull() ?: return null
    if (hello.wireValue("tls.handshake.type") != 2 || hello.wireValue("tls.handshake.version", 16) != 0x0303) return null
    val extension = hello.children.filter { child ->
        child.filter == "tls.handshake.extension" && child.children.any {
            it.filter == "tls.handshake.extensions.supported_version" ||
                (it.filter == "tls.handshake.extension.type" && it.filterValue?.let { value -> referenceNumber(value, 16) } == 43)
        }
    }.singleOrNull() ?: return null
    if (extension.wireValue("tls.handshake.extension.type", 16) != 43 ||
        extension.wireValue("tls.handshake.extension.len", 16) != 2) return null
    return extension.wireValue("tls.handshake.extensions.supported_version", 16)
}

private fun quicCondition(parents: List<ProtocolNode>): Pair<String, Int>? {
    val packet = parents.firstOrNull() ?: return null
    if (packet.generated) return null
    val header = parents.last()
    if (header.filter == "quic.short") {
        if (packet.children.any { it.filter == "quic.version" || it.filter == "quic.header_form" }) return null
        return header.wireValue("quic.header_form")?.let { "quic.header_form" to it }
    }
    if (header !== packet || packet.wireValue("quic.header_form") != 1) return null
    return packet.wireValue("quic.version", 32)?.let { "quic.version" to it }
}

private data class NasFieldContext(
    val messageType: String?,
    val messageTypeField: String?,
    val epd: String?,
    val iei: String?,
    val ieLabels: List<String>
) {
    companion object {
        private val messageFields = mapOf("nas-5gs.mm.message_type" to 0x7e, "nas-5gs.sm.message_type" to 0x2e)
        private val elementIdFields = setOf("nas-5gs.mm.elem_id", "nas-5gs.sm.elem_id", "nas-5gs.common.elem_id")
        private val messageBoundaries = setOf("Plain NAS 5GS Message", "Security protected NAS 5GS message", "Payload container")

        fun from(parents: List<ProtocolNode>): NasFieldContext {
            val scopeIndex = parents.indexOfLast { node ->
                node.filter == "nas-5gs" || node.label in messageBoundaries ||
                    node.children.any { it.filter in messageFields }
            }
            val headers = parents.getOrNull(scopeIndex)?.children.orEmpty()
            val epd = headers.filter { it.filter == "nas-5gs.epd" }.singleOrNull()?.observedOctet()
            val messageField = headers.filter { it.filter in messageFields }.singleOrNull()
                ?.takeIf { epd == null || messageFields[it.filter] == epd }
            val messageType = messageField?.observedOctet()
            val ieAncestors = parents.drop(scopeIndex + 1)
            val elementIds = ieAncestors.asReversed().firstNotNullOfOrNull { ancestor ->
                ancestor.children.filter { it.filter in elementIdFields }.takeIf { it.isNotEmpty() }
            }
            return NasFieldContext(
                messageType = messageType?.hex(),
                messageTypeField = messageField?.filter?.takeIf { messageType != null },
                epd = epd?.hex(),
                iei = elementIds?.singleOrNull()?.observedOctet()?.hex(),
                ieLabels = ieAncestors.filter { it.filter == "text" }.map { it.label }
            )
        }
    }
}

private fun ProtocolNode.observedOctet(): Int? = filterValue?.takeUnless { generated }?.let(::referenceOctet)

internal fun referenceOctet(value: String): Int? = referenceNumber(value, 8)

internal fun referenceNumber(value: String, width: Int): Int? {
    val hex = value.startsWith("0x", ignoreCase = true)
    val digits = if (hex) value.drop(2) else value
    if (digits.startsWith('+') || digits.startsWith('-')) return null
    val number = digits.toLongOrNull(if (hex) 16 else 10) ?: return null
    return number.takeIf { it in 0 until (1L shl width) }?.toInt()
}

private fun Int.hex(): String = "0x${toUInt().toString(16)}"
