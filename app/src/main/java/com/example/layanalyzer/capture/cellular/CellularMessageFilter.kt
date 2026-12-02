package com.example.layanalyzer.capture.cellular

internal data class CellularLiveClassification(
    val rat: String,
    val layer: String,
    val channel: String?,
    val direction: String?,
    val type: CellularMessageType?
) {
    val unknown get() = type == null
    val group get() = type?.group ?: "unknown"
    val messageName get() = type?.name.orEmpty()
    val messageKey get() = type?.key
    val typePath get() = "type/$rat/$layer/${channel ?: "none"}/$group/${messageKey ?: "unknown"}"
    val directionPath get() = "direction/${direction ?: "unknown"}"
}

internal data class CellularMessageFilterNode(val key: String, val label: String, val children: List<CellularMessageFilterNode>)
internal enum class CellularMessageSelectionState { None, Partial, All }

internal class CellularMessageFilter(val keys: Set<String> = emptySet()) {
    private val rules = keys.associate { it.drop(1) to (it.first() == '+') }

    fun matches(message: CellularLiveClassification) = includes(message.typePath) && includes(message.directionPath)

    private fun includes(path: String): Boolean {
        var ancestor = path
        while (true) {
            rules[ancestor]?.let { return it }
            if ('/' !in ancestor) return true
            ancestor = ancestor.substringBeforeLast('/')
        }
    }

    fun state(node: CellularMessageFilterNode): CellularMessageSelectionState {
        val included = includes(node.key)
        val hasException = rules.any { (path, enabled) -> enabled != included && path.startsWith("${node.key}/") }
        return when {
            hasException -> CellularMessageSelectionState.Partial
            included -> CellularMessageSelectionState.All
            else -> CellularMessageSelectionState.None
        }
    }

    fun toggle(node: CellularMessageFilterNode): CellularMessageFilter {
        val enable = state(node) != CellularMessageSelectionState.All
        val retained = keys.filterNotTo(mutableSetOf()) {
            val path = it.drop(1)
            path == node.key || path.startsWith("${node.key}/")
        }
        val inherited = if ('/' in node.key) includes(node.key.substringBeforeLast('/')) else true
        if (enable != inherited) retained += (if (enable) "+" else "-") + node.key
        return CellularMessageFilter(retained)
    }

    companion object {
        const val MAX_DYNAMIC_MESSAGES = 256
        fun selectAll() = CellularMessageFilter()
        fun selectNone() = CellularMessageFilter(setOf("-type"))

        fun tree(messages: Collection<CellularLiveClassification>, query: String = ""): List<CellularMessageFilterNode> {
            val search = query.trim()
            val directions = MutableTree("direction", "Direction")
            listOf("uplink" to "Uplink", "downlink" to "Downlink", "unknown" to "Unknown direction").forEach { (id, name) ->
                directions.child("direction/$id", name)
            }
            val rats = linkedMapOf<String, MutableTree>()
            fun add(c: CellularLiveClassification, includeMessage: Boolean = true) {
                val rat = rats.getOrPut(c.rat) { MutableTree("type/${c.rat}", ratName(c.rat)) }
                val layer = rat.child("${rat.key}/${c.layer}", layerName(c.layer))
                val channel = layer.child("${layer.key}/${c.channel ?: "none"}", c.channel?.uppercase() ?: "No known channel")
                val group = channel.child("${channel.key}/${c.group}", groupName(c.group))
                if (c.type != null && includeMessage) group.child(c.typePath, c.type.name)
            }
            CellularMessageTypes.knownRrcTypes().forEach { (rat, channel, type) ->
                add(CellularLiveClassification(rat, "rrc", channel, null, type))
            }
            CellularMessageTypes.knownNasTypes().forEach { (rat, type) -> add(CellularLiveClassification(rat, "nas", null, null, type)) }
            CellularMessageTypes.knownSipMethods().forEach { add(CellularLiveClassification("ims", "sip", null, null, it)) }
            val seen = mutableSetOf<String>()
            messages.forEach { c ->
                val include = c.type != null && (c.typePath in seen || (seen.size < MAX_DYNAMIC_MESSAGES && seen.add(c.typePath)))
                add(c, include)
            }
            fun matching(node: CellularMessageFilterNode): CellularMessageFilterNode? {
                if (search.isEmpty() || node.label.contains(search, true) || node.key.substringAfterLast('/').contains(search, true)) return node
                val children = node.children.mapNotNull(::matching)
                return node.copy(children = children).takeIf { children.isNotEmpty() }
            }
            return (listOf(directions.freeze()) + rats.values.sortedBy { it.label }.map { it.freeze() }).mapNotNull(::matching)
        }

        fun classify(message: CellularLiveMessage): CellularLiveClassification =
            classify(message.record, message.source, message.entry)

        fun classify(record: FullLogRecord, source: RawSubscriptionSnapshot?, entry: CellularParsedEntry?): CellularLiveClassification {
            val rat = source?.rat ?: "unknown"
            val layer = source?.layer ?: "unknown"
            val channel = entry?.channel?.takeIf { it.length <= 64 && it.all { c -> c.isLetterOrDigit() || c in "._-" } }
            val direction = entry?.direction?.let { if (it == CellularUpperPdu.Direction.Uplink) "uplink" else "downlink" }
                ?: source?.direction?.takeIf { it == "uplink" || it == "downlink" }
            val type = if (entry == null || entry.contentKind == CellularRecordParser.RAW_ONLY) null
                else classifyEntry(record, source, rat, layer, channel, entry)
            return CellularLiveClassification(rat, layer, channel, direction, type)
        }

        private fun classifyEntry(record: FullLogRecord, source: RawSubscriptionSnapshot?, rat: String, layer: String,
                                  channel: String?, entry: CellularParsedEntry): CellularMessageType? {
            val key = entry.messageKey
            if (layer == "rrc" && entry.status != RawRecordStatus.Converted && entry.contentKind !in structuredKinds) return null
            if (layer == "rrc" && entry.status == RawRecordStatus.Converted) {
                CellularMessageTypes.rrc(rat, channel, record, entry)?.let { return it }
                if (key?.endsWith(".mib") == true) return CellularMessageType("mib", "MIB", "broadcast")
                if (key != null && key.substringAfterLast('.').matches(Regex("sib[0-9]+")))
                    return CellularMessageType(key, key.substringAfterLast('.').uppercase(), "broadcast")
                if (channel != null && key == "$rat.rrc.$channel") return null // UMTS adapter's key names the channel only.
            }
            if (layer == "sip") return CellularMessageTypes.sip(record, entry)
            if (key != null) {
                val parts = key.split('.')
                if (parts.size == 4 && parts[1] == "nas") return CellularMessageTypes.dtap(rat, parts[2], parts[3])
                if (parts.size == 3 && parts[1] in setOf("rr", "mm", "cc", "gmm", "sm", "sms", "ss")) {
                    if (key == "gsm.rr.channel_request") return CellularMessageType(key, "Channel Request", "RR.connection")
                    return CellularMessageTypes.dtap(rat, parts[1], parts[2])
                }
                if (key == "nas.container.unknown") return null
                if (key.startsWith("nas.container.")) return CellularMessageType(key,
                    "NAS container: ${key.substringAfterLast('.').uppercase()}", "transport")
            }
            if (layer in setOf("rrc", "nas", "rr") && key == null && entry.contentKind !in structuredKinds) return null
            val definition = source ?: return null
            val id = key ?: "${definition.subscriptionId}.${entry.contentKind}"
            val pduType = entry.fields.firstOrNull { it.name == "pdu_type" }?.value
            val group = when {
                ".rach" in id -> "random_access"
                entry.contentKind == "measurement" && "neighbor" in id -> "neighbor_measurement"
                entry.contentKind == "measurement" && "serving" in id -> "serving_measurement"
                entry.contentKind == "measurement" && entry.fields.any { it.name.startsWith("beam_") } -> "beam_measurement"
                entry.contentKind == "statistics" && "schedule" in id -> "scheduling"
                entry.contentKind in structuredKinds -> entry.contentKind
                pduType == "control" || "control" in id -> "control"
                pduType == "data" || "data_pdu" in id || "transport_block" in id -> "data"
                entry.contentKind == "header_only" -> "header_only"
                entry.contentKind == "protected_pdu" -> "security"
                "paging" in id -> "paging"
                else -> "other"
            }
            val name = key?.let { it.removePrefix("$rat.$layer.").replace('.', ' ').replace('_', ' ').replaceFirstChar(Char::uppercase) }
                ?: definition.name
            return CellularMessageType(id, name, group)
        }

        private val structuredKinds = setOf("configuration", "measurement", "statistics", "state_event")
        private fun ratName(rat: String) = when (rat) {
            "gprs" -> "GPRS/EDGE"
            "evdo" -> "EV-DO"
            "unknown" -> "Unknown RAT"
            else -> rat.uppercase()
        }
        private fun layerName(layer: String) = if (layer == "unknown") "Unknown layer" else layer.uppercase()
        private fun groupName(group: String) = if (group == "unknown") "Unknown / raw records"
            else group.replace('_', ' ').replace(".", " · ").replaceFirstChar(Char::uppercase)
    }

    private class MutableTree(val key: String, val label: String) {
        private val children = linkedMapOf<String, MutableTree>()
        fun child(key: String, label: String) = children.getOrPut(key) { MutableTree(key, label) }
        fun freeze(): CellularMessageFilterNode = CellularMessageFilterNode(key, label, children.values.sortedBy { it.label }.map { it.freeze() })
    }
}

internal class CellularMessageFilterStore(
    private val read: (String) -> Set<String>?,
    private val write: (String, Set<String>) -> Unit
) {
    fun load(): Set<String> = read(KEY).orEmpty().asSequence().filter(::validKey).sorted().take(MAX_RULES).toSet()
    fun save(keys: Set<String>) = write(KEY, keys.asSequence().filter(::validKey).sorted().take(MAX_RULES).toSet())

    private fun validKey(key: String) = key.length <= 256 && key.matches(rulePattern)

    private companion object {
        const val KEY = "cellular_message_filter_v1"
        const val MAX_RULES = 2048
        val rulePattern = Regex("[+-](type|direction)(/[A-Za-z0-9_.-]+)*")
    }
}
