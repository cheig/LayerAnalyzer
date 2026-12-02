package com.example.layanalyzer.capture.cellular

import java.util.Collections

private fun <T> fixedList(values: Collection<T>): List<T> = Collections.unmodifiableList(values.toList())
private fun <T> fixedSet(values: Collection<T>): Set<T> = Collections.unmodifiableSet(LinkedHashSet(values))
private fun <K, V> fixedMap(values: Map<K, V>): Map<K, V> = Collections.unmodifiableMap(LinkedHashMap(values))

internal data class CellularSubscriptionLimits(
    val maxSources: Int,
    val maxRecordBytes: Int,
    val maxIpcFrameBytes: Int,
    val queueMaxRecords: Int,
    val queueMaxBytes: Int,
    val captureMaxSeconds: Int
)

internal data class CellularSubscriptionBackend(
    val id: String,
    val processorMask: Int,
    val processorIndex: Int,
    val processorName: String
)

internal enum class CellularSubscriptionRateClass(val id: String) {
    Control("control"), Configuration("configuration"), HighVolume("high_volume")
}

internal data class CellularSubscriptionFamily(val rat: String, val layer: String)
internal data class CellularSubscriptionCode(val backend: String, val code: Int)

/** A compiled source definition. numericSourceId identifies a log source, never a SIM/radio. */
internal class CellularSubscriptionDefinition(
    val subscriptionId: String,
    val numericSourceId: Int,
    val name: String,
    val backend: String,
    val code: Int,
    val equipmentGroup: Int,
    val rat: String,
    val layer: String,
    contentKinds: Collection<String>,
    val direction: String,
    val parserId: String,
    val catalogued: Boolean,
    val sourceResolved: Boolean,
    val requestable: Boolean,
    val parserState: String,
    val evidenceState: String,
    val rateClass: CellularSubscriptionRateClass,
    dependencies: Collection<String>,
    layouts: Collection<String>,
    researchTasks: Collection<String>
) {
    val contentKinds = fixedList(contentKinds)
    val dependencies = fixedList(dependencies)
    val layouts = fixedList(layouts)
    val researchTasks = fixedList(researchTasks)
    val family = CellularSubscriptionFamily(rat, layer)
}

/** Fixed APK catalog; the constructor also supports isolated test catalogs. */
internal class CellularSubscriptionCatalog(
    val version: Long,
    val sha256: String,
    val limits: CellularSubscriptionLimits,
    backends: Collection<CellularSubscriptionBackend>,
    sources: Collection<CellularSubscriptionDefinition>,
    legacySelections: Map<String, Collection<String>>,
    retiredNumericSourceIds: Collection<Int>
) {
    val backends = fixedMap(backends.associateBy { it.id })
    val sources = fixedList(sources.sortedBy { it.numericSourceId })
    val byId = fixedMap(this.sources.associateBy { it.subscriptionId })
    val byNumericId = fixedMap(this.sources.associateBy { it.numericSourceId })
    val byBackendCode = fixedMap(this.sources.associateBy { CellularSubscriptionCode(it.backend, it.code) })
    val byCode = fixedMap(this.sources.groupBy { it.code }.mapValues { fixedList(it.value) })
    val families = fixedMap(this.sources.groupBy { it.family }.mapValues { fixedList(it.value) })
    val legacySelections = fixedMap(legacySelections.toSortedMap().mapValues { (_, ids) ->
        fixedList(ids.sortedBy { byId[it]?.numericSourceId })
    })
    val retiredNumericSourceIds = fixedSet(retiredNumericSourceIds.sorted())
    val requestableSources = fixedList(this.sources.filter { it.requestable })
    val requestableNumericSourceIds = fixedSet(requestableSources.map { it.numericSourceId })

    // Return a fresh byte array so a session cannot alter the compiled digest.
    val sha256Bytes: ByteArray get() = sha256.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    init {
        require(version in 1..0xffffffffL && sha256.matches(Regex("[0-9a-f]{64}")))
        require(limits.maxSources in 1..256 && this.sources.size in 1..limits.maxSources)
        require(this.backends.size == backends.size)
        require(byId.size == sources.size && byNumericId.size == sources.size && byBackendCode.size == sources.size)
        require(this.retiredNumericSourceIds.size == retiredNumericSourceIds.size)
        require(this.retiredNumericSourceIds.all { it in 1..65535 && it !in byNumericId })
        this.sources.forEach { source ->
            require(source.numericSourceId in 1..65535 && source.backend in this.backends)
            require(source.code in 1..65535 && source.equipmentGroup == source.code ushr 12)
            require(source.dependencies.distinct().size == source.dependencies.size && source.dependencies.all { it in byId })
        }
        this.legacySelections.values.forEach { ids -> require(ids.distinct().size == ids.size && ids.all { it in byId }) }
        val visiting = mutableSetOf<String>()
        val complete = mutableSetOf<String>()
        fun visit(id: String) {
            if (id in complete) return
            require(visiting.add(id)) { "Subscription dependency cycle: $id" }
            byId.getValue(id).dependencies.forEach(::visit)
            visiting.remove(id)
            complete.add(id)
        }
        byId.keys.forEach(::visit)
    }

    internal fun availableIds(ids: Collection<Int>): Set<Int>? {
        if (ids.size > limits.maxSources || ids.distinct().size != ids.size ||
            ids.any { it !in requestableNumericSourceIds }) return null
        return fixedSet(ids.sorted())
    }

    companion object {
        val bundled: CellularSubscriptionCatalog by lazy { GeneratedCellularSubscriptions.createCatalog() }
    }
}

internal enum class CellularSubscriptionGroupState { None, Partial, All }

/** User choices only. Dependencies are added to a separate, immutable request snapshot. */
internal class CellularSubscriptionSelection private constructor(
    private val catalog: CellularSubscriptionCatalog,
    ids: Collection<String>
) {
    val subscriptionIds = fixedSet(ids.sortedBy { catalog.byId.getValue(it).numericSourceId })

    fun resolveRequest(
        availableNumericSourceIds: Collection<Int> = catalog.requestableNumericSourceIds
    ): CellularSubscriptionRequest? {
        val available = catalog.availableIds(availableNumericSourceIds) ?: return null
        if (subscriptionIds.isEmpty()) return null
        val required = mutableSetOf<String>()
        fun include(id: String) {
            if (required.add(id)) catalog.byId.getValue(id).dependencies.forEach(::include)
        }
        subscriptionIds.forEach(::include)
        val sources = catalog.sources.filter { it.subscriptionId in required }
        if (sources.any { !it.requestable || it.numericSourceId !in available }) return null
        return CellularSubscriptionRequest(catalog, subscriptionIds, sources, available)
    }

    fun groupState(
        family: CellularSubscriptionFamily,
        availableNumericSourceIds: Collection<Int> = catalog.requestableNumericSourceIds
    ): CellularSubscriptionGroupState {
        val available = catalog.availableIds(availableNumericSourceIds) ?: return CellularSubscriptionGroupState.None
        val leaves = catalog.families[family].orEmpty().filter { it.numericSourceId in available }
        val selected = leaves.count { it.subscriptionId in subscriptionIds }
        return when {
            selected == 0 -> CellularSubscriptionGroupState.None
            selected == leaves.size -> CellularSubscriptionGroupState.All
            else -> CellularSubscriptionGroupState.Partial
        }
    }

    fun withFamily(
        family: CellularSubscriptionFamily,
        selected: Boolean,
        availableNumericSourceIds: Collection<Int> = catalog.requestableNumericSourceIds
    ): CellularSubscriptionSelection? {
        val available = catalog.availableIds(availableNumericSourceIds) ?: return null
        val leaves = catalog.families[family].orEmpty()
        val changed = subscriptionIds.toMutableSet()
        if (selected) changed.addAll(leaves.filter { it.numericSourceId in available }.map { it.subscriptionId })
        else changed.removeAll(leaves.map { it.subscriptionId }.toSet())
        return fromIds(changed, catalog)
    }

    companion object {
        // Known, temporarily unavailable choices remain valid preferences. Request resolution is stricter.
        fun fromIds(
            ids: Collection<String>, catalog: CellularSubscriptionCatalog = CellularSubscriptionCatalog.bundled
        ): CellularSubscriptionSelection? {
            if (ids.size > catalog.limits.maxSources || ids.distinct().size != ids.size || ids.any { it !in catalog.byId }) return null
            return CellularSubscriptionSelection(catalog, ids)
        }

        fun fromLegacyIds(
            ids: Collection<String>, catalog: CellularSubscriptionCatalog = CellularSubscriptionCatalog.bundled
        ): CellularSubscriptionSelection = CellularSubscriptionSelection(catalog,
            ids.flatMap { catalog.legacySelections[it].orEmpty() }.distinct())

        fun selectAll(
            catalog: CellularSubscriptionCatalog = CellularSubscriptionCatalog.bundled,
            availableNumericSourceIds: Collection<Int> = catalog.requestableNumericSourceIds
        ): CellularSubscriptionSelection? {
            val available = catalog.availableIds(availableNumericSourceIds) ?: return null
            return fromIds(catalog.sources.filter { it.numericSourceId in available }.map { it.subscriptionId }, catalog)
        }
    }
}

internal class CellularSubscriptionRequest internal constructor(
    catalog: CellularSubscriptionCatalog,
    selectedIds: Set<String>,
    subscriptions: Collection<CellularSubscriptionDefinition>,
    availableNumericSourceIds: Collection<Int>
) {
    val catalogVersion = catalog.version
    val catalogSha256 = catalog.sha256
    val catalogLimits = catalog.limits
    val catalogBackendCount = catalog.backends.size
    val subscriptions = fixedList(subscriptions)
    val selectedSubscriptions = fixedList(this.subscriptions.filter { it.subscriptionId in selectedIds })
    val dependencySubscriptions = fixedList(this.subscriptions.filter { it.subscriptionId !in selectedIds })
    val numericSourceIds = fixedList(this.subscriptions.map { it.numericSourceId })
    val subscriptionIds = fixedSet(this.subscriptions.map { it.subscriptionId })
    val availableNumericSourceIds = fixedSet(availableNumericSourceIds)
}
