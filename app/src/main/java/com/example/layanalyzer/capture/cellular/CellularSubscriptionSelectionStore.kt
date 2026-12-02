package com.example.layanalyzer.capture.cellular

import java.util.Collections

internal class CellularSubscriptionPreference(val version: Int, ids: Collection<String>) {
    val ids: Set<String> = Collections.unmodifiableSet(LinkedHashSet(ids))
}

internal interface CellularSubscriptionSelectionPersistence : CellularSelectionPersistence {
    fun readSubscriptions(): CellularSubscriptionPreference?
    fun writeSubscriptions(preference: CellularSubscriptionPreference)
}

internal object CellularSubscriptionPreferenceKeys {
    const val IDS = "selected_subscription_ids"
    const val VERSION = "subscription_selection_version"
}

/** Versioned source choices only; empty is intentional and no request/consent token is persisted. */
internal class CellularSubscriptionSelectionStore(
    private val persistence: CellularSubscriptionSelectionPersistence,
    private val catalog: CellularSubscriptionCatalog = CellularSubscriptionCatalog.bundled
) {
    fun load(): CellularSubscriptionSelection {
        val saved = persistence.readSubscriptions()
        if (saved != null) {
            // An older APK must neither reinterpret nor overwrite a newer preference version.
            if (saved.version != VERSION) return requireNotNull(CellularSubscriptionSelection.fromIds(emptySet(), catalog))
            val known = saved.ids.filter { it in catalog.byId }
            val selection = requireNotNull(CellularSubscriptionSelection.fromIds(known, catalog))
            if (selection.subscriptionIds != saved.ids) save(selection)
            return selection
        }
        val legacy = persistence.read() ?: setOf("lte_rrc_full")
        return CellularSubscriptionSelection.fromLegacyIds(legacy, catalog).also(::save)
    }

    fun save(selection: CellularSubscriptionSelection) {
        requireNotNull(CellularSubscriptionSelection.fromIds(selection.subscriptionIds, catalog))
        persistence.writeSubscriptions(CellularSubscriptionPreference(VERSION, selection.subscriptionIds))
    }

    companion object {
        const val VERSION = 1
    }
}
