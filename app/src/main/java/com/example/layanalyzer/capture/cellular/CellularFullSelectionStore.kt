package com.example.layanalyzer.capture.cellular

import android.content.Context
import android.content.SharedPreferences

internal interface CellularSelectionPersistence {
    fun read(): Set<String>?
    fun write(ids: Set<String>)
}

internal class SharedPreferencesCellularSelection(
    private val preferences: SharedPreferences
) : CellularSubscriptionSelectionPersistence {
    constructor(context: Context) : this(context.applicationContext
        .getSharedPreferences("cellular_full_selection", Context.MODE_PRIVATE))

    override fun read(): Set<String>? = preferences.getStringSet("selected_ids", null)?.toSet()

    override fun write(ids: Set<String>) {
        // While the v4 UI remains in use, an explicit legacy edit also updates the source choices.
        val selection = CellularSubscriptionSelection.fromLegacyIds(ids)
        preferences.edit().putStringSet("selected_ids", ids.toSet())
            .putStringSet(CellularSubscriptionPreferenceKeys.IDS, selection.subscriptionIds.toSet())
            .putInt(CellularSubscriptionPreferenceKeys.VERSION, CellularSubscriptionSelectionStore.VERSION).apply()
    }

    override fun readSubscriptions(): CellularSubscriptionPreference? {
        if (!preferences.contains(CellularSubscriptionPreferenceKeys.IDS) &&
            !preferences.contains(CellularSubscriptionPreferenceKeys.VERSION)) return null
        return CellularSubscriptionPreference(
            preferences.getInt(CellularSubscriptionPreferenceKeys.VERSION, 0),
            preferences.getStringSet(CellularSubscriptionPreferenceKeys.IDS, emptySet())!!.toSet()
        )
    }

    override fun writeSubscriptions(preference: CellularSubscriptionPreference) {
        preferences.edit().putStringSet(CellularSubscriptionPreferenceKeys.IDS, preference.ids.toSet())
            .putInt(CellularSubscriptionPreferenceKeys.VERSION, preference.version).apply()
    }
}

/** Remembers choices only. Empty is a saved choice; neither consent nor a start request is stored. */
internal class CellularFullSelectionStore(private val persistence: CellularSelectionPersistence) {
    fun load(): Set<CellularFullItem> {
        val ids = persistence.read() ?: return setOf(CellularFullItem.Lte)
        return CellularFullItem.entries.filterTo(linkedSetOf()) { it.id in ids }
    }

    fun save(items: Set<CellularFullItem>) {
        persistence.write(items.mapTo(linkedSetOf()) { it.id })
    }
}
