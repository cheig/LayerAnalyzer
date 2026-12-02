package com.example.layanalyzer

import android.content.Context
import android.content.SharedPreferences
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/** Uses a test-only preference file. No helper, consent, or capture is started. */
class CellularSubscriptionPreferencesTest {
    private lateinit var preferences: SharedPreferences

    @Before fun prepare() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        preferences = context.getSharedPreferences("cellular_subscription_s02_test", Context.MODE_PRIVATE)
        check(preferences.edit().clear().commit())
    }

    @After fun clear() {
        check(preferences.edit().clear().commit())
    }

    @Test fun everyLegacyCombinationIncludingEmptyIsPersistedAsIndependentSources() {
        val catalog = CellularSubscriptionCatalog.bundled
        for (mask in 0..31) {
            val oldIds = CellularFullItem.entries.filter { it.bit and mask != 0 }.map { it.id }.toSet()
            check(preferences.edit().clear().putStringSet("selected_ids", oldIds).commit())
            val migrated = CellularSubscriptionSelectionStore(SharedPreferencesCellularSelection(preferences)).load()
            check(preferences.edit().commit())
            val expectedCodes = CellularFullItem.entries.filter { it.id in oldIds }.flatMap { it.codes }
            assertEquals(expectedCodes, migrated.subscriptionIds.map { catalog.byId.getValue(it).code })
            assertEquals(oldIds, preferences.getStringSet("selected_ids", null))
            assertEquals(1, preferences.getInt(CellularSubscriptionPreferenceKeys.VERSION, 0))
            val restored = CellularSubscriptionSelectionStore(SharedPreferencesCellularSelection(preferences)).load()
            assertEquals(migrated.subscriptionIds, restored.subscriptionIds)
        }
    }

    @Test fun explicitV4EditsUpdateBothPreferenceVersionsAtomically() {
        val persistence = SharedPreferencesCellularSelection(preferences)
        val oldStore = CellularFullSelectionStore(persistence)
        val newStore = CellularSubscriptionSelectionStore(persistence)
        oldStore.save(setOf(CellularFullItem.Eps, CellularFullItem.Ims))
        check(preferences.edit().commit())
        assertEquals(listOf(2, 3, 4, 5, 6), newStore.load().resolveRequest()!!.numericSourceIds)
        oldStore.save(emptySet())
        check(preferences.edit().commit())
        assertTrue(newStore.load().subscriptionIds.isEmpty())
        assertTrue(oldStore.load().isEmpty())
    }

    @Test fun modernLeafChoicesAndUnavailableSourcesRoundTripWithoutExpandingFamilies() {
        val input = mutableSetOf("lte.nas.esm.plain.dl", "lte.mac.dl_transport_block")
        val selection = requireNotNull(CellularSubscriptionSelection.fromIds(input))
        val store = CellularSubscriptionSelectionStore(SharedPreferencesCellularSelection(preferences))
        store.save(selection)
        input.clear()
        check(preferences.edit().commit())
        val restored = CellularSubscriptionSelectionStore(SharedPreferencesCellularSelection(preferences)).load()
        assertEquals(setOf("lte.nas.esm.plain.dl", "lte.mac.dl_transport_block"), restored.subscriptionIds)
        assertFalse(preferences.contains("selected_ids"))
        assertEquals(listOf(2, 39), restored.resolveRequest()!!.numericSourceIds)
        // A source allowed by the catalog can still be absent from this device's available set.
        assertNull(restored.resolveRequest(availableNumericSourceIds = setOf(2)))
    }

    @Test fun newerPreferenceVersionRemainsIntact() {
        check(preferences.edit().putStringSet("selected_ids", setOf("lte_rrc_full"))
            .putStringSet(CellularSubscriptionPreferenceKeys.IDS, setOf("lte.rrc.ota"))
            .putInt(CellularSubscriptionPreferenceKeys.VERSION, 2).commit())
        assertTrue(CellularSubscriptionSelectionStore(SharedPreferencesCellularSelection(preferences)).load().subscriptionIds.isEmpty())
        assertEquals(2, preferences.getInt(CellularSubscriptionPreferenceKeys.VERSION, 0))
        assertEquals(setOf("lte.rrc.ota"), preferences.getStringSet(CellularSubscriptionPreferenceKeys.IDS, null))
    }
}
