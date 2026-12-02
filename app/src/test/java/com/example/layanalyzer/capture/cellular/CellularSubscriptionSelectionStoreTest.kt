package com.example.layanalyzer.capture.cellular

import org.junit.Assert.*
import org.junit.Test

class CellularSubscriptionSelectionStoreTest {
    private class Memory : CellularSubscriptionSelectionPersistence {
        var legacy: Set<String>? = null
        var preference: CellularSubscriptionPreference? = null
        var writes = 0
        override fun read() = legacy
        override fun write(ids: Set<String>) { legacy = ids.toSet() }
        override fun readSubscriptions() = preference
        override fun writeSubscriptions(preference: CellularSubscriptionPreference) {
            this.preference = preference
            writes++
        }
    }

    @Test fun allLegacyCombinationsIncludingSavedEmptyMigrateOnceToExactlyTheOriginalSources() {
        val allocated = mapOf(
            "lte_rrc_full" to listOf(1), "eps_nas_full" to listOf(2, 3, 4, 5), "ims_sip_full" to listOf(6),
            "nr_rrc_full" to listOf(7), "fivegs_nas_full" to listOf(8, 9, 10, 11))
        val catalog = CellularSubscriptionCatalog.bundled
        for (mask in 0..31) {
            val storage = Memory().apply { legacy = CellularFullItem.entries.filter { it.bit and mask != 0 }.map { it.id }.toSet() }
            val expected = storage.legacy!!.flatMap { allocated.getValue(it) }.sorted()
            val migrated = CellularSubscriptionSelectionStore(storage).load()
            assertEquals(expected, migrated.subscriptionIds.map { catalog.byId.getValue(it).numericSourceId })
            assertEquals(CellularSubscriptionSelectionStore.VERSION, storage.preference!!.version)
            storage.legacy = CellularFullItem.entries.map { it.id }.toSet()
            assertEquals(migrated.subscriptionIds, CellularSubscriptionSelectionStore(storage).load().subscriptionIds)
            assertEquals(1, storage.writes)
        }
    }

    @Test fun absentPreferencesDefaultToLteWhileUnknownLegacyChoicesMigrateToEmpty() {
        val storage = Memory()
        assertEquals(setOf("lte.rrc.ota"), CellularSubscriptionSelectionStore(storage).load().subscriptionIds)
        assertEquals(1, storage.writes)
        val unknown = Memory().apply { legacy = setOf("future_protocol", "ims_sip_call_event") }
        assertTrue(CellularSubscriptionSelectionStore(unknown).load().subscriptionIds.isEmpty())
        assertEquals(1, unknown.writes)
    }

    @Test fun currentSavedEmptyWinsOverNonemptyLegacyAndCatalogAdditions() {
        val storage = Memory().apply {
            legacy = CellularFullItem.entries.map { it.id }.toSet()
            preference = CellularSubscriptionPreference(1, emptySet())
        }
        assertTrue(CellularSubscriptionSelectionStore(storage).load().subscriptionIds.isEmpty())
        assertEquals(0, storage.writes)
    }

    @Test fun modernLeafChoicesStayIndependentAndKnownUnavailableSourcesAreRemembered() {
        val ids = mutableSetOf("lte.nas.esm.plain.dl", "lte.pdcp.data_pdu.dl")
        val storage = Memory().apply { preference = CellularSubscriptionPreference(1, ids) }
        ids.clear()
        val restored = CellularSubscriptionSelectionStore(storage).load()
        assertEquals(setOf("lte.nas.esm.plain.dl", "lte.pdcp.data_pdu.dl"), restored.subscriptionIds)
        assertNull(restored.resolveRequest())
        assertEquals(0, storage.writes)
    }

    @Test fun unknownModernIdsAreRemovedOnceSoLaterCatalogUpdatesCannotSelectThem() {
        val storage = Memory().apply { preference = CellularSubscriptionPreference(1, setOf("lte.rrc.ota", "unknown.source")) }
        val store = CellularSubscriptionSelectionStore(storage)
        assertEquals(setOf("lte.rrc.ota"), store.load().subscriptionIds)
        assertEquals(setOf("lte.rrc.ota"), storage.preference!!.ids)
        store.load()
        assertEquals(1, storage.writes)
    }

    @Test fun aNewerPreferenceVersionIsNotReinterpretedOrOverwritten() {
        val saved = CellularSubscriptionPreference(2, setOf("lte.rrc.ota"))
        val storage = Memory().apply {
            legacy = setOf("lte_rrc_full")
            preference = saved
        }
        assertTrue(CellularSubscriptionSelectionStore(storage).load().subscriptionIds.isEmpty())
        assertSame(saved, storage.preference)
        assertEquals(0, storage.writes)
    }

    @Test fun savingUserChoicesDoesNotPersistAutomaticallyAddedDependencies() {
        val catalog = CellularSubscriptionCatalogTest.dependencyCatalog()
        val storage = Memory()
        val store = CellularSubscriptionSelectionStore(storage, catalog)
        val ids = mutableSetOf("lte.rrc.ota")
        val selected = requireNotNull(CellularSubscriptionSelection.fromIds(ids, catalog))
        val request = selected.resolveRequest()!!
        store.save(selected)
        ids.clear()
        assertEquals(listOf(1, 2, 3), request.numericSourceIds)
        assertEquals(setOf("lte.rrc.ota"), storage.preference!!.ids)
        assertEquals(setOf("lte.rrc.ota"), CellularSubscriptionSelectionStore(storage, catalog).load().subscriptionIds)
    }
}
