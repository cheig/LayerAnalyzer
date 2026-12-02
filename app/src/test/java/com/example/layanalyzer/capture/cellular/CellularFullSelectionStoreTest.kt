package com.example.layanalyzer.capture.cellular

import org.junit.Assert.*
import org.junit.Test

class CellularFullSelectionStoreTest {
    private class Memory : CellularSelectionPersistence {
        var ids: Set<String>? = null
        override fun read() = ids
        override fun write(ids: Set<String>) { this.ids = ids.toSet() }
    }

    @Test fun remembersEveryCombinationIncludingEmptyAcrossRecreation() {
        val storage = Memory()
        assertEquals(setOf(CellularFullItem.Lte), CellularFullSelectionStore(storage).load())
        for (mask in 0..31) {
            val selected = CellularFullItem.entries.filterTo(linkedSetOf()) { it.bit and mask != 0 }
            CellularFullSelectionStore(storage).save(selected)
            selected.clear()
            val restored = CellularFullSelectionStore(storage).load()
            assertEquals(mask, restored.fold(0) { bits, item -> bits or item.bit })
            val request = CellularFullSelection.resolve(restored.map { it.id })
            if (mask == 0) assertNull(request) else assertEquals(mask, request!!.mask)
        }
    }

    @Test fun ignoresUnknownAndLegacyIdsWithoutAddingNewChoices() {
        val storage = Memory().apply { ids = setOf("nr_rrc_full", "ims_sip_call_event", "future_protocol") }
        assertEquals(setOf(CellularFullItem.Nr), CellularFullSelectionStore(storage).load())
        storage.ids = setOf("future_protocol")
        assertTrue(CellularFullSelectionStore(storage).load().isEmpty())
    }

    @Test fun savedPreferencesDoNotRestoreConsentOrChangeConfirmedScope() {
        val storage = Memory()
        val store = CellularFullSelectionStore(storage)
        store.save(setOf(CellularFullItem.Eps, CellularFullItem.Ims, CellularFullItem.Nr))
        val consent = CellularFullConsent { 1L }
        val token = consent.confirm(store.load().map { it.id }, CellularFullConsent.VERSION)!!
        store.save(setOf(CellularFullItem.Lte))
        assertEquals(14, consent.consume(token)!!.mask)
        assertNull(consent.consume(token))
        assertNull(CellularFullConsent { 1L }.consume(token))
        assertEquals(setOf(CellularFullItem.Lte), CellularFullSelectionStore(storage).load())
    }
}
