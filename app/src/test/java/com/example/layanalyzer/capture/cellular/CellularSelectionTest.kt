package com.example.layanalyzer.capture.cellular

import org.junit.Assert.*
import org.junit.Test

class CellularSelectionTest {
    private val lte = "lte_rrc_dl_broadcast"
    private val ims = "ims_sip_call_event"
    private val available = CellularItem.available(vendorAcceptance = true, imsEnabled = true)

    @Test fun onlyLegalNonemptySelectionsMapToLegacyMasks() {
        for ((ids, mask) in listOf(listOf(lte) to 1, listOf(ims) to 2, listOf(ims, lte) to 3)) {
            val draft = ids.toMutableList()
            val selection = requireNotNull(CellularSelection.resolve(draft, available))
            draft.clear()
            assertEquals(mask, selection.profile.mask)
            assertEquals(ids.toSet(), selection.ids().toSet())
        }
        for (ids in listOf(null, emptyList(), listOf(lte, lte), listOf(lte, "removed"), listOf("3"))) {
            assertNull(CellularSelection.resolve(ids, available))
        }
    }

    @Test fun staleRequestIsRejectedAsAWholeAtServiceBoundary() {
        val intentIds = requireNotNull(CellularSelection.resolve(listOf(lte, ims), available)).ids().asList()
        val lteOnly = CellularItem.available(vendorAcceptance = true, imsEnabled = false)
        assertNull(CellularSelection.resolve(intentIds, lteOnly))
        assertNotNull(CellularSelection.resolve(listOf(lte), lteOnly))
        val disabled = CellularItem.available(vendorAcceptance = false, imsEnabled = true)
        assertTrue(disabled.isEmpty())
        assertNull(CellularSelection.resolve(listOf(lte), disabled))
    }
}
