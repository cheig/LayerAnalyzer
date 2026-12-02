package com.example.layanalyzer.capture.cellular

import java.util.Collections

/** IDs cross the UI/service boundary. They describe an allowed message scope, not a DIAG code. */
enum class CellularItem(val id: String, val bit: Int) {
    LteBroadcast("lte_rrc_dl_broadcast", 1),
    ImsCallEvent("ims_sip_call_event", 2);

    companion object {
        // No released firmware yet. Only the existing gated VendorDci acceptance build offers these.
        fun available(vendorAcceptance: Boolean, imsEnabled: Boolean): Set<CellularItem> = buildSet {
            if (vendorAcceptance) {
                add(LteBroadcast)
                if (imsEnabled) add(ImsCallEvent)
            }
        }
    }
}

/** Frozen, non-empty request. Legacy profiles are confined to the IPC and v2 manifest adapters. */
internal class CellularSelection private constructor(val items: Set<CellularItem>, val profile: CellularProfile) {
    fun ids() = items.map { it.id }.toTypedArray()

    companion object {
        fun resolve(ids: Collection<String>?, available: Set<CellularItem>): CellularSelection? {
            if (ids.isNullOrEmpty() || ids.size > available.size) return null
            val items = mutableSetOf<CellularItem>()
            for (id in ids) {
                val item = available.singleOrNull { it.id == id } ?: return null
                if (!items.add(item)) return null
            }
            val mask = items.fold(0) { bits, item -> bits or item.bit }
            val profile = CellularProfile.entries.singleOrNull { it.mask == mask } ?: return null
            return CellularSelection(Collections.unmodifiableSet(items), profile)
        }
    }
}
