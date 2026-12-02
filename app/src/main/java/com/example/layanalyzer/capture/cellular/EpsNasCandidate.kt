package com.example.layanalyzer.capture.cellular

/** Read-only VendorDci catalog for the CELL-08 target ROM. No entry is a selectable
 * CellularItem: a supported log code or an acceptance build is not a product sign-off.
 * The two EMM UL messages share a subscription but require separate evidence.
 */
internal enum class EpsNasCandidate(
    val id: String, val slot: Int, val message: String, private vararg val bytes: Byte
) {
    EsmRequest("eps_esm_dl_information_request", 0, "ESM information request", 2, 1, 0xd9.toByte()),
    EsmResponse("eps_esm_ul_information_response", 1, "ESM information response", 2, 1, 0xda.toByte()),
    AuthReject("eps_emm_dl_authentication_reject", 2, "Authentication reject", 7, 0x54),
    TauComplete("eps_emm_ul_tau_complete", 3, "TAU complete", 7, 0x4a),
    GutiComplete("eps_emm_ul_guti_reallocation_complete", 3, "GUTI reallocation complete", 7, 0x51);

    val uplink get() = slot == 1 || slot == 3

    // For offline verification only. No unchecked input can reach the frame builder.
    fun verificationFrame(): ByteArray = SyntheticUdp.encode(4729, 16 + bytes.size) {
        val start = position()
        put(2).put(4).put(0x12).put(0).putShort(if (uplink) 0x4000 else 0)
        position(start + 16) // subtype 0: LTE NAS plain
        put(bytes)
    }

    companion object {
        fun classify(slot: Int, pdu: ByteArray): EpsNasCandidate? =
            entries.singleOrNull { it.slot == slot && it.bytes.contentEquals(pdu) }
    }
}
