package com.example.layanalyzer.capture.cellular

/** A closed IPC value: no API here accepts modem text, endpoints or transaction IDs. */
internal class SipSummary private constructor(val label: String, private val response: Boolean) {
    fun encode(): ByteArray {
        val line = if (response) "SIP/2.0 $label Summary" else "$label sip:summary.invalid SIP/2.0"
        // Independent observations, not replayable SIP transactions. In particular a response
        // cannot supply a CSeq method or share a Call-ID with a corresponding request.
        val message = "$line\r\nX-LayerAnalyzer-Representation: summary\r\nContent-Length: 0\r\n\r\n"
            .toByteArray(Charsets.US_ASCII)
        return SyntheticUdp.encode(5060, message.size) { put(message) }
    }

    companion object {
        // Stable numeric IDs shared with sip.h; response values are their literal status codes.
        private val methods = listOf("INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK",
            "UPDATE", "SUBSCRIBE", "NOTIFY", "INFO", "MESSAGE", "REFER", "PUBLISH")

        fun fromWire(value: Int): SipSummary = when (value) {
            in 1..methods.size -> SipSummary(methods[value - 1], false)
            in 100..699 -> SipSummary(value.toString(), true)
            else -> throw InvalidIpc()
        }
    }
}
