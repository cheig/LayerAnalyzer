package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.RawRecordStatus.*

internal object CellularImsEvents {
    val adapters = mapOf(
        "qcom_ims_volte_session_setup" to adapter(0x1830, 2, "ims.volte.session_setup"),
        "qcom_ims_registration" to adapter(0x1832, 1, "ims.registration")
    )

    private fun adapter(code: Int, version: Int, key: String) = CellularRecordAdapter { input, emit ->
        emit(parse(input, code, version, key))
    }

    private fun parse(input: CellularParserInput, code: Int, version: Int, key: String): CellularParsedEntry {
        val raw = input.record.callbackBytes
        val observed = input.version(12, 1) ?: return input.controlFailure(TruncatedBySource)
        if (observed != version.toLong() || input.record.code != code) return input.controlFailure(UnsupportedVersion)
        val body = EventBody(raw, version)
        val setup = code == 0x1830
        return try {
            if (setup) {
                body.text("dialed_string")
                body.number("call_direction_raw", 1)
            } else {
                body.number("registration_type_raw", 1)
            }
            val callId = body.text("call_id")
            if (setup) {
                body.number("call_type_raw", 4)
                body.text("origin_uri")
                body.text("destination_uri")
            } else {
                body.text("request_uri")
                body.text("to")
            }
            body.number("result_code", 2)
            if (setup) {
                body.number("setup_delay_raw", 4)
                body.number("trailer_raw", 1)
            }
            if (body.pos != raw.size) return input.controlFailure(MalformedRecord)
            val refs = callId?.let { input.context.imsObservation(it, sip = false) }.orEmpty()
            val length = raw.size - 12
            CellularParsedEntry(CellularByteRange(12, length, length), "state_event", Converted,
                messageKey = key, fields = body.fields, relatedRecordIds = refs)
        } catch (_: ShortEvent) {
            input.controlFailure(TruncatedBySource)
        }
    }

    private class ShortEvent : RuntimeException()

    private class EventBody(private val raw: ByteArray, version: Int) {
        var pos = 13
            private set
        val fields = mutableListOf(CellularField("layout_version", version))

        private fun read(width: Int): Long {
            if (width > raw.size - pos) throw ShortEvent()
            return raw.controlLe(pos, width).also { pos += width }
        }

        fun number(name: String, width: Int) {
            val value = read(width)
            fields += CellularField(name, if (width == 4) value else value.toInt())
        }

        fun text(name: String): String? {
            val length = read(1).toInt()
            if (length > raw.size - pos) throw ShortEvent()
            val end = pos + length
            fields += CellularField("${name}_length", length, "bytes")
            val text = try {
                raw.decodeToString(pos, end, throwOnInvalidSequence = true).trim('\u0000')
            } catch (_: java.nio.charset.CharacterCodingException) {
                null
            }
            fields += if (text == null) CellularField("${name}_hex", raw.controlHex(pos, length)) else CellularField(name, text)
            pos = end
            return text
        }
    }
}
