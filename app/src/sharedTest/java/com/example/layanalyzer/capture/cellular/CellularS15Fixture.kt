package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.*
import com.example.layanalyzer.capture.cellular.RawRecordStatus.*
import java.nio.ByteBuffer
import java.nio.ByteOrder.LITTLE_ENDIAN

/** Synthetic DIAG transcript v1. Expectations are fixed independently of the parser. */
internal object CellularS15Fixture {
    const val VERSION = 1
    val clock = LteFullFixtures.clock

    data class Sample(
        val id: Int, val code: Int, val body: ByteArray, val field: CellularField? = null,
        val pdu: ByteArray? = null, val dissector: String? = null, val key: String? = null,
        val status: RawRecordStatus = Converted, val radio: Int = 0,
        val direction: CellularUpperPdu.Direction? = null, val channel: String? = null,
        val nativeFilter: String? = null
    ) {
        fun record(recordId: Long, malformed: Boolean = false): FullLogRecord {
            val raw = ByteBuffer.allocate(12 + body.size).order(LITTLE_ENDIAN)
                .putShort((12 + body.size - if (malformed) 1 else 0).toShort()).putShort(code.toShort())
                .putLong(0).put(body).array()
            return FullLogRecord(recordId, clock.boottimeStartNanos + recordId * 1_000_000, code,
                if (malformed) 1 else 0, 1, radio, raw, id)
        }
    }

    private fun b(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }
    private fun h(s: String) = s.replace(" ", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun bytes(size: Int, vararg set: Pair<Int, Int>) = ByteArray(size).also { raw ->
        set.forEach { (offset, value) -> raw[offset] = value.toByte() }
    }
    private fun f(name: String, value: Any, unit: String? = null) = CellularField(name, value, unit)
    private fun row(id: Int, code: Int, body: String, name: String, value: Any) = Sample(id, code, h(body), f(name, value))
    private fun raw(id: Int, code: Int) = Sample(id, code, h("0401dead"), status = NoParser)
    private fun nas(id: Int, code: Int, message: String, type: String?, direction: CellularUpperPdu.Direction,
                    key: String?, filter: String? = null, security: String? = null): Sample {
        val pdu = h(message)
        val header = if (code in 0xb800..0xb81f) h("010000000f0000") else h("010f0000")
        return Sample(id, code, header + pdu, security?.let { f("security_representation", it) },
            pdu, type, key, direction = direction, nativeFilter = filter)
    }
    private fun sub(id: Int, version: Int, data: ByteArray) = b(id, version, data.size + 4, (data.size + 4) shr 8) + data
    private fun packet(vararg subpackets: ByteArray) = b(1, subpackets.size, 0, 0) + subpackets.reduce { a, b -> a + b }
    private fun access(id: Int, code: Int, subId: Int, v: Int, data: ByteArray, field: CellularField, radio: Int = 0) =
        Sample(id, code, packet(sub(subId, v, data)), field, radio = radio)

    val samples: List<Sample> by lazy { control() + accessLayer() + measurements() + cdmaIms() }

    private fun control(): List<Sample> = buildList {
        val mib = LteFullFixtures.record(channel = 1, pdu = h("000000")).callbackBytes.copyOfRange(12, 39)
        add(Sample(1, 0xb0c0, mib, f("layout_version", 30), h("000000"), "lte-rrc.bcch.bch", direction = Downlink,
            nativeFilter = "lte-rrc.dl_Bandwidth == 0"))
        add(nas(2, 0xb0e2, "0201d9", "nas-eps_plain", Downlink, "lte.nas.esm.d9", "nas_eps.nas_msg_esm_type == 0xd9"))
        add(nas(3, 0xb0e3, "0201d9", "nas-eps_plain", Uplink, "lte.nas.esm.d9"))
        add(nas(4, 0xb0ec, "076011", "nas-eps_plain", Downlink, "lte.nas.emm.60"))
        add(nas(5, 0xb0ed, "076011", "nas-eps_plain", Uplink, "lte.nas.emm.60"))
        val sip = CellularReadableFixtures.samples.single { it.code == 0x156e }
        add(Sample(6, sip.code, sip.header + sip.pdu + b(0), f("call_id", "synthetic@example.invalid"),
            sip.pdu, sip.dissector, nativeFilter = sip.filter))
        add(Sample(7, 0xb821, bytes(35, 0 to 28, 24 to 1, 29 to 3) + h("000000"), f("layout_version", 28),
            h("000000"), "nr-rrc.bcch.bch", "nr.rrc.mib", direction = Downlink, nativeFilter = "nr-rrc"))
        add(nas(8, 0xb800, "2e0501d3", "nas-5gs", Downlink, "nr.nas.sm.d3"))
        add(nas(9, 0xb801, "2e0501d3", "nas-5gs", Uplink, "nr.nas.sm.d3"))
        add(nas(10, 0xb80a, "7e0043", "nas-5gs", Downlink, "nr.nas.mm.43"))
        add(nas(11, 0xb80b, "7e0043", "nas-5gs", Uplink, "nr.nas.mm.43", "nas_5gs.mm.message_type == 0x43"))
        add(Sample(12, 0x512f, h("002d02062d"), pdu = h("062d"), dissector = "gsm_a_dtap", key = "gsm.rr.2d", direction = Uplink))
        add(Sample(13, 0x5b2f, h("0084fe02062d"), pdu = h("062d"), dissector = "gsm_a_dtap",
            direction = Downlink, channel = "sacch", key = "gsm.rr.2d", radio = 7))
        val pacch = h("4094" + "2b".repeat(21))
        add(Sample(14, 0x5226, h("832517") + pacch, pdu = pacch, dissector = "gsm_rlcmac_dl", direction = Downlink, channel = "pacch"))
        add(Sample(15, 0x5230, h("01ff03000a4624"), pdu = h("0a4624"), dissector = "gsm_a_dtap", direction = Downlink, key = "gprs.sm.46"))
        listOf(0x51fd, 0x51fe, 0x51ff, 0x5bfd, 0x5bfe, 0x5bff).forEachIndexed { i, code -> add(raw(16 + i, code)) }
        add(Sample(22, 0x412f, h("00010600000000000000"), pdu = h("000000000000"), dissector = "rrc.ul.ccch", direction = Uplink))
        add(raw(23, 0x412b))
        add(Sample(24, 0x713a, h("00020000000518"), pdu = h("0518"), dissector = "gsm_a_dtap", direction = Downlink,
            nativeFilter = "gsm_a.dtap.msg_mm_type == 0x18"))
        add(Sample(25, 0x7b3a, h("0101020000000904"), pdu = h("0904"), dissector = "gsm_a_dtap", direction = Uplink, key = "umts.sms.04"))
        add(Sample(26, 0x4135, h("020302000900ab80040100100012"), f("declared_bit_length", 9, "bits"), h("ab80"),
            direction = Downlink, status = TruncatedBySource))
        add(Sample(27, 0x413c, h("010302000800ff"), pdu = h("ff"), direction = Uplink))
        add(Sample(28, 0x4145, h("030200ab80"), pdu = h("ab80"), direction = Uplink))
        add(Sample(29, 0x4146, h("030200ab80"), pdu = h("ab80"), direction = Downlink))
        add(raw(30, 0x4168)); add(raw(31, 0x4169))
        add(row(32, 0x7130, "030201", "gmm_update_status", 1))
        add(row(33, 0x7131, "130201", "mm_state", 19))
        add(row(34, 0x7135, "010213006211225500eeddccbb", "lac", 0x2211))
        add(row(35, 0x4125, "04", "rrc_state", 4))
        add(row(36, 0x4127, "04000000050000000600000007abcd0835123132333435363412000098000000", "psc", 0x123))
    }

    private val rlcConfig = h("0101000001020101010302020132001400")
    private val rlcBytes = h("824255")
    private fun rlc(dl: Boolean, payload: ByteArray = rlcBytes, declared: Int = payload.size): ByteArray {
        val size = if (dl) 16 else 20
        val header = bytes(size, 0 to 2, 1 to 1, 2 to 10, size - 2 to 1)
        return sub(if (dl) 0x41 else 0x46, 3, header + b(0x12, 0, declared, 0, payload.size, 0, 0) + payload)
    }
    private fun stats(header: Int, stride: Int, offset: Int) = bytes(header + stride, 0 to 1, header + offset to 7)
    private fun secured(size: Int) = ByteArray(32) + b(3, 2, 1, 0) +
        bytes(size, 0 to 2, 1 to 0x40, 2 to 8, 4 to 3, 6 to 0x12, 8 to 1, 12 to 0x11) + h("050607")

    private fun accessLayer(): List<Sample> = buildList {
        add(access(37, 0xb061, 5, 2, h("0708040000000000000000011100003344"), f("c_rnti", 0x4433)))
        val msg3 = h("3132333435363738393a")
        add(Sample(38, 0xb062, packet(sub(6, 2, h("010001070300000010000134120500000000000e0003") + msg3)),
            f("temporary_c_rnti", 0x1234), msg3, direction = Uplink))
        add(Sample(39, 0xb063, packet(sub(7, 2, h("02230100030000080001000002211f340100050000030001000003010203"))),
            f("sfn", 18), h("211f"), direction = Downlink, status = MissingContext))
        add(Sample(40, 0xb064, packet(sub(8, 1, h("010400120005000100000000011f"))), pdu = h("1f"), direction = Uplink))
        add(access(41, 0xb081, 0x40, 1, rlcConfig, f("active_bearer_count", 1), 7))
        add(access(42, 0xb091, 0x45, 1, rlcConfig + ByteArray(5), f("sn_length", 10, "bits"), 7))
        for ((id, code) in listOf(43 to 0xb082, 44 to 0xb092)) {
            val dl = id == 43
            val body = if (dl) packet(rlc(true), rlc(true, h("8020"), 8)) else packet(rlc(false))
            add(Sample(id, code, body, f("sequence_number", 0x242), rlcBytes,
                "layeranalyzer-rlc-lte-am-srb", radio = 7, direction = if (dl) Downlink else Uplink))
        }
        add(access(45, 0xb087, 0x42, 3, stats(9, 262, 6), f("data_pdu_count", 7L)))
        add(access(46, 0xb097, 0x47, 1, stats(5, 126, 6), f("data_pdu_count", 7L)))
        add(access(47, 0xb0a0, 0xc0, 2, bytes(11, 0 to 1), f("active_bearer_count", 0)))
        add(access(48, 0xb0b0, 0xc1, 2, bytes(11, 0 to 1), f("active_bearer_count", 0)))
        add(raw(49, 0xb0a1))
        add(access(50, 0xb0b1, 0xc2, 1, h("02010c0100030003001200aabb00"), f("sequence_number_raw", 0xaa)))
        add(access(51, 0xb0a2, 0xc2, 1, h("02010c01030003001200aabb"), f("first_missing_sequence_raw", 0xbbaa)))
        add(access(52, 0xb0b2, 0xc2, 1, h("02010c01030003001200aabb"), f("first_missing_sequence_raw", 0xbbaa)))
        for ((id, code) in listOf(53 to 0xb0a3, 54 to 0xb0b3)) {
            add(Sample(id, code, packet(sub(0xc3, 24, secured(13))), f("security_representation", "cipher_data_log"), h("050607")))
        }
        add(access(55, 0xb0a4, 0xc4, 2, stats(13, 167, 11), f("data_pdu_count", 7L)))
        add(access(56, 0xb0b4, 0xc5, 1, stats(5, 111, 11), f("data_pdu_count", 7L)))
        add(access(57, 0xb0a5, 0xc6, 1, secured(20), f("mac_i_raw", 17L)))
        add(access(58, 0xb0b5, 0xc7, 1, secured(16), f("mac_i_raw", 17L)))
    }

    private fun measurements(): List<Sample> = buildList {
        add(Sample(59, 0xb0c1, h("012a00341255010232"), f("bandwidth", 50, "PRB")))
        add(Sample(60, 0xb0c2, h("022a00341256123232") + ByteArray(16), f("pci", 42)))
        add(raw(61, 0xb0cd))
        add(Sample(62, 0xb17f, bytes(36, 0 to 4, 1 to 1, 4 to 0x9c, 5 to 0x18, 8 to 0x44, 9 to 6), f("rsrp", -79.75, "dBm")))
        val neighbors = ByteBuffer.allocate(72).order(LITTLE_ENDIAN).put(0, 4).put(1, 1).putShort(4, 6300)
            .putShort(6, (2 shl 6).toShort()).putInt(8, (157 shl 23) or 1680).putInt(40, (158 shl 23) or 1680).array()
        add(Sample(63, 0xb180, neighbors, f("rsrp", -75.0, "dBm")))
        val response = ByteBuffer.allocate(140).order(LITTLE_ENDIAN).put(0, 0x19).put(1, 36).putShort(2, 140)
            .putShort(8, 1).putShort(12, 301).putInt(44, 1680).array()
        add(Sample(64, 0xb193, h("01010000") + response, f("rsrp", -75.0, "dBm")))
        add(Sample(65, 0xb197, bytes(32, 0 to 1, 1 to 6, 4 to 0x9c, 5 to 0x18, 6 to 0x55, 7 to 0xcb, 30 to 2), f("dl_bandwidth", 1.4, "MHz")))
        listOf(0xb167, 0xb168, 0xb169, 0xb16a).forEachIndexed { i, code -> add(raw(66 + i, code)) }
        add(row(70, 0xb822, "030000002a007856040002004055", "sfn", 341))
        add(Sample(71, 0xb823, bytes(38, 0 to 4, 4 to 9, 5 to 3, 36 to 78), f("pci", 777)))
        add(raw(72, 0xb825)); add(raw(73, 0xb826))
        add(Sample(74, 0xb97f, bytes(60, 2 to 3, 8 to 1, 20 to 0xf0, 21 to 0x9c, 22 to 9,
            25 to 0xff, 26 to 0x51, 27 to 1, 32 to 0x40, 33 to 0x50), f("serving_rsrp_rx0", -95.5, "dBm")))
        add(Sample(75, 0xb881, bytes(112, 2 to 2, 15 to 1, 64 to 7), f("new_tx_tb_count", 7L, "count")))
        add(Sample(76, 0xb883, bytes(116, 0 to 11, 2 to 2, 15 to 1, 16 to 5, 17 to 0x31, 18 to 0x58,
            19 to 0x82, 20 to 2, 24 to 0x8b, 25 to 5, 32 to 1, 33 to 1, 58 to 0x95, 59 to 0x41,
            68 to 2, 89 to 0x27, 108 to 0x5a, 109 to 1, 112 to 2), f("sfn", 600)))
        add(Sample(77, 0xb888, bytes(100, 0 to 2, 2 to 2, 15 to 1, 28 to 51, 32 to 170), f("slots_elapsed", 170L, "slots")))
        add(Sample(78, 0xb889, bytes(24, 0 to 1, 2 to 2, 14 to 3, 15 to 7, 16 to 0xbe, 17 to 0x14, 18 to 6,
            19 to 2, 23 to 12) + h("010203040506"), f("c_rnti", 0x14be), h("010203040506")))
        add(raw(79, 0xb88a))
        add(Sample(80, 0xb84d, bytes(284, 0 to 4, 4 to 2, 5 to 23, 70 to 7, 85 to 2, 102 to 31), f("retx_pdu_count", 31L, "count")))
        add(Sample(81, 0xb861, ByteBuffer.allocate(40).order(LITTLE_ENDIAN).put(0, 1).put(4, 2)
            .putInt(8, 9 or (2 shl 6) or (1 shl 9) or (2 shl 11) or (521 shl 13) or (3 shl 23))
            .put(12, 7).putInt(17, 0x67452381).array(), f("first_missing_count", 0x81234567L)))
        add(nas(82, 0xb0e0, "3712345678020201d9", "nas-eps", Downlink, "lte.nas.esm.d9", security = "integrity_only"))
        add(nas(83, 0xb0e1, "27000000000307620109", null, Uplink, null, security = "ciphered"))
        add(nas(84, 0xb0ea, "171234567803076011", "nas-eps", Downlink, "lte.nas.emm.60", security = "integrity_only"))
        add(nas(85, 0xb0eb, "171234567803076011", "nas-eps", Uplink, "lte.nas.emm.60", security = "integrity_only"))
        add(nas(86, 0xb808, "7e0112345678047e0043", "nas-5gs", Downlink, "nr.nas.mm.43", security = "integrity_only"))
        add(nas(87, 0xb809, "7e0400000000037e0043", null, Uplink, null, security = "ciphered"))
        add(nas(88, 0xb814, "7e00670100042e0501d3", "nas-5gs", Uplink, "nr.nas.mm.67"))
        add(row(89, 0xb80c, "01000000030500130062021300620456000778563412ff123456", "tac", 0x123456))
    }

    private fun cdmaIms(): List<Sample> = buildList {
        fun text(value: String) = b(value.length) + value.encodeToByteArray()
        add(Sample(90, 0x1830, b(2) + text("123\u0000") + b(2) + text("call@example.test\u0000") +
            h("77aa00ff") + text("sip:a@example.test") + text("sip:b@example.test") + h("f701ffffffff09"), f("result_code", 503)))
        add(raw(91, 0x1831))
        add(Sample(92, 0x1832, h("01fe") + text("call@example.test") + text("sip:reg.example.test") + text("sip:a@example.test") + h("c800"), f("result_code", 200)))
        add(raw(93, 0x17f2))
        add(Sample(94, 0x1007, b(34, 1) + ByteArray(32), f("captured_message_bits", 264, "bits"), b(1) + ByteArray(32),
            direction = Downlink, channel = "pch", key = "cdma.paging.1"))
        add(Sample(95, 0x107c, h("01341282019a11000000000f01") + ByteArray(27), f("channel_number", 0x1234), ByteArray(27),
            direction = Downlink, channel = "control", key = "evdo.control.15.1"))
        add(row(96, 0x106e, "07ab2f2074ffffffff050000000b000000cd012143652506", "outcome", 15))
        add(row(97, 0x1071, "e7", "reason", 231))
        add(Sample(98, 0x1277, h("3d0402912584ca91a2b3c4d5e6620002040102030405064f5f"), f("rlp_flow", 13), h("91a2b3c4d5e6")))
        add(Sample(99, 0x118a, bytes(123, 61 to 56, 121 to 86, 122 to 197), f("rssi", -86, "dBm")))
        add(Sample(100, 0x12a1, h("02040401024153010301042365" + "1200efbe341205379209ae3b1d459f8f58fa17" +
            "010018001900024911031212" + "030028002900036593debdad7856"), f("slot_count", 0x5341, "slots")))
        listOf(0x12b6, 0x1004, 0x1005, 0x1006, 0x1008).forEachIndexed { i, code -> add(raw(101 + i, code)) }
    }

    val continuity: List<Sample> get() {
        val configured = samples.single { it.id == 43 }.copy(body = packet(rlc(true)), dissector = null, status = MissingContext)
        return listOf(configured.copy(radio = 8), configured.copy(radio = 0),
            access(41, 0xb081, 0x40, 1, h("0401010200000000"), f("released_count", 1), 7), configured,
            samples.single { it.id == 7 }.let {
                it.copy(body = it.body.copyOf().apply { this[34] = 2 }, dissector = null, key = null,
                    status = FragmentIncomplete, nativeFilter = null)
            })
    }
}
