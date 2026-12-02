package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularRawRepository
import java.nio.ByteBuffer
import java.nio.ByteOrder

internal object CellularReadableFixtures {
    data class Sample(val code: Int, val header: ByteArray, val pdu: ByteArray, val dissector: String, val filter: String)

    private val sip = ("INVITE sip:test@example.invalid SIP/2.0\r\n" +
        "Call-ID: synthetic@example.invalid\r\nCSeq: 1 INVITE\r\nContent-Length: 4\r\n\r\nbody").toByteArray()
    private val sipId = "synthetic@example.invalid\u0000".toByteArray()
    private val sipHeader = ByteBuffer.allocate(16 + sipId.size).order(ByteOrder.LITTLE_ENDIAN).apply {
        put(1); position(3); put(sipId.size.toByte()); putShort(sip.size.toShort()); putShort((sip.size + 1).toShort())
        position(16); put(sipId)
    }.array()

    val samples = listOf(
        Sample(0xb0c0, byteArrayOf(), byteArrayOf(0, 0, 0), "lte-rrc.bcch.bch", "lte-rrc.dl_Bandwidth"),
        Sample(0xb821, ByteArray(35).apply { this[0] = 23; this[24] = 1; this[29] = 3 },
            byteArrayOf(0, 0, 0), "nr-rrc.bcch.bch", "nr-rrc"),
        Sample(0x156e, sipHeader, sip, "sip", "sip.Method == \"INVITE\""),
        Sample(0xb0e2, byteArrayOf(1, 15, 0, 0), byteArrayOf(2, 1, 0xd9.toByte()), "nas-eps_plain",
            "nas_eps.nas_msg_esm_type == 0xd9"),
        Sample(0xb80b, byteArrayOf(1, 0, 0, 0, 15, 0, 0), byteArrayOf(0x7e, 0, 0x43), "nas-5gs",
            "nas_5gs.mm.message_type == 0x43")
    )

    fun record(id: Long, sample: Sample): FullLogRecord {
        if (sample.code == 0xb0c0) return LteFullFixtures.record(id, 1, sample.pdu)
        val size = 12 + sample.header.size + sample.pdu.size + if (sample.code == 0x156e) 1 else 0
        val raw = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(size.toShort()); putShort(sample.code.toShort()); putLong(0); put(sample.header); put(sample.pdu)
        }.array()
        return FullLogRecord(id, LteFullFixtures.clock.boottimeStartNanos + id * 1234567, sample.code, 0, 2, 0, raw)
    }

    fun write(repository: CellularRawRepository, id: String, records: List<FullLogRecord>) {
        val codes = CellularFullItem.entries.flatMap { it.codes }
        val capability = FullCapability(codes.map { FullSubscription(it, 1, 1001) })
        val size = records.size.toLong()
        val counters = FullCounters(size, 0, 0, size, size, size, 4096, codes.map { code ->
            val n = records.count { it.code == code }.toLong()
            FullCodeCounters(code, n, 0, 0, 0, 0, n, n, 0, 0)
        })
        val manifest = CellularRawManifest(id, 2, CellularFullItem.entries.toList(), LteFullFixtures.clock)
        repository.create(manifest).use { writer ->
            writer.capability(capability)
            records.forEach(writer::append)
            writer.finish(CellularFullResult(size, 0, capability, counters,
                FullEnd(FullEndReason.UserStop, FullCleanup.Ok, FullCleanup.Ok, FullCleanup.Ok, true, size, size), true, true))
        }
    }
}
