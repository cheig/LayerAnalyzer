package com.example.layanalyzer.capture.cellular

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID

internal object LteFullFixtures {
    data class Sample(val channel: LteRrcChannel, val pdu: ByteArray, val field: String)
    val clock = RawClock(1_700_000_000_000, 100)
    val samples = listOf(
        Sample(LteRrcChannel.BcchBch, byteArrayOf(0, 0, 0), "lte-rrc.dl_Bandwidth"),
        Sample(LteRrcChannel.BcchDlSch, ByteArray(15).apply { this[0] = 0x40; this[1] = 0x40 }, "lte-rrc.systemInformationBlockType1_element"),
        Sample(LteRrcChannel.Pcch, byteArrayOf(0), "lte-rrc.paging_element"),
        Sample(LteRrcChannel.DlCcch, byteArrayOf(0x40, 0), "lte-rrc.rrcConnectionReject_element"),
        Sample(LteRrcChannel.DlDcch, byteArrayOf(0x28, 0), "lte-rrc.rrcConnectionRelease_element"),
        Sample(LteRrcChannel.UlCcch, byteArrayOf(0x50, 0, 0, 0, 0, 0x06), "lte-rrc.rrcConnectionRequest_element"),
        Sample(LteRrcChannel.UlDcch, byteArrayOf(0x10, 0), "lte-rrc.rrcConnectionReconfigurationComplete_element")
    )

    fun record(id: Long = 1, channel: Int = 7, pdu: ByteArray = byteArrayOf(0), version: Int = 30,
               fragment: Int = 0, declaredLength: Int = pdu.size, time: Long = clock.boottimeStartNanos + id * 1234567): FullLogRecord {
        val bytes = ByteArray(36 + pdu.size)
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        b.putShort(0, bytes.size.toShort()).putShort(2, 0xb0c0.toShort())
        bytes[12] = version.toByte(); bytes[26] = channel.toByte(); bytes[35] = fragment.toByte()
        b.putShort(31, declaredLength.toShort()); pdu.copyInto(bytes, 36)
        return FullLogRecord(id, time, 0xb0c0, 0, 2, 0, bytes)
    }

    fun manifest(clock: RawClock = this.clock) = CellularRawManifest("cell-full-${UUID.randomUUID()}", 2,
        listOf(CellularFullItem.Lte), clock, subscriptionResults = listOf(FullSubscription(0xb0c0, 1, 1001)))

    fun result(n: Long, last: Long = n) = CellularFullResult(n, 0,
        FullCapability(listOf(FullSubscription(0xb0c0, 1, 1001))),
        FullCounters(last, 0, 0, last, last, 1, 72,
            listOf(FullCodeCounters(0xb0c0, last, 0, 0, last - n, 0, n, n, 0, 0))),
        FullEnd(FullEndReason.UserStop, FullCleanup.Ok, FullCleanup.Ok, FullCleanup.Ok, true, last, last), true, true)
}
