package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularRawRepository
import java.nio.ByteBuffer
import java.nio.ByteOrder.LITTLE_ENDIAN
import java.util.UUID

/** Small v4 archive with both readable RRC and structured measurements, without a modem. */
internal object CellularStorageFixtures {
    fun save(repository: CellularRawRepository): CellularRawManifest {
        val catalog = CellularSubscriptionCatalog.bundled
        val lte = LteFullFixtures.record(1, channel = 9, pdu = byteArrayOf(0x28, 0, 1))
        val body = ByteBuffer.allocate(72).order(LITTLE_ENDIAN).put(0, 4).put(1, 1).putShort(4, 6300)
            .putShort(6, (2 shl 6).toShort()).putInt(8, (157 shl 23) or 1680).putInt(40, (158 shl 23) or 1680).array()
        val header = ByteBuffer.allocate(12).order(LITTLE_ENDIAN).putShort((12 + body.size).toShort())
            .putShort(0xb180.toShort()).array()
        val records = listOf(lte, FullLogRecord(2, lte.receivedBoottimeNanos + 1000, 0xb180, 0, 2, 1, header + body))
        val request = CellularSubscriptionSelection.fromIds(records.map {
            catalog.byCode.getValue(it.code).single().subscriptionId
        })!!.resolveRequest()!!
        val id = "cell-full-${UUID.randomUUID()}"
        repository.create(cellularRawManifestForV5(id, 2, request, LteFullFixtures.clock)).use { writer ->
            writer.capability(CellularV5Capability(request.subscriptions.map {
                CellularV5Subscription(it.numericSourceId, it.code, 1, 1001)
            }))
            records.forEach { writer.append(CellularV5LogRecord(it.recordId, it.receivedBoottimeNanos,
                it.code, it.flags, it.backend, it.source, catalog.byCode.getValue(it.code).single().numericSourceId,
                it.callbackBytes)) }
        }
        return repository.recover(id)
    }
}
