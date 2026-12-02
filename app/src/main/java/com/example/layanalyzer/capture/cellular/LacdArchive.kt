package com.example.layanalyzer.capture.cellular

import java.io.DataInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.UUID
import java.util.zip.CRC32

internal data class LacdHeader(val uuid: UUID, val segmentIndex: Int, val backend: Int, val clock: RawClock)
internal data class LacdScan(
    val validLength: Long, val recordCount: Long, val firstId: Long?, val lastId: Long?,
    val lastTime: Long, val issue: RawFailure?, val byCode: Map<Int, Long>
)

internal object LacdArchive {
    const val HEADER = 64
    fun header(value: LacdHeader): ByteArray {
        rawRequire(value.segmentIndex in 1..9999 && value.backend in 1..2 &&
            value.clock.wallStartMillis >= 0 && value.clock.boottimeStartNanos >= 0)
        val b = ByteBuffer.allocate(HEADER).order(ByteOrder.LITTLE_ENDIAN)
        b.put(byteArrayOf(76, 65, 67, 68, 82, 65, 87, 0)).putShort(1).put(1).put(1).putInt(HEADER)
        b.order(ByteOrder.BIG_ENDIAN).putLong(value.uuid.mostSignificantBits).putLong(value.uuid.leastSignificantBits)
        b.order(ByteOrder.LITTLE_ENDIAN).putInt(value.segmentIndex).putShort(value.backend.toShort()).putShort(0)
            .putLong(value.clock.wallStartMillis).putLong(value.clock.boottimeStartNanos).putInt(0)
        b.putInt(crc(b.array(), 60))
        return b.array()
    }

    fun record(record: FullLogRecord): ByteArray {
        validateStructure(record)
        val b = ByteBuffer.allocate(36 + record.callbackBytes.size).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(b.capacity()).putShort(32).putShort(record.flags.toShort()).putLong(record.recordId)
            .putLong(record.receivedBoottimeNanos).putShort(record.code.toShort()).putShort(record.source.toShort())
            .putInt(record.callbackBytes.size).put(record.callbackBytes)
        b.putInt(crc(b.array(), b.capacity() - 4))
        return b.array()
    }

    /** Validates only the LACD envelope and callback structure; source membership is session-snapshot-specific. */
    fun validateStructure(record: FullLogRecord) {
        val raw = record.callbackBytes
        rawRequire(raw.size in 4..65535 && record.recordId > 0 && record.receivedBoottimeNanos >= 0 &&
            record.backend in 1..2 && record.source in 0..65535 && record.code in 1..65535 &&
            (record.numericSourceId == null || record.numericSourceId in 1..65535))
        val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val declared = b.short.toInt() and 65535
        rawRequire(b.short.toInt() and 65535 == record.code &&
            record.flags == if (raw.size < 12 || declared != raw.size) 1 else 0)
    }

    fun validateMembership(record: FullLogRecord, allowedCodes: Set<Int>) {
        rawRequire(record.code in allowedCodes)
    }

    /** Compatibility name retained for protocol decoders: validates the raw record structure only. */
    fun validate(record: FullLogRecord) = validateStructure(record)

    fun scan(
        file: File, expected: LacdHeader, codes: Set<Int>, previousId: Long = 0,
        previousTime: Long = expected.clock.boottimeStartNanos,
        sourceIdsByCode: Map<Int, Int> = emptyMap(), startOffset: Long = HEADER.toLong(),
        cancelled: () -> Boolean = { false }, stop: () -> Boolean = { false },
        onRecordOffset: ((FullLogRecord, Long) -> Unit)? = null,
        onRecord: (FullLogRecord) -> Unit = {}
    ): LacdScan = file.inputStream().use { stream ->
        val lengthOnDisk = file.length()
        rawRequire(lengthOnDisk >= HEADER, RawFailure.Truncated)
        rawRequire(startOffset in HEADER.toLong()..lengthOnDisk)
        rawRequire(!cancelled(), RawFailure.Cancelled)
        val head = ByteArray(HEADER); DataInputStream(stream).readFully(head)
        rawRequire(ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).getShort(8).toInt() == 1, RawFailure.UnsupportedVersion)
        rawRequire(head.contentEquals(header(expected)), RawFailure.Binding)
        stream.channel.position(startOffset)
        val input = DataInputStream(stream.buffered(64 * 1024))
        var offset = startOffset
        var count = 0L
        var first: Long? = null
        var last = previousId
        var time = previousTime
        var issue: RawFailure? = null
        val byCode = mutableMapOf<Int, Long>()
        val meta = ByteArray(32)
        val checksum = ByteArray(4)
        val crc = CRC32()
        while (offset < lengthOnDisk) {
            rawRequire(!cancelled(), RawFailure.Cancelled)
            if (stop()) break
            val record = try {
                rawRequire(lengthOnDisk - offset >= 32, RawFailure.Truncated)
                input.readFully(meta)
                val b = ByteBuffer.wrap(meta).order(ByteOrder.LITTLE_ENDIAN)
                val length = b.int
                rawRequire(length in 40..65571 && offset + length <= CellularRawLimits.SEGMENT, RawFailure.Corrupt)
                rawRequire(b.short.toInt() == 32, RawFailure.Corrupt)
                val flags = b.short.toInt() and 65535
                val id = b.long; val received = b.long; val code = b.short.toInt() and 65535
                val source = b.short.toInt() and 65535; val actual = b.int
                rawRequire(actual in 4..65535 && length == actual + 36, RawFailure.Corrupt)
                rawRequire(lengthOnDisk - offset >= length, RawFailure.Truncated)
                val raw = ByteArray(actual); input.readFully(raw)
                input.readFully(checksum)
                crc.reset(); crc.update(meta); crc.update(raw)
                rawRequire(ByteBuffer.wrap(checksum).order(ByteOrder.LITTLE_ENDIAN).int == crc.value.toInt(), RawFailure.Corrupt)
                rawRequire(id > last && received >= time && code in codes, RawFailure.Corrupt)
                val numericSourceId = sourceIdsByCode[code]
                rawRequire(if (sourceIdsByCode.isEmpty()) source == 0 else numericSourceId != null, RawFailure.Corrupt)
                FullLogRecord(id, received, code, flags, expected.backend, source, raw, numericSourceId).also(::validateStructure)
            } catch (error: RawArchiveException) {
                issue = if (error.reason == RawFailure.Truncated) RawFailure.Truncated else RawFailure.Corrupt
                break
            }
            onRecordOffset?.invoke(record, offset)
            onRecord(record)
            if (first == null) first = record.recordId
            last = record.recordId; time = record.receivedBoottimeNanos
            count++; offset += 36 + record.callbackBytes.size
            byCode[record.code] = (byCode[record.code] ?: 0) + 1
        }
        LacdScan(offset, count, first, last.takeIf { count > 0 }, time, issue, byCode)
    }

    fun sha256(file: File, cancelled: () -> Boolean = { false }): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                rawRequire(!cancelled(), RawFailure.Cancelled)
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
    }

    private fun crc(bytes: ByteArray, size: Int) = CRC32().apply { update(bytes, 0, size) }.value.toInt()
}
