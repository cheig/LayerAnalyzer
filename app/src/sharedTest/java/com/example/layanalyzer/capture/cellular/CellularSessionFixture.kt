package com.example.layanalyzer.capture.cellular

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

internal class CellularTestWire {
    private var seq = 0
    fun frame(kind: Int, body: ByteArray = byteArrayOf()): ByteArray =
        ByteBuffer.allocate(18 + body.size).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(0x5049434c).put(3).put(kind.toByte()).putInt(123).putInt(seq++)
            .putInt(body.size).put(body).array()

    fun ready() = frame(1)
    fun cap(profile: Int = 1, lte: Int = 1001, ims: Int = 0) = frame(2,
        ByteBuffer.allocate(9).order(ByteOrder.LITTLE_ENDIAN).put(profile.toByte()).putInt(lte).putInt(ims).array())
    fun rrc(pdu: ByteArray = byteArrayOf(1, 2, 3, 4)) = frame(3, ByteBuffer.allocate(8 + pdu.size).order(ByteOrder.LITTLE_ENDIAN)
        .putLong(1234567).put(pdu).array())
    fun counts(received: Long = 0, rejected: Long = 0, excluded: Long = 0, ims: Long = 0,
               dropped: Long = 0, failed: Long = 0, cancelled: Long = 0, emitted: Long = 0, imsReceived: Long = ims) = frame(5,
        ByteBuffer.allocate(152).order(ByteOrder.LITTLE_ENDIAN).also {
            listOf(received, rejected, excluded, ims, dropped, failed, cancelled, emitted, imsReceived,
                rejected, 0L, 0L, 0L, 0L, ims, 0L, 0L, 0L, 0L).forEach(it::putLong)
        }.array())
    fun sip(value: Int) = frame(4, ByteBuffer.allocate(10).order(ByteOrder.LITTLE_ENDIAN)
        .putLong(1234567).putShort(value.toShort()).array())
    fun error(reason: Int) = frame(6, byteArrayOf(reason.toByte()))
    fun end(reason: Int = 0, clean: Boolean = true) = frame(7, byteArrayOf(reason.toByte(), if (clean) 1 else 0))
}

internal class FakeCellularTransport : CellularTransport {
    private val output = ByteArrayOutputStream()
    private var offset = 0
    override var alive = true
    var code = 0
    var closeOk = true
    var starts = 0
    var stops = 0
    var closes = 0
    var onStart: (CellularProfile) -> Unit = {}
    var onStop: (Boolean) -> Unit = {}
    fun emit(bytes: ByteArray) { output.write(bytes) }
    override fun available() = output.size() - offset
    override fun read(bytes: ByteArray, length: Int): Int {
        output.toByteArray().copyInto(bytes, 0, offset, offset + length)
        offset += length
        return length
    }
    override fun start(profile: CellularProfile) { starts++; onStart(profile) }
    override fun stop(ready: Boolean) { stops++; onStop(ready) }
    override fun exitCode() = code
    override fun close(): Boolean { closes++; return closeOk }
}
