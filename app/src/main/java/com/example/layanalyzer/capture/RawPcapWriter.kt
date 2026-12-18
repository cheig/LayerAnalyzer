// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer.capture

import java.io.Closeable
import java.io.OutputStream

class RawPcapWriter(private val output: OutputStream) : Closeable {
    enum class LinkType(val wire: Int) { Raw(101), WiresharkUpperPdu(252) }

    fun writeHeader(linkType: LinkType = LinkType.Raw) {
        writeIntLE(0xa1b2c3d4.toInt())
        writeShortLE(2)
        writeShortLE(4)
        writeIntLE(0)
        writeIntLE(0)
        writeIntLE(65535)
        writeIntLE(linkType.wire)
    }

    fun writePacket(timestampMillis: Long, bytes: ByteArray, length: Int) {
        val seconds = timestampMillis / 1000L
        val micros = (timestampMillis % 1000L) * 1000L
        writeIntLE(seconds.toInt())
        writeIntLE(micros.toInt())
        writeIntLE(length)
        writeIntLE(length)
        output.write(bytes, 0, length)
    }

    fun writePacketMicros(timestampMicros: Long, bytes: ByteArray, length: Int) {
        require(timestampMicros in 0..4_294_967_295_999_999L && length in 1..bytes.size && length <= 65535)
        writeIntLE((timestampMicros / 1_000_000L).toInt())
        writeIntLE((timestampMicros % 1_000_000L).toInt())
        writeIntLE(length)
        writeIntLE(length)
        output.write(bytes, 0, length)
    }

    private fun writeShortLE(value: Int) {
        output.write(value and 0xff)
        output.write((value ushr 8) and 0xff)
    }

    private fun writeIntLE(value: Int) {
        output.write(value and 0xff)
        output.write((value ushr 8) and 0xff)
        output.write((value ushr 16) and 0xff)
        output.write((value ushr 24) and 0xff)
    }

    internal fun flush() = output.flush()

    override fun close() {
        // A full disk can make flush throw. The descriptor must still close,
        // and the original write failure must remain the reported exception.
        output.use { it.flush() }
    }

}
