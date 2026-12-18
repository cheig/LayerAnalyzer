package com.example.layanalyzer.data

import java.io.*
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** One little-endian section. Each classic PCAP retains its own interface and resolution. */
internal class SessionPcapng(private val out: OutputStream) {
    private var nextInterface = 0
    private fun words(vararg values: Int) {
        val bytes = ByteBuffer.allocate(4 * values.size).order(ByteOrder.LITTLE_ENDIAN)
        values.forEach { bytes.putInt(it) }
        out.write(bytes.array())
    }

    init { words(0x0a0d0d0a, 28, 0x1a2b3c4d, 1, -1, -1, 28) }

    fun keys(copy: (OutputStream) -> Unit) {
        val buffer = object : ByteArrayOutputStream() {
            override fun write(bytes: ByteArray, offset: Int, length: Int) {
                require(length in 0..(MAX_KEYS - count))
                super.write(bytes, offset, length)
            }
            override fun write(value: Int) {
                require(count < MAX_KEYS)
                super.write(value)
            }
            fun erase() = buf.fill(0)
        }
        try {
            copy(buffer)
            if (buffer.size() == 0) return
            val padding = -buffer.size() and 3
            val length = 20 + buffer.size() + padding
            words(10, length, 0x544c534b, buffer.size())
            buffer.writeTo(out)
            out.write(ByteArray(padding))
            words(length)
        } finally { buffer.erase() }
    }

    fun packets(source: InputStream, length: Long, check: () -> Unit): Long {
        val input = DataInputStream(source.buffered())
        val header = PcapGlobalHeader.parse(ByteArray(24).also(input::readFully))
        require(header.linkType in 0..65535 && length >= 24)
        val nanos = header.nanosecondResolution
        words(1, 32, header.linkType.toInt(), header.snaplen.toInt(), 0x10009, if (nanos) 9 else 6, 0, 32)
        var left = length - 24
        var frames = 0L
        val record = ByteArray(16)
        val buffer = ByteArray(65536)
        while (left > 0) {
            check()
            require(left >= 16)
            input.readFully(record)
            val units = if (nanos) 1000000000L else 1000000L
            val fraction = header.unsignedInt(record, 4)
            require(fraction < units)
            val timestamp = header.unsignedInt(record, 0) * units + fraction
            val size = header.unsignedInt(record, 8)
            val original = header.unsignedInt(record, 12)
            require(size <= minOf(left - 16, original, PcapGlobalHeader.MAX_SNAPLEN) &&
                (header.snaplen == 0L || size <= header.snaplen))
            val padding = -size.toInt() and 3
            val block = 32 + size.toInt() + padding
            words(6, block, nextInterface, (timestamp ushr 32).toInt(), timestamp.toInt(), size.toInt(), original.toInt())
            var remaining = size.toInt()
            while (remaining > 0) {
                val count = minOf(buffer.size, remaining)
                input.readFully(buffer, 0, count)
                out.write(buffer, 0, count)
                remaining -= count
            }
            out.write(ByteArray(padding))
            words(block)
            left -= size + 16
            frames++
        }
        nextInterface++
        return frames
    }

    companion object { const val MAX_KEYS = 8 * 1024 * 1024 }
}
