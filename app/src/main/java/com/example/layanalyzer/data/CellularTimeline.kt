package com.example.layanalyzer.data

import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.DigestInputStream
import java.security.MessageDigest

/** Packet-only, offline CELL-X08 format. Never dissects, deduplicates or copies secret blocks. */
internal object CellularTimeline {
    const val MIME = "application/x-pcapng"
    const val MAX_INPUT_BYTES = 256L * 1024 * 1024
    const val MAX_FRAMES = 500_000
    private const val MAX_OUTPUT_BYTES = 384L * 1024 * 1024
    private const val MAX_PACKET = 262_144
    private const val MAX_BLOCK = 2 * 1024 * 1024
    private const val MAX_INTERFACES = 128
    private const val SHB = 0x0a0d0d0a
    private const val IDB = 1
    private const val EPB = 6
    private const val BOM = 0x1a2b3c4d
    private const val SIGNATURE = "LayerAnalyzer CELL-X08 timeline v1"
    private val LE = ByteOrder.LITTLE_ENDIAN
    private val BE = ByteOrder.BIG_ENDIAN
    // These link types have no byte-order-dependent host pseudo header. Keep the list explicit.
    private val links = setOf(1, 101, 113, 252, 276)
    private val scale = LongArray(10).apply { this[0] = 1; for (i in 1..9) this[i] = this[i - 1] * 10 }

    enum class Source(val label: String) { MODEM("modem"), PHONE_IP("phone-ip"), NETWORK("network") }
    data class Input(val source: Source, val file: File, val clock: Clock? = null)
    /** Add offset to source time. Bounds and uncertainty are in microseconds. */
    data class Clock(val offsetUs: Long, val uncertaintyUs: Long)
    data class Result(val frameCount: Int, val interfaceCount: Int)

    internal data class ModemFrame(val link: Int, val micros: Long, val bytes: ByteArray, val context: String)

    /** Keep callback order even when multiple encapsulations share a timestamp. */
    internal fun writeModemExport(output: OutputStream, emit: ((ModemFrame) -> Unit) -> Unit) {
        val writer = Writer(output, MAX_INPUT_BYTES)
        val interfaces = mutableMapOf<Int, Int>()
        writer.block(SHB, buffer(16).putInt(BOM).putShort(1).putShort(0).putLong(-1).array())
        emit { frame ->
            val id = interfaces.getOrPut(frame.link) {
                val name = if (frame.link == 252) "Wireshark Upper PDU" else "Synthetic IPv4/UDP/GSMTAP"
                writer.block(IDB, buffer(8).putShort(frame.link.toShort()).putShort(0).putInt(65535).array(),
                    encodeOptions(2 to name.encodeToByteArray(), 9 to byteArrayOf(6)))
                interfaces.size
            }
            val bytes = frame.bytes
            val header = buffer(20).putInt(id).putInt((frame.micros ushr 32).toInt()).putInt(frame.micros.toInt())
                .putInt(bytes.size).putInt(bytes.size).array()
            writer.block(EPB, header, bytes, ByteArray(padded(bytes.size) - bytes.size),
                encodeOptions(1 to frame.context.encodeToByteArray()))
        }
    }

    internal fun validateModemExport(file: File, expectedFrames: Long, link: Int?, snaplen: Int?, check: () -> Unit) {
        Reader(Input(Source.MODEM, file), check, Int.MAX_VALUE).use { reader ->
            valid(reader.classic == (link != null), "Unexpected modem export format.")
            while (reader.next() != null) valid(reader.frame <= expectedFrames, "Unexpected modem frame count.")
            valid(reader.frame.toLong() == expectedFrames && reader.interfaces.isNotEmpty() &&
                (link == null || reader.interfaces.single().let { it.link == link && it.snap == snaplen }),
                "Unexpected modem export interface or frame count.")
        }
    }

    fun merge(inputs: List<Input>, output: File, reference: String? = null, check: () -> Unit = {}): Result {
        val ordered = inputs.sortedBy { it.source.ordinal }
        valid(ordered.size in 2..3 && ordered.map { it.source }.toSet().size == ordered.size &&
            ordered.first().source == Source.MODEM, "Select modem plus phone IP and/or network capture.")
        valid(ordered.map { it.file.canonicalFile }.toSet().size == ordered.size, "Select different source files.")
        var remaining = MAX_INPUT_BYTES
        for (input in ordered) {
            val length = input.file.length()
            valid(length in 1..remaining, "Inputs are empty or exceed the combined 256 MiB limit.")
            remaining -= length
        }
        val aligned = reference != null
        valid(if (reference == null) ordered.all { it.clock == null } else
            reference.matches(Regex("[A-Za-z0-9._-]{1,48}")) && ordered.all { input ->
                input.clock?.let { it.offsetUs in -86_400_000_000L..86_400_000_000L &&
                    it.uncertaintyUs in 0..86_400_000_000L } == true
            }, "Supply a shared clock reference and a valid offset and uncertainty for every source.")
        var frameCount = 0
        var interfaceCount = 0
        val plans = ordered.map { input ->
            valid(!isTimeline(input.file), "A merged timeline is not an original source capture.")
            Reader(input, check).use { reader ->
                var previous: Time? = null
                while (true) {
                    val packet = reader.next() ?: break
                    valid(++frameCount <= MAX_FRAMES, "Too many packets for one timeline.")
                    if (aligned) valid(previous?.let { it <= packet.time } != false,
                        "Corrected timestamps go backwards within a source; merge without clock alignment.")
                    previous = packet.time
                }
                valid(reader.frame > 0, "Each source needs at least one packet.")
                val base = interfaceCount
                interfaceCount += reader.interfaces.size
                valid(interfaceCount <= MAX_INTERFACES, "Too many input interfaces.")
                Plan(input, base, reader.interfaces.toList(), reader.sha256())
            }
        }
        valid(plans.map { it.sha }.toSet().size == plans.size, "Identical files cannot represent different sources.")
        return writeAtomically(output, ordered.map { it.file }, check) { writer ->
            writer.section(if (aligned) "Clock: external reference=$reference; offsets are operator supplied."
                else "Clock: unsynchronized; ordered by source, not cross-source chronology.")
            for (plan in plans) for (iface in plan.interfaces) writer.interfaceBlock(plan, iface, reference)
            val cursors = mutableListOf<Reader>()
            try {
                plans.forEach { cursors += Reader(it.input, check) }
                val pending = cursors.map { it.next() }.toMutableList()
                while (true) {
                    // At most three heads: ties break by source; a source's own frame order never changes.
                    var candidate = -1
                    for (i in pending.indices) {
                        val next = pending[i] ?: continue
                        if (candidate == -1 || (aligned && next.time < pending[candidate]!!.time)) candidate = i
                    }
                    if (candidate == -1) break
                    val packet = pending[candidate]!!
                    val plan = plans[candidate]
                    val index = packet.iface.index
                    valid(plan.interfaces.getOrNull(index) == packet.iface, "Source changed during merge.")
                    writer.packet(plan.base + index, packet, plan.input.source)
                    pending[candidate] = cursors[candidate].next()
                }
                for ((i, reader) in cursors.withIndex()) valid(reader.sha256() == plans[i].sha, "Source changed during merge.")
                Result(frameCount, interfaceCount)
            } finally {
                cursors.forEach { it.close() }
            }
        }
    }

    /** Only used to select the timeline export path; the full file is checked again when exporting. */
    fun isTimeline(file: File): Boolean = try {
        file.inputStream().buffered().use { raw ->
            val input = DataInputStream(raw)
            if (input.readInt() != SHB) return@use false
            val length = Integer.reverseBytes(input.readInt())
            if (length !in 32..4096 || length % 4 != 0) return@use false
            val body = ByteArray(length - 12).also(input::readFully)
            if (Integer.reverseBytes(input.readInt()) != length || body.int(0, LE) != BOM) return@use false
            options(body, 16, LE)[4]?.decodeToString() == SIGNATURE
        }
    } catch (_: IOException) {
        false
    }

    /** Selection comes from the existing display filter, including its reassembly dependencies. */
    fun filter(source: File, output: File, indices: IntArray, expectedFrames: Int, check: () -> Unit = {}) {
        valid(isTimeline(source) && source.length() in 1..MAX_OUTPUT_BYTES, "Not a supported timeline file.")
        valid(expectedFrames in 1..MAX_FRAMES && indices.isNotEmpty() && indices.size <= expectedFrames &&
            indices.first() >= 0 && indices.last() < expectedFrames &&
            (1 until indices.size).all { indices[it - 1] < indices[it] }, "Invalid timeline frame selection.")
        writeAtomically(output, listOf(source), check) { writer ->
            DataInputStream(source.inputStream().buffered()).use { input ->
                val snapshots = mutableListOf<Int>()
                var frame = 0
                var selected = 0
                while (true) {
                    check()
                    val header = input.readBytesExactlyOrEof(8) ?: break
                    val type = header.int(0, LE)
                    val body = readBlock(input, header, LE)
                    when (type) {
                        SHB -> {
                            valid(writer.bytes == 0L && body.size >= 16 && body.int(0, LE) == BOM &&
                                body.short(4, LE) == 1 && body.short(6, LE) == 0 && body.long(8, LE) == -1L,
                                "Unexpected timeline section.")
                            validateOptions(body, 16, setOf(1, 4))
                        }
                        IDB -> {
                            valid(writer.bytes > 0 && frame == 0 && snapshots.size < MAX_INTERFACES &&
                                body.size >= 8 && body.short(0, LE) in links && body.short(2, LE) == 0,
                                "Unexpected timeline interface.")
                            val snap = body.int(4, LE)
                            valid(snap >= 0, "Invalid timeline snaplen.")
                            snapshots += snap
                            validateOptions(body, 8, setOf(2, 3, 9, 13))
                        }
                        EPB -> {
                            valid(body.size >= 20 && body.int(0, LE) in snapshots.indices, "Invalid timeline interface mapping.")
                            val caplen = body.int(12, LE)
                            val snap = snapshots[body.int(0, LE)]
                            valid(caplen in 0..MAX_PACKET && (snap == 0 || caplen <= snap) &&
                                caplen.toUInt() <= body.int(16, LE).toUInt() && 20 + padded(caplen) <= body.size,
                                "Invalid timeline packet lengths.")
                            validateOptions(body, 20 + padded(caplen), setOf(1, 2))
                            if (indices.getOrNull(selected) == frame) {
                                writer.block(type, body)
                                selected++
                            }
                            valid(++frame <= expectedFrames, "Timeline frame count changed.")
                            continue
                        }
                        else -> throw IOException("Unexpected block in a timeline; export refused.")
                    }
                    writer.block(type, body)
                }
                valid(frame == expectedFrames && selected == indices.size, "Timeline frame count changed.")
            }
        }
    }

    private data class Plan(val input: Input, val base: Int, val interfaces: List<Interface>, val sha: String)
    private data class Interface(val index: Int, val section: Int, val localId: Int, val link: Int, val snap: Int,
        val resolution: Int, val timeOffsetSeconds: Long, val fcs: Byte?)
    private data class Time(val sec: Long, val nano: Long) : Comparable<Time> {
        override fun compareTo(other: Time): Int = sec.compareTo(other.sec).takeIf { it != 0 } ?: nano.compareTo(other.nano)
    }
    private data class Packet(val iface: Interface, val sourceFrame: Int, val originalTicks: Long,
        val time: Time, val outputResolution: Int, val captured: ByteArray, val length: Int, val flags: Int?)

    private class Reader(private val source: Input, private val check: () -> Unit, private val maxFrames: Int = MAX_FRAMES) : AutoCloseable {
        private val digest = MessageDigest.getInstance("SHA-256")
        private val input = DataInputStream(DigestInputStream(source.file.inputStream().buffered(), digest))
        private var order = LE
        private var section = 0
        private var firstInSection = 0
        val classic: Boolean
        private var consumed = 0L
        val interfaces = mutableListOf<Interface>()
        var frame = 0
            private set

        init {
            try {
                val header = input.readBytesExactlyOrEof(8) ?: throw IOException("Empty capture.")
                consumed = 8
                classic = header.int(0, BE) != SHB
                if (!classic) readSection(header) else {
                    val resolution = when (header.int(0, BE)) {
                        0xa1b2c3d4.toInt(), 0xd4c3b2a1.toInt() -> 6
                        0xa1b23c4d.toInt(), 0x4d3cb2a1 -> 9
                        else -> throw IOException("Expected uncompressed classic PCAP or PCAPNG.")
                    }
                    order = if (header[0] == 0xa1.toByte()) BE else LE
                    valid(header.short(4, order) == 2 && header.short(6, order) == 4, "Unsupported classic PCAP version.")
                    val rest = ByteArray(16).also(input::readFully)
                    consumed += 16
                    interfaceAdded(rest.int(12, order), rest.int(8, order), resolution, 0, null)
                }
            } catch (e: Exception) {
                input.close()
                throw e
            }
        }

        private fun readSection(header: ByteArray) {
            val bom = input.readInt()
            order = when (bom) {
                BOM -> BE
                Integer.reverseBytes(BOM) -> LE
                else -> throw IOException("Invalid PCAPNG byte order.")
            }
            val body = readBlock(input, header, order, intBytes(BOM, order))
            consumed += body.size + 4
            valid(body.size >= 16 && body.short(4, order) == 1 && body.short(6, order) == 0 &&
                section < MAX_INTERFACES, "Unsupported PCAPNG section.")
            section++
            firstInSection = interfaces.size
        }

        private fun interfaceAdded(link: Int, snap: Int, resolution: Int, offset: Long, fcs: Byte?) {
            val allowed = when (source.source) {
                Source.MODEM -> setOf(101, 252)
                Source.PHONE_IP -> setOf(101)
                Source.NETWORK -> links
            }
            valid(link in allowed, "Unsupported link type $link for ${source.source.label}.")
            valid(snap >= 0 && resolution in 0..9 && interfaces.size < MAX_INTERFACES,
                "Unsupported snapshot length, timestamp resolution or interface count.")
            interfaces += Interface(interfaces.size, section, interfaces.size - firstInSection, link, snap, resolution, offset, fcs)
        }

        fun next(): Packet? {
            while (true) {
                check()
                valid(consumed <= MAX_INPUT_BYTES, "Input exceeds the size limit.")
                val header = input.readBytesExactlyOrEof(if (classic) 16 else 8) ?: return null
                consumed += header.size
                if (classic) {
                    val iface = interfaces.single()
                    val sec = header.int(0, order).toUInt().toLong()
                    val fraction = header.int(4, order).toUInt().toLong()
                    val unit = scale[iface.resolution]
                    valid(fraction < unit, "Invalid classic PCAP timestamp fraction.")
                    val caplen = header.int(8, order)
                    val length = header.int(12, order)
                    validateLengths(iface, caplen, length)
                    val payload = ByteArray(caplen).also(input::readFully)
                    consumed += caplen
                    return packet(iface, sec * unit + fraction, payload, length, null)
                }
                val type = header.int(0, order)
                if (type == SHB) {
                    readSection(header)
                    continue
                }
                val body = readBlock(input, header, order)
                consumed += body.size + 4
                when (type) {
                    IDB -> {
                        valid(body.size >= 8 && body.short(2, order) == 0, "Invalid PCAPNG interface block.")
                        val opts = options(body, 8, order, setOf(9, 13, 14))
                        val resolution = opts[9]?.also { valid(it.size == 1, "Invalid timestamp resolution.") }?.get(0)?.toInt() ?: 6
                        val fcs = opts[13]?.also { valid(it.size == 1, "Invalid FCS length.") }?.get(0)
                        val offset = opts[14]?.also { valid(it.size == 8, "Invalid timestamp offset.") }?.long(0, order) ?: 0
                        interfaceAdded(body.short(0, order), body.int(4, order), resolution, offset, fcs)
                    }
                    EPB -> {
                        valid(body.size >= 20, "Truncated enhanced packet block.")
                        val local = body.int(0, order)
                        valid(local in 0 until (interfaces.size - firstInSection), "Invalid packet interface ID.")
                        val iface = interfaces[firstInSection + local]
                        val ticks = (body.int(4, order).toLong() shl 32) or body.int(8, order).toUInt().toLong()
                        val caplen = body.int(12, order)
                        val length = body.int(16, order)
                        validateLengths(iface, caplen, length)
                        val end = 20 + padded(caplen)
                        valid(end <= body.size, "Truncated packet payload.")
                        val flags = options(body, end, order, setOf(2))[2]?.let {
                            valid(it.size == 4, "Invalid packet flags."); it.int(0, order)
                        }
                        return packet(iface, ticks, body.copyOfRange(20, 20 + caplen), length, flags)
                    }
                    4, 5, 10 -> Unit // Name resolution, interface statistics, and decryption secrets are omitted.
                    else -> throw IOException("Unsupported PCAPNG block type $type; no packets were published.")
                }
            }
        }

        private fun validateLengths(iface: Interface, caplen: Int, length: Int) {
            valid(caplen in 0..MAX_PACKET && length.toUInt() >= caplen.toUInt() &&
                (iface.snap == 0 || caplen <= iface.snap), "Invalid captured/original length or snaplen.")
        }

        private fun packet(iface: Interface, ticks: Long, payload: ByteArray, length: Int, flags: Int?): Packet {
            valid(ticks >= 0 && ++frame <= maxFrames, "Unsupported timestamp range or packet count.")
            val unit = scale[iface.resolution]
            val correctionUs = source.clock?.offsetUs ?: 0
            val resolution = outputResolution(iface, source.clock)
            val sec = Math.addExact(ticks / unit, iface.timeOffsetSeconds)
            val nano = ticks % unit * (scale[9] / unit) + correctionUs * 1000
            val time = Time(Math.addExact(sec, Math.floorDiv(nano, scale[9])), Math.floorMod(nano, scale[9]))
            outputTicks(time, resolution) // Fail during preflight too.
            return Packet(iface, frame, ticks, time, resolution, payload, length, flags)
        }

        fun sha256(): String = digest.digest().joinToString("") { "%02x".format(it) }
        override fun close() = input.close()
    }

    private fun outputResolution(iface: Interface, clock: Clock?): Int =
        if (clock != null && clock.offsetUs != 0L) maxOf(iface.resolution, 6) else iface.resolution

    private fun outputTicks(time: Time, resolution: Int): Long {
        valid(time.sec >= 0 && time.sec <= Long.MAX_VALUE / scale[resolution], "Timestamp outside the supported epoch range.")
        val whole = time.sec * scale[resolution]
        val fraction = time.nano / (scale[9] / scale[resolution])
        valid(fraction <= Long.MAX_VALUE - whole, "Timestamp outside the supported epoch range.")
        return whole + fraction
    }

    private class Writer(private val output: OutputStream, private val limit: Long = MAX_OUTPUT_BYTES) {
        var bytes = 0L
            private set

        fun section(clockInfo: String) = block(SHB, buffer(16).putInt(BOM).putShort(1).putShort(0).putLong(-1).array(),
            encodeOptions(4 to SIGNATURE.encodeToByteArray(), 1 to clockInfo.encodeToByteArray()))

        fun interfaceBlock(plan: Plan, iface: Interface, reference: String?) {
            val role = plan.input.source.label
            val name = "$role s${iface.section}/if${iface.localId}"
            val origin = "source=$role; input_sha256=${plan.sha}; section=${iface.section}; interface=${iface.localId}; " +
                "input_tsresol=10^-${iface.resolution}; input_tsoffset_s=${iface.timeOffsetSeconds}; " +
                (if (reference == null) "clock=unsynchronized" else plan.input.clock!!.let {
                    "clock_reference=$reference; offset_us=${it.offsetUs}; uncertainty_us=${it.uncertaintyUs}"
                })
            val opts = mutableListOf(2 to name.encodeToByteArray(), 3 to origin.encodeToByteArray(),
                9 to byteArrayOf(outputResolution(iface, plan.input.clock).toByte()))
            iface.fcs?.let { opts += 13 to byteArrayOf(it) }
            block(IDB, buffer(8).putShort(iface.link.toShort()).putShort(0).putInt(iface.snap).array(),
                encodeOptions(*opts.toTypedArray()))
        }

        fun packet(interfaceId: Int, packet: Packet, source: Source) {
            val ticks = outputTicks(packet.time, packet.outputResolution)
            val header = buffer(20).putInt(interfaceId).putInt((ticks ushr 32).toInt()).putInt(ticks.toInt())
                .putInt(packet.captured.size).putInt(packet.length).array()
            val comment = "source=${source.label}; source_frame=${packet.sourceFrame}; input_ticks=${packet.originalTicks}"
            val opts = mutableListOf(1 to comment.encodeToByteArray())
            packet.flags?.let { opts += 2 to intBytes(it, LE) }
            block(EPB, header, packet.captured, ByteArray(padded(packet.captured.size) - packet.captured.size),
                encodeOptions(*opts.toTypedArray()))
        }

        fun block(type: Int, vararg parts: ByteArray) {
            val length = 12 + parts.sumOf { it.size }
            valid(bytes + length <= limit, "PCAPNG exceeds the output size limit.")
            output.write(buffer(8).putInt(type).putInt(length).array())
            parts.forEach { output.write(it) }
            output.write(intBytes(length, LE))
            bytes += length
        }
    }

    private fun <T> writeAtomically(output: File, inputs: List<File>, check: () -> Unit, write: (Writer) -> T): T {
        val target = output.canonicalFile
        valid(inputs.none { it.canonicalFile == target || (target.exists() && Files.isSameFile(it.toPath(), target.toPath())) },
            "Cannot overwrite a source capture.")
        val temp = File.createTempFile("cell-x08-", ".partial", target.parentFile)
        try {
            val result = temp.outputStream().use { file ->
                val stream = BufferedOutputStream(file)
                val value = write(Writer(stream))
                stream.flush()
                file.fd.sync()
                value
            }
            check()
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            return result
        } finally {
            temp.delete()
        }
    }

    private fun readBlock(input: DataInputStream, header: ByteArray, order: ByteOrder, prefix: ByteArray = byteArrayOf()): ByteArray {
        val length = header.int(4, order)
        valid(length in (12 + prefix.size)..MAX_BLOCK && length % 4 == 0, "Invalid PCAPNG block length.")
        val body = ByteArray(length - 12)
        prefix.copyInto(body)
        input.readFully(body, prefix.size, body.size - prefix.size)
        val trailer = input.readInt().let { if (order == LE) Integer.reverseBytes(it) else it }
        valid(trailer == length, "PCAPNG block lengths disagree.")
        return body
    }

    private fun validateOptions(body: ByteArray, start: Int, allowed: Set<Int>) {
        options(body, start, LE, allowed, strict = true)
    }

    private fun options(body: ByteArray, start: Int, order: ByteOrder, take: Set<Int> = setOf(4),
                        strict: Boolean = false): Map<Int, ByteArray> {
        val result = mutableMapOf<Int, ByteArray>()
        var pos = start
        while (pos < body.size) {
            valid(body.size - pos >= 4, "Truncated PCAPNG option.")
            val code = body.short(pos, order)
            val size = body.short(pos + 2, order)
            pos += 4
            if (code == 0) {
                valid(size == 0 && pos == body.size, "Invalid end of PCAPNG options.")
                break
            }
            valid(padded(size) <= body.size - pos, "Truncated PCAPNG option data.")
            valid(!strict || code in take, "Unexpected option in a timeline; export refused.")
            if (code in take) {
                valid(code !in result, "Duplicate PCAPNG option $code.")
                result[code] = body.copyOfRange(pos, pos + size)
            }
            pos += padded(size)
        }
        return result
    }

    private fun encodeOptions(vararg opts: Pair<Int, ByteArray>): ByteArray =
        buffer(4 + opts.sumOf { 4 + padded(it.second.size) }).apply {
            for ((code, data) in opts) {
                putShort(code.toShort()); putShort(data.size.toShort()); put(data)
                position(position() + padded(data.size) - data.size)
            }
        }.array()

    private fun DataInputStream.readBytesExactlyOrEof(size: Int): ByteArray? {
        val first = read()
        if (first < 0) return null
        return ByteArray(size).also { it[0] = first.toByte(); readFully(it, 1, size - 1) }
    }
    private fun padded(size: Int) = (size + 3) and -4
    private fun buffer(size: Int) = ByteBuffer.allocate(size).order(LE)
    private fun intBytes(value: Int, order: ByteOrder) = buffer(4).order(order).putInt(value).array()
    private fun ByteArray.int(at: Int, order: ByteOrder) = ByteBuffer.wrap(this).order(order).getInt(at)
    private fun ByteArray.short(at: Int, order: ByteOrder) = ByteBuffer.wrap(this).order(order).getShort(at).toUShort().toInt()
    private fun ByteArray.long(at: Int, order: ByteOrder) = ByteBuffer.wrap(this).order(order).getLong(at)
    private fun valid(value: Boolean, message: String) { if (!value) throw IOException(message) }
}
