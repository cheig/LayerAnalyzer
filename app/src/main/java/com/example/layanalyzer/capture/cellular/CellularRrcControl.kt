package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.Downlink
import com.example.layanalyzer.capture.cellular.CellularUpperPdu.Direction.Uplink

/** Explicit SCAT versions and channel tables. These offsets are body-relative. */
internal object CellularRrcControl {
    private data class Layout(val header: Int, val channel: Int, val length: Int, val channels: List<String?>, val fragment: Int? = null)

    private val basicLte = listOf(null, "bcch.bch", "bcch.dl.sch", "mcch", "pcch", "dl.ccch", "dl.dcch", "ul.ccch", "ul.dcch")
    private val shiftedLte = List(8) { null } + basicLte.drop(1)
    private val lte14 = basicLte.toMutableList().apply { add(3, null) }
    private val modernLte = listOf(null, "bcch.bch", null, "bcch.dl.sch", null, null, "mcch", "pcch",
        "dl.ccch", "dl.dcch", "ul.ccch", "ul.dcch")
    private val lte = buildMap {
        fun add(versions: List<Int>, layout: Layout) = versions.forEach { put(it, layout) }
        add(listOf(2, 3, 4), Layout(13, 10, 11, basicLte))
        add(listOf(6, 7), Layout(17, 10, 15, basicLte))
        add(listOf(8, 13, 22), Layout(19, 12, 17, basicLte))
        add(listOf(9, 12), Layout(19, 12, 17, shiftedLte))
        add(listOf(14, 15, 16, 20, 24), Layout(19, 12, 17, lte14))
        add(listOf(19), Layout(19, 12, 17, modernLte))
        add(listOf(25), Layout(21, 14, 19, lte14))
        add(listOf(26, 27, 29), Layout(21, 14, 19, modernLte))
        add(listOf(30), Layout(24, 14, 19, modernLte, 23))
    }
    private val modernNr = listOf(null, "bcch.bch", "bcch.dl.sch", "dl.ccch", "dl.dcch", "mcch", "pcch",
        "ul.ccch", "ul.ccch1", "ul.dcch")
    private val earlyNr = modernNr.filterNot { it == "mcch" }
    private val nr = mapOf(
        9 to Layout(24, 17, 22, earlyNr), 12 to Layout(23, 16, 21, earlyNr), 14 to Layout(23, 16, 21, earlyNr),
        17 to Layout(31, 24, 29, earlyNr), 19 to Layout(32, 24, 29, earlyNr), 20 to Layout(32, 24, 29, modernNr),
        23 to Layout(35, 24, 29, modernNr, 34), 24 to Layout(35, 24, 29, modernNr, 34),
        25 to Layout(32, 24, 29, earlyNr), 26 to Layout(35, 24, 29, modernNr, 34),
        28 to Layout(35, 24, 29, modernNr + "ul.dcch", 34)
    )
    private val gsmtap = mapOf("bcch.bch" to LteRrcChannel.BcchBch, "bcch.dl.sch" to LteRrcChannel.BcchDlSch,
        "pcch" to LteRrcChannel.Pcch, "dl.ccch" to LteRrcChannel.DlCcch, "dl.dcch" to LteRrcChannel.DlDcch,
        "ul.ccch" to LteRrcChannel.UlCcch, "ul.dcch" to LteRrcChannel.UlDcch)

    fun parse(input: CellularParserInput, isNr: Boolean): CellularParsedEntry {
        val raw = input.record.callbackBytes
        val b = 12
        val version = input.version(b, if (isNr) 4 else 1) ?: return input.controlFailure(RawRecordStatus.TruncatedBySource)
        val layout = version.takeIf { it <= Int.MAX_VALUE }?.toInt()?.let { (if (isNr) nr else lte)[it] }
            ?: return input.controlFailure(RawRecordStatus.UnsupportedVersion)
        val start = b + layout.header
        if (raw.size < start) return input.controlFailure(RawRecordStatus.TruncatedBySource)
        val length = raw.controlLe(b + layout.length, 2).toInt()
        val available = raw.size - start
        if (length == 0 || length < available) return input.controlFailure(RawRecordStatus.MalformedRecord)
        val id = raw.controlU8(b + layout.channel)
        val channel = layout.channels.getOrNull(id)
        val direction = channel?.let { if (it.startsWith("ul.")) Uplink else Downlink }
        val range = CellularByteRange(start, length, available)
        val segment = layout.fragment?.let { raw.controlU8(b + it) }
        // Observed v23 BCH callbacks can carry a fourth octet outside the three-byte RRC MIB.
        val bch = isNr && channel == "bcch.bch"
        val hasBchTrailer = bch && version == 23L && length == 4 && available == length && segment == 0
        val pci = raw.controlLe(b + if (isNr) 7 else if (layout.channel == 14) 6 else 4, 2).toInt()
        val arfcn = if (isNr) raw.controlLe(b + if (layout.channel >= 24) 17 else 9, 4)
            else raw.controlLe(b + if (layout.channel == 14) 8 else 6, if (layout.channel == 10) 2 else 4)
        val fields = buildList {
            add(CellularField("layout_version", version.toInt()))
            add(CellularField("log_channel", id))
            add(CellularField("pci", pci))
            add(CellularField(if (isNr) "nrarfcn" else "earfcn", arfcn))
            segment?.let { add(CellularField("log_segment_id", it)) }
        }
        val status = when {
            length > available -> RawRecordStatus.TruncatedBySource
            channel == null -> RawRecordStatus.UnsupportedChannel
            !isNr && length > LteRrcFrame.MAX_PDU -> RawRecordStatus.ResourceLimit
            segment != null && segment != 0 -> RawRecordStatus.FragmentIncomplete
            bch && ((length != 3 && !hasBchTrailer) || raw.controlU8(start) and 0x80 != 0) -> RawRecordStatus.MalformedRecord
            else -> RawRecordStatus.Converted
        }
        val complete = status == RawRecordStatus.Converted
        val completeness = if (complete) CellularCompleteness.Complete else CellularCompleteness.Partial
        val rat = if (isNr) "nr" else "lte"
        val encap = if (complete) CellularEncapsulation("$rat-rrc.$channel", direction,
            if (isNr) null else gsmtap[channel]) else null
        val cell = input.context.servingCell(rat, pci, arfcn, direction)
        val measurementRefs = if (!isNr && complete) input.context.lteCellObservation(pci, arfcn, rrc = true) else emptyList()
        val pduRange = if (complete && hasBchTrailer) CellularByteRange(start, 3, 3) else range
        val detail = if (complete && hasBchTrailer) fields + CellularField("bch_trailer_octet", raw.controlU8(start + 3)) else fields
        return CellularParsedEntry(range, if (complete) "complete_pdu" else "partial_pdu", status, completeness, direction,
            if (direction == null) "unknown" else "log_channel", channel,
            if (complete && channel == "bcch.bch") "$rat.rrc.mib" else null,
            detail, configuration = cell, pdus = listOf(CellularParsedPdu(pduRange, completeness, encap)),
            relatedRecordIds = measurementRefs)
    }
}

internal fun CellularParserInput.controlFailure(status: RawRecordStatus) =
    CellularRecordParser.rawOnly(0, record.callbackBytes.size, status)

internal fun ByteArray.controlU8(at: Int) = this[at].toInt() and 255
internal fun ByteArray.controlLe(at: Int, count: Int): Long =
    (0 until count).fold(0L) { value, i -> value or (controlU8(at + i).toLong() shl (8 * i)) }

internal fun ByteArray.controlHex(at: Int, count: Int): String = copyOfRange(at, at + count).joinToString("") { "%02x".format(it) }
