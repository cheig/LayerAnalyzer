package com.example.layanalyzer.capture.cellular

internal data class CellularLiveRowRef(val recordId: Long, val subrecordIndex: Int, val generation: Long)
internal data class CellularLivePreview(val pdu: CellularLivePdu, val row: CellularLiveRowRef?)

/** Holds only automatic summaries. High-volume records can be dissected on demand. */
internal class CellularLivePreviewQueue {
    private val pending = ArrayDeque<CellularLivePreview>()
    private var bytes = 0

    @Synchronized fun offer(work: CellularLivePreview): Boolean {
        val cost = CellularLiveWire.cost(work.pdu)
        if (pending.size == CellularRecordParser.MAX_PDUS || cost > 4 * 1024 * 1024 - bytes) return false
        pending.addLast(work)
        bytes += cost
        return true
    }

    @Synchronized fun takeBatch(): List<CellularLivePreview> = buildList {
        var size = 0
        while (this.size < CellularLiveWire.MAX_BATCH_RECORDS) {
            val next = pending.firstOrNull() ?: break
            val cost = CellularLiveWire.cost(next.pdu)
            if (cost > CellularLiveWire.MAX_BATCH_BYTES - size ||
                isNotEmpty() && next.pdu.generation != first().pdu.generation) break
            add(pending.removeFirst())
            size += cost
            bytes -= cost
        }
    }
}
