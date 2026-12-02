package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.RawPcapWriter
import org.junit.Assert.*
import org.junit.Assume.assumeNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder

class EpsNasCandidateTest {
    @get:Rule val temp = TemporaryFolder()
    private val fixtures = listOf(
        0 to byteArrayOf(2, 1, 0xd9.toByte()), 1 to byteArrayOf(2, 1, 0xda.toByte()),
        2 to byteArrayOf(7, 0x54), 3 to byteArrayOf(7, 0x4a), 3 to byteArrayOf(7, 0x51)
    )

    @Test fun matchesTheWholePduAndItsDirectionBeforeEncoding() {
        for ((slot, pdu) in fixtures) {
            val item = requireNotNull(EpsNasCandidate.classify(slot, pdu))
            val frame = item.verificationFrame()
            assertArrayEquals(pdu, frame.copyOfRange(44, frame.size))
            assertNull(EpsNasCandidate.classify(slot xor 1, pdu))
            assertNull(EpsNasCandidate.classify(slot, pdu.copyOf(pdu.size - 1)))
            assertNull(EpsNasCandidate.classify(slot, pdu + "SECRET".encodeToByteArray()))
            for (offset in pdu.indices) {
                val changed = pdu.clone()
                changed[offset] = (changed[offset].toInt() xor 0x10).toByte()
                assertNull(EpsNasCandidate.classify(slot, changed))
            }
        }
    }

    @Test fun allFiveIdsAreDistinctAndRejectedEvenInTheAcceptanceSelection() {
        val ids = fixtures.map { (slot, pdu) -> requireNotNull(EpsNasCandidate.classify(slot, pdu)).id }
        assertEquals(5, ids.distinct().size)
        val available = CellularItem.available(vendorAcceptance = true, imsEnabled = true)
        for (id in ids) {
            assertNull(CellularSelection.resolve(listOf(id), available))
            assertNull(CellularSelection.resolve(listOf(CellularItem.LteBroadcast.id, id), available))
        }
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopDecodesEachPermittedPduInItsOwnDirection() {
        val tshark = System.getenv("CELLULAR_TSHARK")
        assumeNotNull(tshark)
        val file = temp.newFile("eps-synthetic.pcap")
        RawPcapWriter(file.outputStream()).use { writer ->
            writer.writeHeader()
            fixtures.forEach { (slot, pdu) ->
                val frame = requireNotNull(EpsNasCandidate.classify(slot, pdu)).verificationFrame()
                writer.writePacket(0L, frame, frame.size)
            }
        }
        fixtures.forEachIndexed { index, (slot, pdu) ->
            val family = if (slot < 2) "esm" else "emm"
            val filter = "gsmtap.type == 0x12 && gsmtap.uplink == ${slot % 2} && !_ws.malformed && " +
                "nas_eps.nas_msg_${family}_type == ${pdu.last().toInt() and 255}"
            val proc = ProcessBuilder(tshark, "-n", "-r", file.path, "-Y", filter, "-T", "fields", "-e", "frame.number").start()
            val result = proc.inputStream.bufferedReader().use { it.readText().trim() }
            assertEquals(0, proc.waitFor())
            assertEquals((index + 1).toString(), result)
        }
    }
}
