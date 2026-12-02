package com.example.layanalyzer.capture.cellular

import java.io.File
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.experimental.categories.Category

class NrMibCandidateTest {
    @Test fun acceptsOnlyCompleteV23BchMib() {
        val record = NrMibReplay.synthetic
        val candidate = NrMibCandidate()
        val bad = (0 until record.size).map { record.copyOf(it) } + listOf(
            record + 0, record.clone().apply { this[2] = 0 },
            record.clone().apply { this[13] = 1 }, // upper version bytes count
            record.clone().apply { this[36] = 2 }, // BCCH-DL-SCH
            record.clone().apply { this[42] = 1 }, // high length byte
            (record + 0).apply { this[0] = 51; this[41] = 4 }, // valid lengths but trailing data
            record.clone().apply { this[47] = 0x80.toByte() } // messageClassExtension
        )
        for (r in bad) assertNull(candidate.accept(r))
        assertEquals(bad.size.toLong(), candidate.rejected)
        for (seg in 1..255) assertNull(candidate.accept(record.clone().apply { this[46] = seg.toByte() }))
        assertEquals(255, candidate.segmented)
        assertArrayEquals(byteArrayOf(0x2a, 0x54, 0xa8.toByte()), candidate.accept(record))
        assertEquals(bad.size.toLong(), candidate.rejected)
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopSynthetic() = desktop(NrMibReplay.synthetic)

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopAuthorizedRecord() {
        val path = System.getenv("CELLULAR_NR_PRIVATE_RECORD")
        assumeTrue("No private record requested", !path.isNullOrBlank())
        assertFalse("Set CELLULAR_TSHARK for authorized replay", System.getenv("CELLULAR_TSHARK").isNullOrBlank())
        desktop(NrMibReplay.readPrivate(File(requireNotNull(path))))
    }

    private fun desktop(record: ByteArray) {
        val tshark = System.getenv("CELLULAR_TSHARK")
        assumeTrue("Set CELLULAR_TSHARK", !tshark.isNullOrBlank())
        val hex = record.takeLast(3).joinToString("") { "%02x".format(it) }
        for (mixed in listOf(false, true)) {
            fun fields(filter: String): String {
                val proc = ProcessBuilder(tshark, "-n", "-r", "-", "-Y", filter, "-T", "fields",
                    "-e", "frame.number", "-e", "exported_pdu.exported_pdu").start()
                try {
                    proc.outputStream.use { NrMibReplay.write(it, record, mixed) }
                    val result = proc.inputStream.bufferedReader().use { it.readText().trim() }
                    assertEquals("TShark failed", 0, proc.waitFor())
                    return result
                } finally { proc.destroy() }
            }
            // Do not print private bytes in a test failure.
            assertTrue("NR MIB or payload mismatch", fields(NrMibReplay.NR_FILTER) == "1\t$hex")
            assertTrue("Unexpected LTE result", fields(NrMibReplay.LTE_FILTER) == if (mixed) "2\t000000" else "")
        }
    }
}
