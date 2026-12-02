package com.example.layanalyzer.capture.cellular

import java.io.ByteArrayOutputStream
import java.io.File
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.experimental.categories.Category

class FiveGsNasReplayTest {
    @Test fun rejectsUnpermittedRecordsBeforeEmittingAnything() {
        val record = FiveGsNasReplay.synthetic
        fun rejected(input: ByteArray) {
            val output = ByteArrayOutputStream()
            assertThrows(IllegalArgumentException::class.java) { FiveGsNasReplay.write(output, input) }
            assertEquals(0, output.size())
        }
        for (size in record.indices) rejected(record.copyOf(size))
        val suffix = "fake-identity/authentication".toByteArray()
        rejected((record + suffix).apply { this[0] = size.toByte() }) // self-consistent length + extra IE
        // Mutate every checked byte, including both code bytes, every version byte,
        // spare/security bits and message type. There must be no other accepted value.
        for (i in (0..3) + (12..15) + (19..21)) for (value in 0..255) {
            if (value.toByte() != record[i]) rejected(record.clone().apply { this[i] = value.toByte() })
        }
    }

    @Test fun callbackMetadataIsNotExported() {
        fun exported(record: ByteArray) = ByteArrayOutputStream().also { FiveGsNasReplay.write(it, record) }.toByteArray()
        val record = FiveGsNasReplay.synthetic
        val clean = exported(record)
        assertEquals(24 + 16 + 16 + 3, clean.size) // pcap header, record header, TLVs, PDU
        for (i in (4..11) + (16..18)) record[i] = 0x55
        assertArrayEquals(clean, exported(record))
    }

    @Test fun notSelectableEvenInVendorAcceptanceBuilds() {
        val ids = CellularItem.available(vendorAcceptance = true, imsEnabled = true)
        val nas = FiveGsNasReplay.ITEM_ID
        assertNull(CellularSelection.resolve(listOf(nas), ids))
        assertNull(CellularSelection.resolve(listOf("lte_rrc_dl_broadcast", nas), ids))
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopSynthetic() {
        val tool = System.getenv("CELLULAR_TSHARK")
        assumeTrue("Set CELLULAR_TSHARK", !tool.isNullOrBlank())
        desktop(requireNotNull(tool), FiveGsNasReplay.synthetic)
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopAuthorizedRecord() {
        val path = System.getenv("CELLULAR_5GS_PRIVATE_RECORD")
        assumeTrue("No authorized record requested", !path.isNullOrBlank())
        desktop(requireNotNull(System.getenv("CELLULAR_TSHARK")), FiveGsNasReplay.readPrivate(File(requireNotNull(path))))
    }

    private fun desktop(tool: String, record: ByteArray) {
        // Reject before invoking the external decoder. Never pass a callback to TShark.
        val pcap = ByteArrayOutputStream().also { FiveGsNasReplay.write(it, record) }
        val proc = ProcessBuilder(tool, "-n", "-r", "-", "-Y", FiveGsNasReplay.FILTER, "-T", "fields",
            "-e", "frame.number", "-e", "exported_pdu.exported_pdu").start()
        try {
            proc.outputStream.use { pcap.writeTo(it) }
            val fields = proc.inputStream.bufferedReader().use { it.readText().trim() }
            assertEquals("TShark failed", 0, proc.waitFor())
            assertTrue("5GMM fields or complete PDU mismatch", fields == "1\t7e0043")
        } finally { proc.destroy() }
    }
}
