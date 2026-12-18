package com.example.layanalyzer.ui.components

import org.junit.Assert.assertEquals
import org.junit.Test

class NetworkReferenceTest {
    @Test
    fun cellularPagesUseTheMatchingArchive() {
        val specs = mapOf("nas-eps" to "24.301", "lte-rrc" to "36.331", "nr-rrc" to "38.331",
            "s1ap" to "36.413", "ngap" to "38.413", "gtpv2" to "29.274", "gtp" to "29.281", "pfcp" to "29.244")
        for ((protocol, number) in specs) {
            val url = "https://www.3gpp.org/ftp/Specs/archive/${number.take(2)}_series/$number/"
            assertEquals("TS $number" to url, officialReferencePages.getValue(protocol).single())
        }
    }

    @Test
    fun officialPagesAndOriginalHeadings() {
        for ((protocol, number) in mapOf("udp" to 768, "ip" to 791, "ipv6" to 8200, "sctp" to 9260)) {
            assertEquals("RFC $number" to "https://www.rfc-editor.org/info/rfc$number",
                officialReferencePages.getValue(protocol).single())
        }
        assertEquals("Fields", referenceHeading("rfc768-fields", "Fields", marked = true))
        assertEquals("§3.1 Header", referenceHeading("3.1", "Header", marked = true))
    }
}
