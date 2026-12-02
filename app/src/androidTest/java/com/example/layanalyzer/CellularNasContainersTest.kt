package com.example.layanalyzer

import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.CellularReadableFixtures
import com.example.layanalyzer.capture.cellular.FullLogRecord
import com.example.layanalyzer.capture.cellular.LteFullFixtures
import com.example.layanalyzer.capture.cellular.RawRecordStatus
import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawRepository
import java.io.File
import java.nio.ByteBuffer
import java.util.UUID
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class CellularNasContainersTest {
    @Test fun embeddedMessagesAndCiphertextStayInTheirOriginalFrames() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val repo = CellularRawRepository(context)
        val id = "cell-full-${UUID.randomUUID()}"
        val cases = cases()
        val records = cases.map { it.record }
        // A protected header on a plain-only DIAG code, an unknown LTE layout and
        // a fragmented NR callback are not new readable inputs.
        val rejected = listOf(
            nasRecord(9, 0xb0ec, epsProtected(2, bytes(0x07, 0x60, 0x6f))) to RawRecordStatus.MalformedRecord,
            LteFullFixtures.record(10, 9, cases[4].pdu, version = 31) to RawRecordStatus.UnsupportedVersion,
            nrRecord(11, false, cases[6].pdu).also { it.callbackBytes[46] = 1 } to RawRecordStatus.FragmentIncomplete
        )
        val all = records + rejected.map { it.first }
        val standalone = File.createTempFile("nas-containers-", ".pcap", context.cacheDir)
        try {
            CellularReadableFixtures.write(repo, id, all)
            val converted = CellularLteConversion(repo).convert(id)
            assertEquals(cases.size.toLong(), converted.conversion.frameCount)
            assertEquals(252, converted.decodedArtifacts.single().linkType)
            assertEquals(rejected.size.toLong(), converted.undecodedRecords)
            val statuses = repo.recordStatuses(id, all.map { it.recordId }.toSet())
            cases.forEach { assertEquals(RawRecordStatus.Converted to listOf(it.record.recordId), statuses[it.record.recordId]) }
            rejected.forEach { (record, status) -> assertEquals(status to emptyList<Long>(), statuses[record.recordId]) }
            all.zip(repo.page(id, limit = all.size)).forEach { (before, saved) ->
                assertEquals(before.recordId, saved.recordId)
                assertArrayEquals(before.callbackBytes, saved.callbackBytes)
            }
            repo.readable(id).copyTo(standalone, overwrite = true)
            repo.purge(id)

            NativeTestSupport.awaitApplicationEngine()
            val handle = NativeEngine.openFile(standalone.path, null)
            assertTrue("Cannot reopen standalone Upper PDU capture", handle != 0L)
            try {
                assertEquals(cases.size, NativeEngine.getFrameCount(handle))
                cases.forEachIndexed { index, sample ->
                    assertFrameBytes(sample, NativeEngine.getPacketBytes(handle, index))
                    val filter = "frame.number == ${index + 1} && exported_pdu.p2p_dir == ${sample.direction} && " +
                        "(${sample.filter}) && !_ws.malformed"
                    val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
                    assertTrue(result.optString("error"), result.getBoolean("success"))
                    assertEquals(filter, 1, result.getInt("count"))
                    val tree = JSONObject(NativeEngine.getPacketDetails(handle, index))
                    assertTrue("Nested tree on frame ${index + 1}: ${sample.treePath}", hasPath(tree, sample.treePath))
                }
            } finally { NativeEngine.closeFile(handle) }
            if (InstrumentationRegistry.getArguments().getString("CELLULAR_NAS_CONTAINERS_DESKTOP") == "true") {
                standalone.copyTo(File(context.cacheDir, "cell-x04-synthetic.pcap"), overwrite = true)
            }
        } finally {
            standalone.delete()
            repo.purge(id)
        }
    }

    private data class Case(
        val record: FullLogRecord, val pdu: ByteArray, val dissector: String, val direction: Int, val filter: String,
        val treePath: List<String>
    )

    private fun cases(): List<Case> {
        val epsSms = bytes(7, 0x62) + sms(false).let { bytes(it.size) + it }
        val epsLpp = bytes(7, 0x69, 1, 0, 3, 0xc2, 0x55, 0x11)
        val gsSms = gsTransport(true, 2, sms(true))
        val gsLpp = gsTransport(false, 3, bytes(0xc0, 0x55, 0x11))
        val smsDl = "gsm_a.dtap.msg_sms_type == 1 && gsm_a.rp.msg_type == 1 && gsm_sms.tp-mti == 0"
        val smsUl = "gsm_a.dtap.msg_sms_type == 1 && gsm_a.rp.msg_type == 0 && gsm_sms.tp-mti == 1"
        val lpp = "lpp.transactionNumber == 42 && lpp.endTransaction == 1"

        // Ciphertext-shaped bytes deliberately look like valid NAS transports.
        // A guessed null cipher would invent a nested SMS/LPP decode.
        val lteCipher = transfer("00001" + "00" + "000" + "000", epsProtected(2, epsSms))
        val lteIntegrity = transfer("01001" + "000" + "000", epsProtected(1, epsLpp))
        val nrIntegrity = transfer("00101" + "00" + "0" + "100", gsProtected(1, gsLpp))
        val nrCipher = transfer("00111" + "0" + "100", gsProtected(4, gsSms))
        return listOf(
            Case(nasRecord(1, 0xb0ec, epsSms), epsSms, "nas-eps_plain", 1,
                "nas_eps.nas_msg_emm_type == 0x62 && $smsDl", listOf("nas-eps", "gsm_sms")),
            Case(nasRecord(2, 0xb0ed, epsLpp), epsLpp, "nas-eps_plain", 0,
                "nas_eps.emm.gen_msg_cont_type == 1 && $lpp", listOf("nas-eps", "lpp")),
            Case(nasRecord(3, 0xb80b, gsSms), gsSms, "nas-5gs", 0,
                "nas_5gs.mm.pld_cont_type == 2 && $smsUl", listOf("nas-5gs", "gsm_sms")),
            Case(nasRecord(4, 0xb80a, gsLpp), gsLpp, "nas-5gs", 1,
                "nas_5gs.mm.pld_cont_type == 3 && $lpp", listOf("nas-5gs", "lpp")),
            Case(LteFullFixtures.record(5, 9, lteCipher), lteCipher, "lte-rrc.dl.dcch", 1,
                "lte-rrc.dlInformationTransfer_element && nas_eps.security_header_type == 2 && " +
                    "nas_eps.seq_no == 3 && nas_eps.ciphered_msg && !nas_eps.nas_msg_emm_type && !gsm_sms && !lpp",
                listOf("lte-rrc.dlInformationTransfer_element", "lte-rrc.dedicatedInfoNAS", "nas-eps")),
            Case(LteFullFixtures.record(6, 11, lteIntegrity), lteIntegrity, "lte-rrc.ul.dcch", 0,
                "lte-rrc.ulInformationTransfer_element && nas_eps.security_header_type == 1 && $lpp",
                listOf("lte-rrc.ulInformationTransfer_element", "lte-rrc.dedicatedInfoNAS", "nas-eps", "lpp")),
            Case(nrRecord(7, false, nrIntegrity), nrIntegrity, "nr-rrc.dl.dcch", 1,
                "nr-rrc.dlInformationTransfer_element && nas_5gs.security_header_type == 1 && $lpp",
                listOf("nr-rrc.dlInformationTransfer_element", "nr-rrc.dedicatedNAS_Message", "nas-5gs", "lpp")),
            Case(nrRecord(8, true, nrCipher), nrCipher, "nr-rrc.ul.dcch", 0,
                "nr-rrc.ulInformationTransfer_element && nas_5gs.security_header_type == 4 && " +
                    "nas_5gs.seq_no == 3 && !nas_5gs.mm.message_type && !gsm_sms && !lpp",
                listOf("nr-rrc.ulInformationTransfer_element", "nr-rrc.dedicatedNAS_Message", "nas-5gs"))
        )
    }

    private fun nasRecord(id: Long, code: Int, pdu: ByteArray): FullLogRecord {
        val header = if (code >= 0xb800) bytes(1, 0, 0, 0, 15, 0, 0) else bytes(1, 15, 0, 0)
        return CellularReadableFixtures.record(id, CellularReadableFixtures.Sample(code, header, pdu, "", ""))
    }

    private fun nrRecord(id: Long, uplink: Boolean, pdu: ByteArray): FullLogRecord {
        val header = ByteArray(35).apply {
            this[0] = 23
            this[24] = if (uplink) 9 else 4
            this[29] = pdu.size.toByte()
        }
        return CellularReadableFixtures.record(id, CellularReadableFixtures.Sample(0xb821, header, pdu, "", ""))
    }

    private fun epsProtected(type: Int, pdu: ByteArray) = bytes((type shl 4) or 7, 0x12, 0x34, 0x56, 0x78, 3) + pdu
    private fun gsProtected(type: Int, pdu: ByteArray) = bytes(0x7e, type, 0x12, 0x34, 0x56, 0x78, 3) + pdu
    private fun gsTransport(ul: Boolean, type: Int, payload: ByteArray) =
        bytes(0x7e, 0, if (ul) 0x67 else 0x68, type, 0, payload.size) + payload

    private fun sms(ul: Boolean): ByteArray {
        val tpdu = if (ul) bytes(1, 0, 2, 0x91, 0, 0, 4, 1, 0x58)
        else bytes(0, 2, 0x91, 0, 0, 4, 0x62, 0x11, 0x32, 0, 0, 0, 0, 1, 0x58)
        val rp = (if (ul) bytes(0, 1, 0, 2, 0x91, 0) else bytes(1, 1, 2, 0x91, 0, 0)) + bytes(tpdu.size) + tpdu
        return bytes(if (ul) 0x09 else 0x89, 1, rp.size) + rp
    }

    // UPER InformationTransfer choices, followed by one short NAS OCTET STRING.
    private fun transfer(prefix: String, nas: ByteArray): ByteArray {
        require(nas.size < 128)
        val bits = prefix + (bytes(nas.size) + nas).joinToString("") { (it.toInt() and 255).toString(2).padStart(8, '0') }
        return bits.chunked(8).map { it.padEnd(8, '0').toInt(2).toByte() }.toByteArray()
    }

    private fun assertFrameBytes(sample: Case, frame: ByteArray) {
        val input = ByteBuffer.wrap(frame)
        assertEquals(12, input.short.toInt())
        val nameLength = input.short.toInt()
        assertEquals(sample.dissector, ByteArray(nameLength).also(input::get).toString(Charsets.US_ASCII).trimEnd('\u0000'))
        assertEquals(35, input.short.toInt())
        assertEquals(4, input.short.toInt())
        assertEquals(sample.direction, input.int)
        assertEquals(0, input.int)
        assertArrayEquals(sample.pdu, ByteArray(input.remaining()).also(input::get))
    }

    private fun hasPath(node: JSONObject, path: List<String>): Boolean {
        val remaining = if (node.optString("filter") == path.first()) path.drop(1) else path
        if (remaining.isEmpty()) return true
        val children = node.optJSONArray("children") ?: return false
        return (0 until children.length()).any { hasPath(children.getJSONObject(it), remaining) }
    }

    private fun bytes(vararg values: Int) = values.map { it.toByte() }.toByteArray()
}
