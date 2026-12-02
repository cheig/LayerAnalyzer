package com.example.layanalyzer

import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.CaptureOwnership
import com.example.layanalyzer.capture.RawPcapWriter
import com.example.layanalyzer.capture.cellular.InstalledProbe
import com.example.layanalyzer.capture.cellular.EpsNasCandidate
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.DataInputStream
import java.io.File
import java.util.concurrent.TimeUnit

class CellularEpsAcceptanceTest {
    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    // Independent receiver allowlist, checked before even creating a private temporary file.
    // Entries are the entire permitted PDU, not just a protocol discriminator/message type.
    private val permitted = listOf(listOf(0x0201d9), listOf(0x0201da), listOf(0x0754), listOf(0x074a, 0x0751))

    @Test fun syntheticPlainNas() {
        permitted.forEachIndexed { slot, values -> values.forEach { decode(slot, unpack(slot, it)) } }
    }

    @Test fun targetPlainNas() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("epsWindow") == "consented")
        assertTrue("Requires acceptance APK on target ROM", InstalledProbe.available && BuildConfig.CELLULAR_EPS_ACCEPTANCE)
        assertTrue("Another capture owns the session", CaptureOwnership.acquire(this))
        try {
            val entry = InstalledProbe.executable(instrumentation.targetContext)
            val process = ProcessBuilder("/system/bin/su", "-c", "exec /system/bin/env -i PATH=/system/bin " +
                "LD_LIBRARY_PATH=/vendor/lib64 /system/bin/linker64 '$entry' eps-acceptance")
                .redirectError(File("/dev/null")).start()
            try {
                process.outputStream.write('E'.code)
                process.outputStream.flush()
                assertTrue("No terminal report", process.waitFor(90, TimeUnit.SECONDS))
                assertEquals("Authorization, subscription or cleanup failed", 0, process.exitValue())
                DataInputStream(process.inputStream).use { input ->
                    assertEquals(0x45505301, input.readInt()) // EPS, version 1
                    val mask = input.readUnsignedByte()
                    assertTrue(mask in 1..15)
                    var decoded = 0
                    repeat(4) { slot ->
                        val subscribed = mask and (1 shl slot) != 0
                        val received = input.readInt().toLong() and 0xffffffffL
                        val sample = input.readInt()
                        if (!subscribed) assertTrue(received == 0L && sample == 0)
                        val verified = if (sample != 0) {
                            val size = if (slot < 2) 3 else 2
                            assertTrue(received > 0 && sample ushr 24 == size)
                            if (size == 2) assertTrue(sample and 255 == 0)
                            val nas = (sample and 0xffffff) ushr (8 * (3 - size))
                            val item = decode(slot, unpack(slot, nas))
                            decoded++
                            item.id
                        } else "none"
                        instrumentation.sendStatus(0, Bundle().apply { putString("epsSlot$slot",
                            "subscribed=$subscribed received=$received verified=${sample != 0} item=$verified") })
                    }
                    assertEquals(-1, input.read())
                    assertEquals("Incomplete matrix; silence does not establish lack of support", 4, decoded)
                }
            } finally {
                process.outputStream.close() // EOF also ends the helper window if the test was interrupted
                if (!process.waitFor(3, TimeUnit.SECONDS)) process.destroyForcibly()
                process.inputStream.close()
            }
        } finally { CaptureOwnership.release(this) }
    }

    private fun unpack(slot: Int, word: Int): ByteArray {
        assertTrue("Sample outside privacy allowlist", word in permitted[slot])
        return if (slot < 2) byteArrayOf((word ushr 16).toByte(), (word ushr 8).toByte(), word.toByte())
            else byteArrayOf((word ushr 8).toByte(), word.toByte())
    }

    private fun decode(slot: Int, pdu: ByteArray): EpsNasCandidate {
        val item = requireNotNull(EpsNasCandidate.classify(slot, pdu))
        val uplink = slot % 2
        val frame = item.verificationFrame()
        NativeTestSupport.awaitApplicationEngine()
        val file = File.createTempFile("eps-", ".pcap", instrumentation.targetContext.cacheDir)
        try {
            RawPcapWriter(file.outputStream()).use { it.writeHeader(); it.writePacket(0L, frame, frame.size) }
            val handle = NativeEngine.openFile(file.path, null)
            assertTrue(handle != 0L)
            try {
                assertEquals(1, NativeEngine.getFrameCount(handle))
                val family = if (slot < 2) "esm" else "emm"
                val filter = "gsmtap.type == 0x12 && gsmtap.uplink == $uplink && " +
                    "nas_eps.nas_msg_${family}_type == ${pdu.last().toInt() and 255} && !_ws.malformed"
                val result = JSONObject(NativeEngine.applyDisplayFilter(handle, filter))
                assertTrue(result.getBoolean("success"))
                assertEquals(1, result.getInt("count"))
                val actual = NativeEngine.getPacketBytes(handle, 0)
                assertTrue(actual.size == 44 + pdu.size && actual.copyOfRange(44, actual.size).contentEquals(pdu))
            } finally { NativeEngine.closeFile(handle) }
        } finally { assertTrue("Temporary capture not removed", file.delete()) }
        return item
    }
}
