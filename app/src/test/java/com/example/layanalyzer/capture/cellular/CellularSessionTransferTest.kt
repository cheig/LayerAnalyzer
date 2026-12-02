package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.*
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder.LITTLE_ENDIAN
import java.nio.file.Files
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

class CellularSessionTransferTest {
    @get:Rule val temp = TemporaryFolder()
    private val clock = LteFullFixtures.clock
    private val all = CellularMessageFilter.selectAll()
    private val catalog = CellularSubscriptionCatalog.bundled
    private val lteBytes = byteArrayOf(0x28, 0, 1)
    private val sipBytes = "REGISTER sip:reg.example.test SIP/2.0\r\nCall-ID: s14@example.test\r\nContent-Length: 0\r\n\r\n".encodeToByteArray()

    private fun repo() = CellularRawRepository(temp.newFolder(), temp.newFolder(), object : CellularRawIo() {
        override fun syncDirectory(directory: File) {}
    })

    private fun lte(id: Long = 1) = LteFullFixtures.record(id, channel = 9, pdu = lteBytes,
        time = clock.boottimeStartNanos + id * 1000).let {
        FullLogRecord(it.recordId, it.receivedBoottimeNanos, it.code, it.flags, it.backend, it.source,
            it.callbackBytes, catalog.byCode.getValue(it.code).single().numericSourceId)
    }

    private fun sip(id: Long = 2): FullLogRecord {
        val message = sipBytes + byteArrayOf(0)
        val header = ByteBuffer.allocate(17).order(LITTLE_ENDIAN).put(1).put(3, 1)
            .putShort(4, message.size.toShort()).putShort(6, message.size.toShort()).array()
        return callback(id, 0x156e, header + message)
    }

    private fun measurement(id: Long = 1): FullLogRecord {
        val body = ByteBuffer.allocate(72).order(LITTLE_ENDIAN).put(0, 4).put(1, 1).putShort(4, 6300)
            .putShort(6, (2 shl 6).toShort()).putInt(8, (157 shl 23) or 1680).putInt(40, (158 shl 23) or 1680)
        return callback(id, 0xb180, body.array())
    }

    private fun callback(id: Long, code: Int, body: ByteArray): FullLogRecord {
        val raw = ByteBuffer.allocate(12).order(LITTLE_ENDIAN).putShort((12 + body.size).toShort()).putShort(code.toShort()).array()
        return FullLogRecord(id, clock.boottimeStartNanos + id * 1000, code, 0, 2, 1, raw + body,
            catalog.byCode.getValue(code).single().numericSourceId)
    }

    private fun archive(repo: CellularRawRepository, vararg records: FullLogRecord): CellularRawManifest {
        val ids = records.map { catalog.byNumericId.getValue(it.numericSourceId!!).subscriptionId }.distinct()
        val request = CellularSubscriptionSelection.fromIds(ids)!!.resolveRequest()!!
        val id = "cell-full-${UUID.randomUUID()}"
        repo.create(cellularRawManifestForV5(id, 2, request, clock)).use { writer ->
            writer.capability(CellularV5Capability(request.subscriptions.map { CellularV5Subscription(it.numericSourceId, it.code, 1, 1001) }))
            records.forEach { writer.append(CellularV5LogRecord(it.recordId, it.receivedBoottimeNanos, it.code, it.flags,
                it.backend, it.source, it.numericSourceId!!, it.callbackBytes)) }
        }
        repo.recover(id)
        return CellularLteConversion(repo).convert(id)
    }

    @Test fun signalFormatsPreserveBytesAndFilteringKeepsTheArchive() {
        val repo = repo()
        val m = archive(repo, lte(), sip(), measurement(3))
        val exporter = CellularSessionExport(repo)
        val upper = ByteArrayOutputStream()
        assertEquals(2L, exporter.signal(m.captureId, CellularSignalFormat.UpperPdu, all, upper))
        val classic = classicFrames(upper.toByteArray(), 252)
        assertArrayEquals(lteBytes, classic[0].takeLast(lteBytes.size).toByteArray())
        assertArrayEquals(sipBytes, classic[1].takeLast(sipBytes.size).toByteArray())
        assertArrayEquals(classic[0], classicFrames(repo.readable(m.captureId).readBytes(), 252)[0])
        val gsmtap = ByteArrayOutputStream()
        assertEquals(1L, exporter.signal(m.captureId, CellularSignalFormat.Gsmtap, all, gsmtap))
        val tap = classicFrames(gsmtap.toByteArray(), 101).single()
        assertArrayEquals(byteArrayOf(2, 4, 13), tap.copyOfRange(28, 31))
        assertEquals(1, tap[40].toInt()) // LTE DL-DCCH GSMTAP subtype.
        assertArrayEquals(lteBytes, tap.copyOfRange(44, tap.size))
        val mixed = ByteArrayOutputStream()
        assertEquals(2L, exporter.signal(m.captureId, CellularSignalFormat.Mixed, all, mixed))
        val frames = mixedFrames(mixed.toByteArray())
        assertEquals(listOf(101, 252), frames.map { it.first })
        assertArrayEquals(tap, frames[0].second)
        assertArrayEquals(classic[1], frames[1].second)
        val filtered = File(temp.newFolder(), "filtered.pcapng")
        filtered.outputStream().use { output ->
            assertEquals(1L, exporter.signal(m.captureId, CellularSignalFormat.Mixed, CellularMessageFilter(setOf("-type/lte")), output))
        }
        CellularTimeline.validateModemExport(filtered, 1, null, null) {}
        assertEquals(252, mixedFrames(filtered.readBytes()).single().first)
        assertArrayEquals(classic[1], mixedFrames(filtered.readBytes()).single().second)
        assertEquals(m, repo.read(m.captureId))
    }

    @Test fun copiedBundleReopensWithoutSourceFilesAndPreservesCommittedBytes() {
        val source = repo()
        val original = archive(source, lte(), sip(), measurement(3))
        val bytes = bundle(source, original, mixed = true)
        val entries = unzip(bytes)
        assertEquals(listOf(101, 252), mixedFrames(entries.getValue("readable.pcapng")).map { it.first })
        val expected = source.readable(original.captureId).readBytes()
        source.purge(original.captureId)
        val target = repo()
        val imported = CellularSessionBundle(target).import(bytes.inputStream())
        assertEquals(original, imported)
        assertEquals(original.captureId, target.history().single().cellularRaw!!.captureId)
        assertArrayEquals(expected, target.readable(imported.captureId).readBytes())
        for ((name, content) in entries.filterKeys { it !in setOf("session.json", "readable.pcapng") }) {
            assertArrayEquals(content, target.asset(imported.captureId, name).readBytes())
        }
        assertEquals(listOf(1L), target.recordStatuses(imported.captureId, setOf(1L)).getValue(1).second)
        assertEquals(RawFailure.Binding, assertThrows(RawArchiveException::class.java) {
            CellularSessionBundle(target).import(bytes.inputStream())
        }.reason)
        assertEquals(imported, target.read(imported.captureId))

        // Opt-in fixture for a real DocumentsUI import/export walkthrough. This never
        // reads a device archive and must not overwrite a previous fixture.
        System.getenv("LAYANALYZER_CELLULAR_SAF_FIXTURE")?.takeIf { it.isNotBlank() }?.let { path ->
            Files.write(File(path).toPath(), bytes, CREATE_NEW)
        }
    }

    @Test fun zeroPduSessionExportsStructuredRowsAndReopensWithoutInventingPackets() {
        val source = repo()
        val m = archive(source, measurement())
        val exporter = CellularSessionExport(source)
        val output = ByteArrayOutputStream()
        assertEquals(0L, m.conversion.frameCount)
        assertEquals(0L, m.conversion.pduCount)
        assertEquals(3L, exporter.structured(m.captureId, all, output))
        val fields = output.toString("UTF-8").lineSequence().filter(String::isNotEmpty).map(::JSONObject).toList()
        assertEquals(listOf(0, 1, 2), fields.map { it.getInt("subrecordIndex") })
        val samples = fields[1].getJSONArray("fields")
        val rsrp = (0 until samples.length()).map(samples::getJSONObject).single { it.getString("name") == "rsrp" }
        assertEquals("dBm", rsrp.getString("unit"))
        assertEquals(m.captureId, fields[1].getString("captureId"))
        assertEquals(0L, exporter.structured(m.captureId, CellularMessageFilter(setOf("-type/lte")), ByteArrayOutputStream()))
        val zip = bundle(source, m, mixed = true)
        assertTrue(unzip(zip).keys.none { it.endsWith(".pcap") || it.endsWith(".pcapng") })
        val target = repo()
        val imported = CellularSessionBundle(target).import(zip.inputStream())
        assertEquals(m.structuredArtifacts, imported.structuredArtifacts)
        assertEquals(0, target.history().single().frameCount)
        assertArrayEquals(measurement().callbackBytes, target.page(m.captureId).single().callbackBytes)
    }

    @Test fun legacyV3BundleReopensTheOriginalLinkType() {
        val source = repo()
        val original = LteFullFixtures.manifest()
        source.create(original).use { writer ->
            writer.append(LteFullFixtures.record(channel = 9, pdu = lteBytes))
            writer.finish(LteFullFixtures.result(1, 1))
        }
        val converted = CellularLteConversion(source).convert(original.captureId)
        val target = repo()
        assertEquals(converted, CellularSessionBundle(target).import(bundle(source, converted).inputStream()))
        assertEquals(1, classicFrames(target.readable(original.captureId).readBytes(), 101).size)
    }

    @Test fun corruptMissingExtraAndCancelledTransfersNeverAppearInHistory() {
        val source = repo()
        val m = archive(source, lte(), sip(), measurement(3))
        val bytes = bundle(source, m)
        fun reject(mutated: ByteArray) {
            val target = repo()
            assertThrows(RawArchiveException::class.java) { CellularSessionBundle(target).import(mutated.inputStream()) }
            assertTrue(target.history().isEmpty())
            assertTrue(target.root.parentFile!!.listFiles()!!.none { it.name.startsWith("cellular-transfer-") })
        }
        reject(bytes.copyOf(bytes.size - 12))
        reject(zip(unzip(bytes).apply { put("../manifest.json", byteArrayOf(1)) }))
        reject(zip(unzip(bytes).apply { remove(m.conversionIndex!!.file) }))
        reject(zip(unzip(bytes).apply { getValue(m.rawSegments.first().file)[80] = 7 }))
        // Even a rehashed structured file cannot claim another callback's indexed row.
        reject(zip(unzip(bytes).apply {
            val name = m.structuredArtifacts.single().file
            val old = getValue(name)
            val text = java.util.zip.GZIPInputStream(old.inputStream()).reader().use { it.readText() }
            val changed = ByteArrayOutputStream().also { output ->
                java.util.zip.GZIPOutputStream(output).use {
                    it.write(text.replaceFirst(Regex("\"recordId\":\\d+"), "\"recordId\":9").encodeToByteArray())
                }
            }.toByteArray()
            assertFalse(old.contentEquals(changed))
            put(name, changed)
            val json = JSONObject(getValue("manifest.json").decodeToString())
            json.getJSONObject("cellular").getJSONArray("structuredArtifacts").getJSONObject(0)
                .put("sha256", sha(changed)).put("lengthBytes", changed.size)
            val manifest = json.toString().encodeToByteArray()
            put("manifest.json", manifest)
            put("session.json", JSONObject(getValue("session.json").decodeToString())
                .put("manifestSha256", sha(manifest)).toString().encodeToByteArray())
        }))
        val target = repo()
        var checks = 0
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
            CellularSessionBundle(target).import(bytes.inputStream()) { ++checks >= 9 }
        }.reason)
        assertTrue(target.ids().isEmpty())
        assertEquals(m, source.read(m.captureId))
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun standaloneMixedFileReopensInTshark() {
        val tshark = System.getenv("LAYANALYZER_TSHARK")
        assumeTrue(!tshark.isNullOrBlank() && File(tshark).isFile)
        val source = repo()
        val m = archive(source, lte(), sip())
        val file = File(temp.newFolder(), "independent.pcapng")
        file.outputStream().use { CellularSessionExport(source).signal(m.captureId, CellularSignalFormat.Mixed, all, it) }
        source.purge(m.captureId)
        val stdout = File(file.parentFile, "stdout.txt")
        val process = ProcessBuilder(tshark!!, "-r", file.path, "-T", "fields", "-e", "frame.number", "-e", "frame.protocols")
            .redirectOutput(stdout).redirectError(File(file.parentFile, "stderr.txt")).start()
        try {
            assertTrue(process.waitFor(30, TimeUnit.SECONDS))
            assertEquals(0, process.exitValue())
            val lines = stdout.readLines()
            assertEquals(2, lines.size)
            assertTrue(lines[0], lines[0].contains("gsmtap") && lines[0].contains(Regex("lte[-_]rrc")))
            assertTrue(lines[1], lines[1].endsWith("sip"))
        } finally { process.destroyForcibly() }
    }

    private fun classicFrames(bytes: ByteArray, link: Int): List<ByteArray> {
        val data = ByteBuffer.wrap(bytes).order(LITTLE_ENDIAN)
        assertEquals(link, data.getInt(20))
        data.position(24)
        return buildList {
            while (data.hasRemaining()) {
                data.long
                val length = data.int
                assertEquals(length, data.int)
                add(ByteArray(length).also(data::get))
            }
        }
    }

    private fun mixedFrames(bytes: ByteArray): List<Pair<Int, ByteArray>> {
        val data = ByteBuffer.wrap(bytes).order(LITTLE_ENDIAN)
        val links = mutableListOf<Int>()
        return buildList {
            while (data.hasRemaining()) {
                val start = data.position()
                val type = data.int
                val length = data.int
                when (type) {
                    1 -> links += data.short.toInt()
                    6 -> {
                        val link = links[data.int]
                        data.long // timestamp high/low
                        val captured = data.int
                        assertEquals(captured, data.int)
                        add(link to ByteArray(captured).also(data::get))
                    }
                }
                assertEquals(length, data.getInt(start + length - 4))
                data.position(start + length)
            }
        }
    }

    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    private fun bundle(repo: CellularRawRepository, m: CellularRawManifest, mixed: Boolean = false) = ByteArrayOutputStream()
        .also { CellularSessionBundle(repo).export(m.captureId, it, mixed) }.toByteArray()
    private fun unzip(bytes: ByteArray): MutableMap<String, ByteArray> = ZipInputStream(bytes.inputStream()).use { input ->
        linkedMapOf<String, ByteArray>().apply {
            while (true) put(input.nextEntry?.name ?: break, input.readBytes())
        }
    }
    private fun zip(entries: Map<String, ByteArray>): ByteArray = ByteArrayOutputStream().also { bytes ->
        ZipOutputStream(bytes).use { output -> entries.forEach { (name, value) ->
            output.putNextEntry(ZipEntry(name)); output.write(value); output.closeEntry()
        } }
    }.toByteArray()
}
