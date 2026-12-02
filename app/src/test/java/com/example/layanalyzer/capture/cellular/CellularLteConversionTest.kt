package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.*
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder

class CellularLteConversionTest {
    @get:Rule val temporary = TemporaryFolder()
    private open class TestIo : CellularRawIo() {
        override fun syncDirectory(directory: File) {}
        override fun fileKey(file: File, attributes: java.nio.file.attribute.BasicFileAttributes): Any =
            attributes.fileKey() ?: file.canonicalPath
    }
    private fun repo(io: CellularRawIo = TestIo()) = CellularRawRepository(temporary.newFolder(), temporary.newFolder(), io)
    private fun save(r: CellularRawRepository, records: List<FullLogRecord>, clock: RawClock = LteFullFixtures.clock,
                     segmentLimit: Long = CellularRawLimits.SEGMENT): CellularRawManifest {
        val m = LteFullFixtures.manifest(clock)
        return r.create(m, segmentLimit).use { w ->
            records.forEach(w::append); w.finish(LteFullFixtures.result(records.size.toLong(), records.lastOrNull()?.recordId ?: 0))
        }
    }
    private fun records() = LteFullFixtures.samples.mapIndexed { i, s -> LteFullFixtures.record(i + 1L, s.channel.v30Number, s.pdu) }
    private fun index(r: CellularRawRepository, m: CellularRawManifest) = r.asset(m.captureId, m.conversionIndex!!.file)
        .readLines().drop(1).map(::JSONObject)
    private fun packet(file: File): List<ByteArray> {
        val b = ByteBuffer.wrap(file.readBytes()).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(0xa1b2c3d4.toInt(), b.int); assertEquals(65535, b.getInt(16)); assertEquals(101, b.getInt(20))
        b.position(24)
        val result = mutableListOf<ByteArray>()
        while (b.hasRemaining()) {
            b.long
            val included = b.int; assertEquals(included, b.int)
            result += ByteArray(included).also(b::get)
        }
        return result
    }

    @Test fun conversionCommitInvalidatesRawOnlyPageCheckpoints() {
        val r = repo()
        val original = save(r, records())
        assertEquals(records().take(2).map { it.recordId }, r.page(original.captureId, limit = 2).map { it.recordId })
        val validations = r.pageIndexValidationCount

        val converted = CellularLteConversion(r).convert(original.captureId)
        val page = r.pageWithStatuses(converted.captureId, limit = 2)

        assertEquals(validations + 1, r.pageIndexValidationCount)
        assertEquals(RawRecordStatus.Converted to listOf(1L), page.statuses.getValue(1L))
        assertEquals(validations + 1, r.pageIndexValidationCount)

        val replacement = CellularLteConversion(r, 65575).convert(original.captureId)
        assertNotEquals(converted.conversionIndex!!.file, replacement.conversionIndex!!.file)
        assertNotEquals(converted.decodedArtifacts, replacement.decodedArtifacts)
        assertEquals(page.statuses, r.pageWithStatuses(replacement.captureId, limit = 2).statuses)
        assertEquals(validations + 2, r.pageIndexValidationCount)
    }

    @Test fun readableHistoryUsesAllSegmentsAndKeepsIndexReasons() {
        val r = repo()
        val inputs = (1..3).map { LteFullFixtures.record(it.toLong(), pdu = ByteArray(65491)) } +
            LteFullFixtures.record(4, version = 31)
        val original = save(r, inputs, segmentLimit = 65700)
        val m = CellularLteConversion(r, 65575).convert(original.captureId)
        val readable = r.readable(m.captureId)
        assertEquals(3, packet(readable).size)
        assertEquals(m.captureId, CellularRawRepository.captureIdForFile(readable))
        assertEquals(m.captureId, CellularRawRepository.captureIdForFile(r.asset(m.captureId, "manifest.json")))
        assertNull(CellularRawRepository.captureIdForFile(File(temporary.root, "ordinary.pcap")))
        val statuses = r.recordStatuses(m.captureId, setOf(1L, 4L))
        assertEquals(RawRecordStatus.Converted to listOf(1L), statuses[1])
        assertEquals(RawRecordStatus.UnsupportedVersion to emptyList<Long>(), statuses[4])
        CaptureFileAccess.retain(readable).use {
            assertEquals(RawFailure.InUse, assertThrows(RawArchiveException::class.java) { r.purge(m.captureId) }.reason)
            assertEquals(RawFailure.InUse, assertThrows(RawArchiveException::class.java) { CellularLteConversion(r).convert(m.captureId) }.reason)
        }
        assertEquals(original.rawSegments, r.read(m.captureId).rawSegments)
        r.purge(m.captureId)
        assertFalse(readable.exists())
    }

    @Test fun readableRejectsDamagedDerivativesAndUnknownOnlyWithoutChangingRaw() {
        val r = repo()
        val original = save(r, records())
        val m = CellularLteConversion(r).convert(original.captureId)
        val file = r.asset(m.captureId, m.decodedArtifacts.single().segments.single().file)
        RandomAccessFile(file, "rw").use { it.seek(60); it.write(42) }
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) { r.readable(m.captureId) }.reason)
        assertEquals(true, r.read(m.captureId).rawComplete)
        val other = save(r, listOf(LteFullFixtures.record(version = 255)))
        CellularLteConversion(r).convert(other.captureId)
        assertThrows(RawArchiveException::class.java) { r.readable(other.captureId) }
        assertEquals(RawRecordStatus.UnsupportedVersion, r.recordStatuses(other.captureId, setOf(1))[1]!!.first)
        val ref = m.conversionIndex!!
        r.asset(m.captureId, ref.file).appendText("synthetic-secret")
        val error = assertThrows(RawArchiveException::class.java) { r.recordStatuses(m.captureId, setOf(1)) }
        assertFalse(error.toString().contains("synthetic-secret"))
    }

    @Test fun cancelledReadableMergeDoesNotReplaceExistingReadableFile() {
        val r = repo(); val m = save(r, records())
        CellularLteConversion(r).convert(m.captureId)
        val file = r.readable(m.captureId)
        val original = file.readBytes()
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) { r.readable(m.captureId) { true } }.reason)
        assertArrayEquals(original, file.readBytes())
    }

    @Test fun archiveToPcapAndIndexKeepsUnknownRecordsAndActualSubtypes() {
        val r = repo()
        val input = records() + listOf(LteFullFixtures.record(8, version = 31), LteFullFixtures.record(9, channel = 99),
            LteFullFixtures.record(10, fragment = 1), LteFullFixtures.record(11, declaredLength = 2))
        val original = save(r, input)
        val m = CellularLteConversion(r).convert(original.captureId)
        assertEquals(original.rawSegments, m.rawSegments); assertEquals(true, m.rawComplete)
        assertTrue(m.conversionComplete); assertEquals(11L, m.conversion.processedRecords)
        assertEquals(7L, m.conversion.frameCount); assertEquals(7L, m.conversion.convertedRecords); assertEquals(4L, m.undecodedRecords)
        val actual = packet(r.asset(m.captureId, m.decodedArtifacts.single().segments.single().file))
        LteFullFixtures.samples.zip(actual).forEach { (s, frame) ->
            assertArrayEquals(s.pdu, frame.copyOfRange(44, frame.size)); assertEquals(s.channel.subtype, frame[40])
        }
        val lines = index(r, m)
        assertEquals(listOf("unsupported_version", "unsupported_channel", "fragment_incomplete", "truncated_by_source"),
            lines.drop(7).map { it.getString("status") })
        lines.take(7).forEachIndexed { i, line ->
            assertEquals(i + 1L, line.getLong("recordId"))
            val pdu = line.getJSONArray("pdus").getJSONObject(0)
            assertEquals(i + 1L, pdu.getLong("pduId"))
            assertEquals(i + 1L, pdu.getJSONArray("frames").getJSONObject(0).getLong("frame"))
        }
        assertTrue(lines.drop(7).all { it.getJSONArray("pdus").length() == 0 })
        input.zip(r.page(m.captureId)).forEach { (a, b) -> assertArrayEquals(a.callbackBytes, b.callbackBytes) }
        assertEquals(m, r.read(m.captureId)); assertEquals(7, r.history().single().frameCount)
    }

    @Test fun noPcapForEmptyOrEntirelyUndecodedInputAndTimeOverflow() {
        val r = repo()
        for (input in listOf(emptyList(), listOf(LteFullFixtures.record(version = 255)), listOf(LteFullFixtures.record()))) {
            val original = save(r, input, RawClock(Long.MAX_VALUE, 100))
            val progress = mutableListOf<Long?>()
            val m = CellularLteConversion(r).convert(original.captureId, onProgress = { progress += it })
            assertEquals(listOf<Long?>(null), progress)
            assertTrue(m.conversionComplete); assertTrue(m.decodedArtifacts.isEmpty())
            assertEquals(input.size.toLong(), m.undecodedRecords); assertEquals(input.size, index(r, m).size)
            assertEquals(input.size.toLong(), m.archived)
            if (input.singleOrNull()?.callbackBytes?.get(12) == 30.toByte())
                assertEquals("resource_limit", index(r, m).single().getString("status"))
        }
    }

    @Test fun recordIdsAreNotFrameNumbersAndRepeatedPdusAreNotDeduplicated() {
        val r = repo(); val m = save(r, listOf(LteFullFixtures.record(2), LteFullFixtures.record(5)))
        val converted = CellularLteConversion(r).convert(m.captureId)
        assertEquals(false, converted.rawComplete); assertEquals(m.missingRanges, converted.missingRanges)
        assertEquals(listOf(2L, 5L), index(r, converted).map { it.getLong("recordId") })
        assertEquals(2L, converted.conversion.frameCount)
        val bytes = r.asset(m.captureId, converted.decodedArtifacts.single().segments.single().file).readBytes()
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(2469, b.getInt(28))
    }

    @Test fun wholePduRotationAndMultipleRawSegmentsUseGlobalFrameNumbers() {
        val r = repo()
        val input = (1..3).map { LteFullFixtures.record(it.toLong(), pdu = ByteArray(65491)) }
        val m = save(r, input, segmentLimit = 65700)
        val converted = CellularLteConversion(r, 65575).convert(m.captureId)
        assertEquals(3, m.rawSegments.size)
        val segments = converted.decodedArtifacts.single().segments
        assertEquals(listOf(1L, 2L, 3L), segments.map { it.firstGlobalFrame })
        assertEquals(listOf(65575L, 65575L, 65575L), segments.map { it.lengthBytes })
        segments.forEach { assertEquals(65535, packet(r.asset(m.captureId, it.file)).single().size) }
    }

    @Test fun cancelFirstConversionOrReplacementPreservesRawAndPreviousGeneration() {
        val r = repo(); val original = save(r, records())
        var calls = 0
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
            CellularLteConversion(r).convert(original.captureId) { ++calls == 4 }
        }.reason)
        assertEquals("cancelled", r.read(original.captureId).conversion.state)
        assertEquals(original.rawSegments, r.read(original.captureId).rawSegments)
        val complete = CellularLteConversion(r).convert(original.captureId)
        val hash = LacdArchive.sha256(r.asset(original.captureId, complete.conversionIndex!!.file))
        calls = 0
        assertThrows(RawArchiveException::class.java) { CellularLteConversion(r).convert(original.captureId) { ++calls == 4 } }
        assertEquals(complete, r.read(original.captureId))
        assertEquals(hash, LacdArchive.sha256(r.asset(original.captureId, complete.conversionIndex.file)))
        val next = CellularLteConversion(r).convert(original.captureId)
        assertNotEquals(complete.conversionIndex.file, next.conversionIndex!!.file)
        assertEquals(complete.rawSegments, next.rawSegments)
    }

    @Test fun v3ReconversionReportsRecordBatchesAndVerificationBeforeCommit() {
        val r = repo()
        val input = (1..600).map { LteFullFixtures.record(it * 2L, version = if (it % 2 == 0) 30 else 31) }
        val original = save(r, input)
        assertEquals(3, original.schemaVersion)
        val conversion = CellularLteConversion(r)
        val previous = conversion.convert(original.captureId)
        val progress = mutableListOf<Long?>()

        val replacement = conversion.convert(original.captureId, onProgress = {
            progress += it
            assertEquals(previous, r.read(original.captureId))
        })

        assertEquals(listOf(256L, 512L, null), progress)
        assertTrue(replacement.conversionComplete)
        assertEquals(600L, replacement.conversion.processedRecords)
        assertEquals(300L, replacement.conversion.frameCount)
        assertEquals(original.rawSegments, replacement.rawSegments)
        assertNotEquals(previous.conversionIndex!!.file, replacement.conversionIndex!!.file)
        assertEquals(replacement, r.read(original.captureId))
    }

    @Test fun v3CancelAfterFirstBatchDiscardsStagingAndRetainsRaw() {
        val r = repo()
        val original = save(r, (1..600).map { LteFullFixtures.record(it.toLong()) })
        val dir = r.directory(original.captureId)
        val names = dir.list()!!.toSet()
        val progress = mutableListOf<Long?>()

        val error = assertThrows(RawArchiveException::class.java) {
            CellularLteConversion(r).convert(original.captureId, onProgress = { progress += it },
                cancelled = { progress.isNotEmpty() })
        }

        assertEquals(RawFailure.Cancelled, error.reason)
        assertEquals(listOf(256L), progress)
        val saved = r.read(original.captureId)
        assertEquals("cancelled", saved.conversion.state)
        assertEquals(original.rawSegments, saved.rawSegments)
        assertEquals(original.rawComplete, saved.rawComplete)
        assertNull(saved.conversionIndex)
        assertEquals(names, dir.list()!!.toSet())
    }

    @Test fun v3CancelDuringVerificationKeepsPreviousGenerationReadable() {
        val r = repo()
        val original = save(r, records())
        val conversion = CellularLteConversion(r)
        val previous = conversion.convert(original.captureId)
        val readable = r.readable(original.captureId)
        val dir = r.directory(original.captureId)
        val hashes = dir.listFiles()!!.associate { it.name to LacdArchive.sha256(it) }
        val progress = mutableListOf<Long?>()
        var verificationChecks = 0

        val error = assertThrows(RawArchiveException::class.java) {
            conversion.convert(original.captureId, onProgress = { progress += it },
                cancelled = { progress.isNotEmpty() && ++verificationChecks == 2 })
        }

        assertEquals(RawFailure.Cancelled, error.reason)
        assertEquals(listOf<Long?>(null), progress)
        assertEquals(previous, r.read(original.captureId))
        assertEquals(hashes, dir.listFiles()!!.associate { it.name to LacdArchive.sha256(it) })
        assertEquals(readable, r.readable(original.captureId))
        assertEquals(records().size, packet(readable).size)
    }

    @Test fun damagedInputAndIoFailuresNeverPublishPartialOutput() {
        var fail = false
        val io = object : TestIo() {
            override fun syncManifest(file: FileOutputStream) {
                if (fail) throw IOException("synthetic-sensitive-sentinel")
                super.syncManifest(file)
            }
        }
        val r = repo(io); val m = save(r, records())
        val previous = CellularLteConversion(r).convert(m.captureId)
        fail = true
        val error = assertThrows(RawArchiveException::class.java) { CellularLteConversion(r).convert(m.captureId) }
        assertFalse(error.toString().contains("synthetic-sensitive-sentinel")); assertEquals(previous, r.read(m.captureId))
        fail = false
        RandomAccessFile(r.asset(m.captureId, m.rawSegments.single().file), "rw").use { it.seek(100); it.write(42) }
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) { CellularLteConversion(r).convert(m.captureId) }.reason)
        assertEquals(previous.copy(rawComplete = false), r.read(m.captureId))
    }

    @Test fun outputReadbackDetectsMutationBeforeManifestSwitch() {
        var mutate = false
        val io = object : TestIo() {
            override fun syncDirectory(directory: File) {
                if (mutate) directory.listFiles()!!.firstOrNull { it.extension == "pcap" }?.let { f ->
                    RandomAccessFile(f, "rw").use { it.seek(60); it.write(123) }
                    mutate = false
                }
            }
        }
        val r = repo(io); val original = save(r, records()); mutate = true
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) {
            CellularLteConversion(r).convert(original.captureId)
        }.reason)
        val m = r.read(original.captureId)
        assertEquals("failed", m.conversion.state); assertTrue(m.decodedArtifacts.isEmpty()); assertNull(m.conversionIndex)
        assertEquals(original.rawComplete, m.rawComplete)
        assertEquals(original.rawSegments, m.rawSegments)
    }

    @Test fun directorySyncFailureAfterManifestRenameDoesNotDeleteReferencedAssets() {
        var fail = false
        val io = object : TestIo() {
            override fun syncDirectory(directory: File) {
                if (fail && File(directory, "manifest.json").readText().contains("\"state\":\"complete\"")) throw IOException()
            }
        }
        val r = repo(io); val original = save(r, records()); fail = true
        assertThrows(RawArchiveException::class.java) { CellularLteConversion(r).convert(original.captureId) }
        val saved = r.read(original.captureId)
        assertTrue(saved.conversionComplete); assertEquals(7, index(r, saved).size)
        saved.decodedArtifacts.single().segments.forEach { assertEquals(it.sha256, LacdArchive.sha256(r.asset(saved.captureId, it.file))) }
    }

    @Test fun quotaAndOwnershipPreventConversionWithoutChangingRaw() {
        val r = repo(); val original = save(r, records())
        CaptureFileAccess.retain(r.directory(original.captureId)).use {
            assertEquals(RawFailure.InUse, assertThrows(RawArchiveException::class.java) { CellularLteConversion(r).convert(original.captureId) }.reason)
        }
        val budgetFile = File(r.directory(original.captureId), "budget-test.bin")
        RandomAccessFile(budgetFile, "rw").use { it.setLength(CellularRawLimits.SESSION) }
        assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) { CellularLteConversion(r).convert(original.captureId) }.reason)
        assertEquals(original.rawSegments, r.read(original.captureId).rawSegments)
        assertTrue(r.read(original.captureId).decodedArtifacts.isEmpty())
    }

    @Test fun contentIsNotAWhitelistAndSensitiveSentinelStaysOutOfMetadata() {
        val r = repo()
        val sentinel = "SYNTHETIC-IDENTITY-AUTHORIZATION-NOT-A-REAL-USER"
        val bytes = sentinel.toByteArray(Charsets.US_ASCII)
        val original = save(r, listOf(LteFullFixtures.record(channel = 9, pdu = bytes)))
        val converted = CellularLteConversion(r).convert(original.captureId)
        assertEquals(1L, converted.conversion.frameCount)
        val frame = packet(r.asset(original.captureId, converted.decodedArtifacts.single().segments.single().file)).single()
        assertArrayEquals(bytes, frame.copyOfRange(44, frame.size))
        assertFalse(r.asset(original.captureId, "manifest.json").readText().contains(sentinel))
        assertFalse(r.asset(original.captureId, converted.conversionIndex!!.file).readText().contains(sentinel))
    }

    @Test fun interruptedConversionReclaimsOrphansBeforeStartingANewGeneration() {
        val r = repo(); val original = save(r, records())
        r.store(original.copy(conversion = RawConversion("running", LteRrcRecord.PARSER_VERSION, original.archived)))
        val orphan = File(r.directory(original.captureId), "decoded-0001-0001.pcap.partial").apply { writeBytes(byteArrayOf(1, 2, 3)) }
        assertNull(r.recoverAtStartup().single().second)
        val recovered = r.read(original.captureId)
        assertEquals("failed", recovered.conversion.state); assertEquals(original.rawComplete, recovered.rawComplete)
        assertFalse(orphan.exists())
        val converted = CellularLteConversion(r).convert(original.captureId)
        assertEquals("decoded-0001", converted.decodedArtifacts.single().id)
        assertFalse(orphan.exists())
    }

    @Test fun assetReferenceLimitStopsBeforeCreatingAnUnreferencedPcap() {
        val r = repo()
        val input = (1..127).map { LteFullFixtures.record(it.toLong()) }
        val m = save(r, input, segmentLimit = 140)
        assertEquals(127, m.rawSegments.size)
        assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) { CellularLteConversion(r).convert(m.captureId) }.reason)
        assertEquals(m.rawSegments, r.read(m.captureId).rawSegments)
        assertTrue(r.directory(m.captureId).listFiles()!!.none { it.name.startsWith("decoded-") })
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun desktopDecodesEverySyntheticChannelWithUnchangedPduAndValidChecksums() {
        val tshark = System.getenv("CELLULAR_TSHARK"); assumeNotNull(tshark)
        val r = repo(); val m = CellularLteConversion(r).convert(save(r, records()).captureId)
        val file = r.asset(m.captureId, m.decodedArtifacts.single().segments.single().file)
        LteFullFixtures.samples.forEachIndexed { i, sample ->
            val filter = "frame.number == ${i + 1} && ${sample.field} && !_ws.malformed && " +
                "gsmtap.uplink == ${if (sample.channel.uplink) 1 else 0} && ip.checksum.status == 1 && udp.checksum.status == 1"
            val process = ProcessBuilder(tshark, "-n", "-r", file.path, "-o", "ip.check_checksum:TRUE", "-o", "udp.check_checksum:TRUE",
                "-Y", filter, "-T", "fields", "-e", "udp.payload").redirectErrorStream(true).start()
            val text = process.inputStream.bufferedReader().use { it.readText().trim() }
            assertEquals(0, process.waitFor()); assertTrue("Missing channel ${sample.channel}: $text", text.length >= 32)
            val payload = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            assertArrayEquals(sample.pdu, payload.copyOfRange(16, payload.size))
        }
    }
}
