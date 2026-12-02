package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.capture.CaptureOwnership
import com.example.layanalyzer.data.*
import com.example.layanalyzer.model.matchesHistory
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.zip.CRC32
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.experimental.categories.Category
import org.junit.rules.TemporaryFolder

class CellularRawArchiveTest {
    @get:Rule val temporary = TemporaryFolder()
    private val id = "cell-full-00112233-4455-6677-8899-aabbccddeeff"
    private val clock = RawClock(1700000000000, 100)
    private val io = object : CellularRawIo() {
        override fun syncDirectory(directory: File) {}
        // Windows NIO omits fileKey; fixtures use path identity and still verify all file stamps.
        override fun fileKey(file: File, attributes: java.nio.file.attribute.BasicFileAttributes): Any =
            attributes.fileKey() ?: file.canonicalPath
    }
    private fun repo(storage: CellularRawIo = io): CellularRawRepository {
        val noBackup = File(temporary.root, "noBackup").apply { mkdirs() }
        return CellularRawRepository(noBackup, File(temporary.root, "captures"), storage)
    }
    private fun manifest(items: List<CellularFullItem> = listOf(CellularFullItem.Lte)) = CellularRawManifest(id, 2, items, clock,
        subscriptionResults = items.flatMap { it.codes }.map { FullSubscription(it, 1, 1001) })
    private fun record(id: Long = 1, size: Int = 40, code: Int = 0xb0c0, time: Long = 1000): FullLogRecord {
        val raw = fullRaw(size).apply { fullBuffer().putShort(2, code.toShort()) }
        return FullLogRecord(id, time, code, if (size < 12) 1 else 0, 2, 0, raw)
    }
    private fun result(n: Long, lastId: Long = n, dropped: Long = lastId - n, trustworthy: Boolean = true): CellularFullResult {
        val h = FullCounters(n + dropped, 0, 0, lastId, lastId, 1, 72,
            listOf(FullCodeCounters(0xb0c0, n + dropped, 0, 0, dropped, 0, n, n, 0, 0)))
        val end = FullEnd(FullEndReason.UserStop, FullCleanup.Ok, FullCleanup.Ok, FullCleanup.Ok, true, lastId, lastId)
        return CellularFullResult(n, 0, FullCapability(listOf(FullSubscription(0xb0c0, 1, 1001))), h.takeIf { trustworthy },
            end.takeIf { trustworthy }, trustworthy, true)
    }
    private fun finishOne(r: CellularRawRepository = repo()): CellularRawManifest = r.create(manifest()).use { w ->
        w.append(record()); w.finish(result(1))
    }
    private fun decode(text: String) = CellularRawManifestCodec.decode(id, text)
    private fun expectInvalid(text: String) { assertThrows(RawArchiveException::class.java) { decode(text) } }


    private fun v5Manifest(): CellularRawManifest {
        val source = CellularSubscriptionCatalog.bundled.byNumericId.getValue(101) // EV-DO HDR Pilot Sets, raw-only
        assertFalse(CellularFullItem.entries.any { source.code in it.codes })
        assertEquals("not_implemented", source.parserState)
        val request = CellularSubscriptionSelection.fromIds(listOf(source.subscriptionId))!!.resolveRequest()!!
        return cellularRawManifestForV5(id, 2, request, clock)
    }

    private fun capability(source: RawSubscriptionSnapshot) =
        CellularV5Capability(listOf(CellularV5Subscription(source.numericSourceId, source.code, 1, 1001)))

    private fun v5Record(source: RawSubscriptionSnapshot, recordId: Long = 1): CellularV5LogRecord {
        val bytes = ByteArray(40) { (it * 19).toByte() }
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putShort(40).putShort(source.code.toShort())
        return CellularV5LogRecord(recordId, 1000 + recordId, source.code, 0, 2, 7, source.numericSourceId, bytes)
    }

    @Test fun manifestV4RoundTripsUnknownParserSourceAndRecoversRawOnlyRecord() {
        val manifest = v5Manifest()
        val source = manifest.subscriptionSnapshot.single()
        val encoded = CellularRawManifestCodec.encode(manifest)
        assertTrue(encoded.contains("\"schemaVersion\":4"))
        assertTrue(encoded.contains("\"catalogSha256\":\"${CellularSubscriptionCatalog.bundled.sha256}\""))
        expectInvalid(encoded.replace("\"schemaVersion\":4", "\"schemaVersion\":4294967300"))
        val wrongRequest = JSONObject(encoded)
        wrongRequest.getJSONObject("cellular").getJSONArray("requestedSubscriptions").getJSONObject(0).put("code", 1)
        expectInvalid(wrongRequest.toString())
        val decoded = decode(encoded)
        assertEquals(4, decoded.schemaVersion)
        assertEquals(listOf(source.subscriptionId), decoded.selectedSourceIds)
        assertTrue(decoded.activeCodes.isEmpty())
        assertEquals(source.parserId, decoded.subscriptionSnapshot.single().parserId)
        assertEquals("unknown", decoded.device.baseband)

        val repository = repo()
        val callback = v5Record(source)
        repository.create(decoded).use { writer ->
            writer.capability(capability(source))
            writer.append(callback)
        }
        val recovered = repository.recover(id)
        assertEquals(1L, recovered.archived)
        assertEquals(4, repository.read(id).schemaVersion)
        assertEquals(source.code, recovered.activeCodes.single())
        val saved = repository.page(id).single()
        assertEquals(source.numericSourceId, saved.numericSourceId)
        assertEquals(7, saved.source)
        assertArrayEquals(callback.callbackBytes, saved.callbackBytes)
        assertFalse(recovered.complete)
        assertNull(recovered.rawComplete)
    }

    @Test fun v5FinalCountersAndRawOnlyHistoryUseSourceSnapshot() {
        val repository = repo()
        val m = v5Manifest().copy(catalogVersion = 99, catalogSha256 = "9".repeat(64))
        val source = m.subscriptionSnapshot.single()
        repository.create(m).use { writer ->
            assertThrows(RawArchiveException::class.java) {
                writer.capability(CellularV5Capability(listOf(CellularV5Subscription(source.numericSourceId, 1, 1, 1001))))
            }
            writer.capability(capability(source))
            writer.append(v5Record(source))
            val counters = CellularV5Counters(1, 0, 0, 1, 1, 1, 40,
                listOf(CellularV5SourceCounters(source.numericSourceId, 1, 0, 0, 0, 0, 1, 1, 0, 0)))
            val complete = writer.finishV5(1, 0, counters, CellularV5End(1, 1, 1, 1, true, 1, 1), true, true)
            assertTrue(complete.complete)
        }
        assertEquals(99L, repository.read(id).catalogVersion)
        val coverage = repository.coverage(id).sources.single()
        assertEquals(1L, coverage.targetReceived)
        assertEquals(1L, coverage.archived)
        assertNull(coverage.recordStatuses)
        assertEquals(listOf(source.subscriptionId), repository.history().single().cellularRaw!!.selectedItems)
    }

    @Test fun v2IndexBindsMixedSubrecordsToRawBytesAndAllowsGappedIds() {
        val repository = repo()
        val base = v5Manifest()
        val m = base.copy(subscriptionSnapshot = base.subscriptionSnapshot.map { it.copy(contentKinds = it.contentKinds + "测量") })
        val source = m.subscriptionSnapshot.single()
        repository.create(m).use { writer ->
            writer.capability(capability(source))
            writer.append(v5Record(source, 1))
            writer.append(v5Record(source, 3))
        }
        val recovered = repository.recover(id)
        val fieldsName = "structured-0001.jsonl"
        val header = """{"schemaVersion":2,"captureId":"$id","parserVersion":"fixture","inputRecordCount":2,"subrecordCount":3,"pduCount":1,"structuredRecordCount":1,"frameCount":0}"""
        val identity = """"numericSourceId":${source.numericSourceId},"code":${source.code}"""
        val unicodeKind = "测量"
        val first = """{"recordId":1,$identity,"status":"unsupported_version","subrecords":[{"subrecordIndex":0,"contentKind":"$unicodeKind","byteOffset":12,"declaredLength":8,"capturedLength":8,"directionBasis":"layout","configurationGeneration":null,"reassemblyId":null,"recordRefs":[1],"status":"unsupported_version","structuredRef":null,"pdus":[]}] }"""
        val parsed = """{"subrecordIndex":0,"contentKind":"$unicodeKind","byteOffset":12,"declaredLength":8,"capturedLength":8,"directionBasis":"layout","configurationGeneration":1,"reassemblyId":"fixture","recordRefs":[1,3],"status":"converted","structuredRef":{"file":"$fieldsName","row":1},"pdus":[{"pduId":"3:0:0","byteOffset":12,"declaredLength":8,"capturedLength":8,"completeness":"complete","recordRefs":[1,3],"frames":[]}]}"""
        val failed = """{"subrecordIndex":1,"contentKind":"$unicodeKind","byteOffset":20,"declaredLength":32,"capturedLength":20,"directionBasis":"unknown","configurationGeneration":null,"reassemblyId":null,"recordRefs":[3],"status":"truncated_by_source","structuredRef":null,"pdus":[]}"""
        val second = """{"recordId":3,$identity,"status":"partially_parsed","subrecords":[$parsed,$failed]}"""
        fun commit(row: String, generation: String, cancelled: () -> Boolean = { false }) {
            val indexName = "record-frame-index-$generation.jsonl"
            val artifact = "structured-$generation.jsonl"
            val fields = File(repository.directory(id), "$artifact.partial").apply {
                writeText("""{"schemaVersion":1,"recordId":3,"subrecordIndex":0,"contentKind":"$unicodeKind","fields":[{"name":"fixture","value":"ok"}]}""" + "\n")
            }
            val index = File(repository.directory(id), "$indexName.partial").apply {
                writeText(listOf(header, first, row.replace(fieldsName, artifact)).joinToString("\n", postfix = "\n"))
            }
            repository.commitV2Conversion(recovered.copy(
                conversion = RawConversion("complete", "fixture", 2, 2, 0, 1, 0, 3, 1), undecodedRecords = 2,
                conversionIndex = RawConversionIndex(indexName, index.length(), LacdArchive.sha256(index), RAW_INDEX_V2),
                structuredArtifacts = listOf(RawStructuredArtifact(artifact, 1, fields.length(), LacdArchive.sha256(fields))),
                parserVersions = mapOf(source.parserId to "fixture"), reassemblyPolicy = "fixture_v1"
            ), cancelled)
        }
        commit(second, "0001")
        val firstPage = repository.pageWithStatuses(id, limit = 1)
        assertEquals(listOf(1L), firstPage.records.map { it.recordId })
        assertEquals(RawRecordStatus.UnsupportedVersion, firstPage.statuses.getValue(1L).first)
        val validations = repository.pageIndexValidationCount
        val nextPage = repository.pageWithStatuses(id, afterId = 1, limit = 1)
        assertEquals(listOf(3L), nextPage.records.map { it.recordId })
        assertEquals(RawRecordStatus.TruncatedBySource, nextPage.statuses.getValue(3L).first)
        assertEquals(validations, repository.pageIndexValidationCount)
        assertEquals(RawRecordStatus.TruncatedBySource, repository.recordStatuses(id, setOf(3)).getValue(3).first)
        val coverage = repository.coverage(id).sources.single()
        assertEquals(1L, coverage.recordStatuses!!.getValue("partially_parsed"))
        assertEquals(1L, coverage.contentStatuses!!.getValue(unicodeKind).getValue(RawRecordStatus.Converted))
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) {
            commit(second.replace("\"byteOffset\":20", "\"byteOffset\":21"), "0002")
        }.reason)
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) {
            commit(second.replace("[1,3]", "[2,3]"), "0003")
        }.reason)
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
            commit(second, "0004") { true }
        }.reason)
        assertEquals("record-frame-index-0001.jsonl", repository.read(id).conversionIndex!!.file)
        assertEquals(coverage, repository.coverage(id).sources.single())
    }

    @Test fun v2CheckpointUsesUtf8ByteOffsetsForRowsAfterMultibyteContent() {
        val repository = repo()
        val base = v5Manifest()
        val manifest = base.copy(subscriptionSnapshot = base.subscriptionSnapshot.map {
            it.copy(contentKinds = it.contentKinds + "测量")
        })
        val source = manifest.subscriptionSnapshot.single()
        repository.create(manifest).use { writer ->
            writer.capability(capability(source))
            repeat(51) { writer.append(v5Record(source, it + 1L)) }
        }
        val recovered = repository.recover(id)
        val indexName = "record-frame-index-0008.jsonl"
        val header = """{"schemaVersion":2,"captureId":"$id","parserVersion":"fixture","inputRecordCount":51,"subrecordCount":51,"pduCount":0,"structuredRecordCount":0,"frameCount":0}"""
        val rows = (1L..51L).mapIndexed { ordinal, recordId ->
            val kind = if (ordinal == 0) "测量" else source.contentKinds.first()
            """{"recordId":$recordId,"numericSourceId":${source.numericSourceId},"code":${source.code},"status":"unsupported_version","subrecords":[{"subrecordIndex":0,"contentKind":"$kind","byteOffset":12,"declaredLength":8,"capturedLength":8,"directionBasis":"layout","configurationGeneration":null,"reassemblyId":null,"recordRefs":[$recordId],"status":"unsupported_version","structuredRef":null,"pdus":[]}]}"""
        }
        val partial = File(repository.directory(id), "$indexName.partial").apply {
            writeText((listOf(header) + rows).joinToString("\n", postfix = "\n"))
        }
        repository.commitV2Conversion(recovered.copy(
            conversion = RawConversion("complete", "fixture", 51, 51, 0, 0, 0, 51, 0), undecodedRecords = 51,
            conversionIndex = RawConversionIndex(indexName, partial.length(), LacdArchive.sha256(partial), RAW_INDEX_V2),
            parserVersions = mapOf(source.parserId to "fixture"), reassemblyPolicy = "fixture_v1"
        ))

        assertEquals((1L..50L).toList(), repository.pageWithStatuses(id, limit = 50).records.map { it.recordId })
        val validations = repository.pageIndexValidationCount
        val last = repository.pageWithStatuses(id, afterId = 50, limit = 50)
        assertEquals(validations, repository.pageIndexValidationCount)
        assertEquals(listOf(51L), last.records.map { it.recordId })
        assertEquals(RawRecordStatus.UnsupportedVersion, last.statuses.getValue(51L).first)
    }

    @Test fun validatedPageIndexReadsGappedPagesAcrossSegmentsAndInvalidatesOnMutation() {
        val repository = repo()
        val manifest = v5Manifest()
        val source = manifest.subscriptionSnapshot.single()
        repository.create(manifest, segmentLimit = 250).use { writer ->
            writer.capability(capability(source))
            repeat(61) { index -> writer.append(v5Record(source, index * 2L + 1)) }
        }
        repository.recover(id)

        val first = repository.pageWithStatuses(id, limit = 50)
        assertEquals((0..49).map { it * 2L + 1 }, first.records.map { it.recordId })
        assertTrue(first.statuses.isEmpty())
        val validations = repository.pageIndexValidationCount
        val second = repository.pageWithStatuses(id, afterId = first.records.last().recordId)
        assertEquals((50..60).map { it * 2L + 1 }, second.records.map { it.recordId })
        assertEquals(validations, repository.pageIndexValidationCount)
        assertTrue(repository.page(id, afterId = second.records.last().recordId).isEmpty())
        assertEquals(validations, repository.pageIndexValidationCount)

        val lastSegment = repository.asset(id, repository.read(id).rawSegments.last().file)
        lastSegment.appendBytes(byteArrayOf(0))
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) {
            repository.pageWithStatuses(id, afterId = second.records.last().recordId)
        }.reason)
        assertEquals(validations + 1, repository.pageIndexValidationCount)
    }

    @Test fun cancelledPageIndexBuildIsNotPublishedAndKeepsLeaseUsable() {
        val repository = repo()
        val manifest = v5Manifest()
        val source = manifest.subscriptionSnapshot.single()
        repository.create(manifest).use { writer ->
            writer.capability(capability(source))
            repeat(3) { writer.append(v5Record(source, it * 3L + 1)) }
        }
        repository.recover(id)
        var checks = 0
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
            repository.page(id) { ++checks > 8 }
        }.reason)
        CaptureFileAccess.idle(listOf(repository.directory(id))) { }
        val builds = repository.pageIndexValidationCount
        assertEquals(listOf(1L, 4L, 7L), repository.page(id).map { it.recordId })
        assertEquals(builds + 1, repository.pageIndexValidationCount)
        assertEquals(RawFailure.InUse, assertThrows(RawArchiveException::class.java) {
            CaptureFileAccess.retain(repository.directory(id)).use { repository.purge(id) }
        }.reason)
    }

    @Test fun archiveHashChecksCancellationBetweenChunks() {
        val file = temporary.newFile("hash-cancel")
        file.writeBytes(ByteArray(3 * 65536) { (it * 31).toByte() })
        var checks = 0
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
            LacdArchive.sha256(file) { ++checks > 2 }
        }.reason)
        assertEquals(3, checks)
    }

    @Test fun lacdStructureValidationDoesNotUseTheOldFixedCodeTable() {
        val code = 0x1099
        val bytes = byteArrayOf(4, 0, 0x99.toByte(), 0x10)
        val record = FullLogRecord(1, 1000, code, 1, 2, 3, bytes)
        LacdArchive.validateStructure(record)
        assertThrows(RawArchiveException::class.java) { LacdArchive.validateMembership(record, setOf(0xb0c0)) }
    }

    @Test fun frozenHeaderRecordAndIeeeCrcVectors() {
        val header = LacdArchive.header(LacdHeader(UUID.fromString(id.removePrefix("cell-full-")), 1, 2, RawClock(0, 1000)))
        assertArrayEquals(byteArrayOf(76, 65, 67, 68, 82, 65, 87, 0), header.copyOf(8))
        assertEquals("00112233445566778899aabbccddeeff", header.sliceArray(16..31).joinToString("") { "%02x".format(it.toInt() and 255) })
        assertEquals(64, header.size)
        assertEquals(0xcbf43926L, CRC32().apply { update("123456789".toByteArray()) }.value)
        assertEquals(CRC32().apply { update(header, 0, 60) }.value.toInt(), header.fullBuffer().getInt(60))
        val raw = byteArrayOf(4, 0, -64, -80)
        val encoded = LacdArchive.record(FullLogRecord(1, 1000, 0xb0c0, 1, 2, 0, raw))
        assertEquals(40, encoded.size)
        assertEquals(40, encoded.fullBuffer().int)
        assertArrayEquals(raw, encoded.copyOfRange(32, 36))
        assertEquals(CRC32().apply { update(encoded, 0, 36) }.value.toInt(), encoded.fullBuffer().getInt(36))
    }

    @Test fun nonBroadcastUnknownMalformedMaximumAndSensitiveSipRoundTripWithoutPcap() {
        val r = repo(); val items = listOf(CellularFullItem.Lte, CellularFullItem.Ims)
        val raw = listOf(record(), record(2).also { it.callbackBytes[12] = -1 }, record(3, 4), record(4, 65535),
            record(5, 200, 0x156e).also {
                "REGISTER sip:synthetic.invalid SIP/2.0\r\nAuthorization: fake-secret-only\r\n\r\nSDP-SYNTHETIC"
                    .toByteArray().copyInto(it.callbackBytes, 12)
            })
        r.create(manifest(items)).use { w -> raw.forEach(w::append); w.finish(result(5, trustworthy = false)) }
        val actual = r.page(id)
        raw.zip(actual).forEach { (a, b) -> assertArrayEquals(a.callbackBytes, b.callbackBytes) }
        assertEquals(5, actual.size)
        val saved = r.read(id)
        assertEquals(5L, saved.archived); assertTrue(saved.decodedArtifacts.isEmpty()); assertNull(saved.rawComplete)
        assertFalse(CellularRawManifestCodec.encode(saved).contains("fake-secret-only"))
        val history = r.history().single()
        assertEquals(0, history.frameCount); assertEquals(5L, history.cellularRaw!!.recordCount)
        assertTrue(history.matchesHistory(null, true)); assertFalse(history.matchesHistory(CellularItem.LteBroadcast, true))
        assertTrue(r.directory(id).listFiles()!!.none { it.extension == "pcap" })
    }

    @Test fun closedArchiveIsCompleteWithoutConversionAndLegacyReaderRejectsV3() {
        val r = repo(); val m = finishOne(r)
        assertTrue(m.complete); assertTrue(m.captureIsComplete); assertEquals(true, m.rawComplete)
        assertFalse(m.conversionComplete); assertEquals(0L, m.undecodedRecords)
        val text = CellularRawManifestCodec.encode(m)
        assertEquals(m, decode(text))
        assertThrows(IOException::class.java) { CaptureArtifactRepository(File(temporary.root, "old")).decode(id, text) }
        assertEquals(1, r.page(id).size)
    }

    @Test fun rotatesAtWholeRecordBoundaryAndKeepsHeaderBindings() {
        val r = repo()
        val m = r.create(manifest(), segmentLimit = 150).use { w ->
            repeat(3) { w.append(record(it + 1L)) }; w.finish(result(3))
        }
        assertEquals(3, m.rawSegments.size)
        assertEquals(listOf(140L, 140L, 140L), m.rawSegments.map { it.lengthBytes })
        assertEquals(listOf(1L, 2L, 3L), r.page(id).map { it.recordId })
        for (s in m.rawSegments) {
            val scan = LacdArchive.scan(r.asset(id, s.file), LacdHeader(m.uuid, s.segmentIndex, m.backend, m.clock), m.activeCodes)
            assertNull(scan.issue); assertEquals(1L, scan.recordCount)
        }
    }

    @Test fun firstRecordIsCheckpointedAndUncommittedTailIsRecoveredWithoutFinalCounts() {
        val r = repo(); val w = r.create(manifest())
        w.append(record())
        assertEquals(1L, r.read(id).app!!.archived)
        w.append(record(2)); w.close()
        assertEquals(1L, r.read(id).archived)
        val recovered = r.recover(id)
        assertEquals(2L, recovered.archived); assertTrue(recovered.interrupted); assertNull(recovered.app)
        assertNull(recovered.helperFinal); assertNull(recovered.rawComplete); assertFalse(recovered.complete)
        assertEquals("recovered", recovered.rawSegments.single().state)
        assertEquals(recovered, r.recover(id))
    }

    @Test fun periodicCheckpointCommitsEvenWhenCallbacksGoIdle() {
        val done = CountDownLatch(1)
        var r: CellularRawRepository? = null
        val storage = object : CellularRawIo() {
            override fun syncDirectory(directory: File) {
                if (directory.name == id && runCatching { r?.read(id)?.archived == 2L }.getOrDefault(false)) done.countDown()
            }
        }
        r = repo(storage)
        r.create(manifest()).use { w ->
            w.append(record()); w.append(record(2))
            assertTrue(done.await(5, TimeUnit.SECONDS))
            assertEquals(2L, r.read(id).archived)
        }
    }

    @Test fun everyTruncatedTailStopsAtTheLastCompleteRecord() {
        val r = repo(); val w = r.create(manifest()); w.append(record()); w.close()
        val partial = r.asset(id, "raw-0001.lacd.partial")
        val prefix = partial.readBytes(); val next = LacdArchive.record(record(2))
        for (n in 1 until next.size) {
            partial.writeBytes(prefix + next.copyOf(n))
            val scan = LacdArchive.scan(partial, LacdHeader(manifest().uuid, 1, 2, clock), setOf(0xb0c0))
            assertEquals(1L, scan.recordCount); assertEquals(prefix.size.toLong(), scan.validLength); assertNotNull(scan.issue)
        }
        val m = r.recover(id)
        assertEquals(1L, m.archived); assertEquals(false, m.rawComplete); assertEquals(1, r.page(id).size)
    }

    @Test fun middleCrcDamageDoesNotScanMagicAndLaterRegisteredSegmentsSurvive() {
        val r = repo(); val w = r.create(manifest(), 220)
        repeat(3) { w.append(record(it + 1L)) }; w.close()
        val first = r.asset(id, "raw-0001.lacd")
        RandomAccessFile(first, "rw").use { f -> f.seek(64 + 76 + 32); f.write("LACDRAW\u0000".toByteArray()) }
        val m = r.recover(id)
        assertEquals(listOf(1L, 1L), m.rawSegments.map { it.recordCount })
        assertEquals(listOf(1L, 3L), r.page(id).map { it.recordId })
        assertEquals(listOf(listOf(2L, 2L)), m.missingRanges.ranges); assertEquals(false, m.rawComplete)
    }

    @Test fun headerDamageAndWrongBindingNeverProduceInventedRecords() {
        val r = repo(); val w = r.create(manifest()); w.append(record()); w.close()
        val file = r.asset(id, "raw-0001.lacd.partial")
        val original = file.readBytes()
        for (offset in listOf(0, 8, 10, 11, 12, 16, 32, 36, 38, 40, 48, 56, 60)) {
            file.writeBytes(original.copyOf().also { it[offset] = (it[offset].toInt() xor 1).toByte() })
            assertThrows(RawArchiveException::class.java) { LacdArchive.scan(file, LacdHeader(manifest().uuid, 1, 2, clock), setOf(0xb0c0)) }
        }
        assertThrows(RawArchiveException::class.java) { r.recover(id) }
        assertEquals(false, r.read(id).rawComplete); assertFalse(r.read(id).finalized)
    }

    @Test fun renameBeforeManifestCrashIsRecoverableAndUnregisteredFilesAreNotImported() {
        val r = repo(); val w = r.create(manifest()); w.append(record()); w.close()
        Files.move(r.asset(id, "raw-0001.lacd.partial").toPath(), r.asset(id, "raw-0001.lacd").toPath())
        r.asset(id, "raw-0002.lacd").writeBytes(byteArrayOf(1, 2, 3))
        val m = r.recover(id)
        assertEquals(1, m.rawSegments.size); assertEquals(1L, m.archived); assertEquals(1, r.page(id).size)
    }

    @Test fun gapsAndLossWithoutIdsDoNotBecomeComplete() {
        val r = repo()
        val m = r.create(manifest()).use { w -> w.append(record(2)); w.append(record(4)); w.finish(result(2, 4)) }
        assertEquals(false, m.rawComplete); assertEquals(listOf(listOf(1L, 1L), listOf(3L, 3L)), m.missingRanges.ranges)
        assertTrue(m.missingRanges.tailKnown)
        val tracker = RawGapTracker(); repeat(300) { tracker.record(it * 2L + 2) }
        assertEquals(300L, tracker.snapshot().rangeCount); assertEquals(256, tracker.snapshot().ranges.size); assertTrue(tracker.snapshot().truncated)
        val noIds = manifest().copy(helperFinal = result(1).helperFinal!!.copy(callbacks = 2,
            byCode = listOf(FullCodeCounters(0xb0c0, 2, 1, 0, 0, 0, 1, 1, 0, 0))))
        assertEquals(false, noIds.completeness())
    }

    @Test fun metadataParserRejectsDuplicateUnknownMalformedAndWronglyTypedFields() {
        val text = CellularRawManifestCodec.encode(manifest())
        expectInvalid(text.replace("\"schemaVersion\":3", "\"schemaVersion\":3,\"schemaVersion\":3"))
        for (v in listOf("3.0", "3e0", "\"3\"", "03", "9223372036854775808", "4", "-3")) expectInvalid(text.replace("\"schemaVersion\":3", "\"schemaVersion\":$v"))
        expectInvalid(text.dropLast(1) + ",\"extra\":0}")
        expectInvalid(text + "false")
        expectInvalid(text.replace("\"full_content_v1\"", "\"old_summary\""))
        expectInvalid(text.replace("\"lte_rrc_full\"", "\"lte_rrc_dl_broadcast\""))
        expectInvalid(text.replace("\"source\":\"wall_start_plus_boottime_receive\"", "\"source\":\"wall_start_plus_boottime_receive\",\"source\":\"wall_start_plus_boottime_receive\""))
        expectInvalid("[".repeat(20) + "0" + "]".repeat(20))
        expectInvalid(" ".repeat(CellularRawLimits.MANIFEST + 1))
    }

    @Test fun manifestRejectsUnsafeNamesForgedCompletenessCountsAndReferences() {
        val text = CellularRawManifestCodec.encode(finishOne())
        for (path in listOf("../raw-0001.lacd", "/raw-0001.lacd", "raw-0002.lacd", "x.lacd", "file://raw-0001.lacd"))
            expectInvalid(text.replace("raw-0001.lacd", path))
        val mutations: List<(JSONObject) -> Unit> = listOf(
            { it.getJSONObject("cellular").getJSONObject("counters").getJSONObject("app").put("archived", 2) },
            { it.getJSONObject("cellular").getJSONObject("counters").getJSONObject("helperFinal").put("callbacks", 9) },
            { it.getJSONObject("cellular").put("conversionComplete", true) },
            { it.getJSONObject("cellular").getJSONObject("cleanup").put("helperExited", false) },
            { it.getJSONObject("cellular").getJSONArray("rawSegments").getJSONObject(0).put("sha256", "00") },
            { it.put("complete", false) },
            { it.getJSONObject("cellular").getJSONObject("missingRanges").put("tailKnown", false) }
        )
        mutations.forEach { mutate -> expectInvalid(JSONObject(text).also(mutate).toString()) }
    }

    @Test fun callbackMetadataAndOrderAreCheckedWithoutSemanticFiltering() {
        for (bad in listOf(record(0), record(time = 99), record(code = 0x156e),
            FullLogRecord(1, 1000, 0xb0c0, 1, 2, 0, fullRaw()), FullLogRecord(1, 1000, 0xb0c0, 0, 1, 0, fullRaw()))) {
            val r = repo(); val unique = manifest().copy(captureId = "cell-full-${UUID.randomUUID()}")
            r.create(unique).use { w -> assertThrows(RawArchiveException::class.java) { w.append(bad) } }
        }
        repo().create(manifest()).use { w -> w.append(record()); assertThrows(RawArchiveException::class.java) { w.append(record()) } }
    }

    @Test fun syncCloseRenameAndManifestFailuresNeverPublishComplete() {
        for (kind in listOf("rawSync", "close", "move", "manifestSync", "dirSync")) {
            var armed = false
            val storage = object : CellularRawIo() {
                private fun fail(key: String) { if (armed && key == kind) throw IOException("synthetic-secret-must-not-escape") }
                override fun sync(file: RandomAccessFile) { fail("rawSync"); super.sync(file) }
                override fun close(file: RandomAccessFile) { fail("close"); super.close(file) }
                override fun move(from: File, to: File) { fail("move"); super.move(from, to) }
                override fun syncManifest(file: FileOutputStream) { fail("manifestSync"); super.syncManifest(file) }
                override fun syncDirectory(directory: File) { fail("dirSync") }
            }
            val r = repo(storage); val unique = manifest().copy(captureId = "cell-full-${UUID.randomUUID()}")
            val w = r.create(unique); w.append(record()); armed = true
            val e = assertThrows(RawArchiveException::class.java) { w.finish(result(1)) }
            assertFalse(e.toString().contains("synthetic-secret")); assertFalse(r.read(unique.captureId).complete)
            armed = false
            val recovered = r.recover(unique.captureId)
            assertEquals(1L, recovered.archived); assertTrue(recovered.interrupted); assertNotEquals(true, recovered.rawComplete)
            assertEquals(if (kind == "move" || kind == "manifestSync") "process_death" else "storage_error", recovered.stopReason)
            assertNull(recovered.app); assertNull(recovered.helperFinal)
        }
    }

    @Test fun historyQuotaIncludesLegacyFilesAndDoesNotDeleteThem() {
        val r = repo(); val legacy = File(temporary.root, "captures").apply { mkdir() }
        val existing = File(legacy, "large.pcap")
        RandomAccessFile(existing, "rw").use { it.setLength(CellularRawLimits.HISTORY) }
        val e = assertThrows(RawArchiveException::class.java) { r.create(manifest()) }
        assertEquals(RawFailure.Quota, e.reason); assertTrue(existing.exists()); assertEquals(CellularRawLimits.HISTORY, existing.length())
    }

    @Test fun leasesPreventDeletionAndRecoveryWhileWritingAndPurgeRemovesAllOwnedAssets() {
        val r = repo(); val w = r.create(manifest()); w.append(record())
        assertEquals(RawFailure.InUse, assertThrows(RawArchiveException::class.java) { r.purge(id) }.reason)
        assertEquals(RawFailure.InUse, assertThrows(RawArchiveException::class.java) { r.recover(id) }.reason)
        w.close(); r.recover(id)
        r.asset(id, "record-frame-index-0001.jsonl").writeText("synthetic")
        r.purge(id)
        assertFalse(r.directory(id).exists()); assertTrue(r.history().isEmpty())
    }

    @Test fun tamperedClosedAssetsRefuseOfflineConversionAndPaging() {
        val r = repo(); val m = finishOne(r)
        val file = r.asset(id, m.rawSegments.single().file)
        RandomAccessFile(file, "rw").use { it.seek(100); it.write(0) }
        assertThrows(RawArchiveException::class.java) { r.forEachRecord(id) { fail("unverified record exposed") } }
        assertThrows(RawArchiveException::class.java) { r.page(id) }
    }

    @Test fun sessionFeedsArchiveAndQuotaUsesItsOwnStopReason() {
        val r = repo(); val writer = r.create(manifest().copy(subscriptionResults = null))
        val f = FullFakeTransport(); val wire = FullWire()
        f.emit(wire.ready()); f.onStart = {
            f.emit(wire.cap() + wire.record() + wire.counters(listOf(1L, 0, 0, 0, 0, 1, 1, 0, 0)) + wire.end(assigned = 1, emitted = 1))
            f.alive = false
        }
        writer.use {
            val session = CellularFullSession(f, fullSelection(), 2, { 0 }, { 100 }, {}, { writer.stopReason },
                onCapability = writer::capability)
            val m = writer.finish(session.run(writer::append))
            assertEquals(true, m.rawComplete); assertEquals(1L, m.app!!.received)
        }
        val quotaTransport = FullFakeTransport(); val q = FullWire()
        quotaTransport.emit(q.ready()); quotaTransport.onStart = { quotaTransport.emit(q.cap() + q.record()) }
        quotaTransport.onStop = { reason ->
            assertEquals(3, reason)
            quotaTransport.emit(q.counters(listOf(1L, 0, 0, 0, 0, 1, 1, 0, 0)) + q.end(reason = 9, assigned = 1, emitted = 1))
            quotaTransport.alive = false
        }
        val stopped = CellularFullSession(quotaTransport, fullSelection(), 2, { 0 }, { 100 }, {}, { null })
            .run { throw RawArchiveException(RawFailure.Quota) }
        assertEquals(FullEndReason.Quota, stopped.end!!.reason); assertEquals(1L, stopped.deliveryFailed)
    }

    @Test fun tenSyntheticStopsHoldOwnershipUntilLateRecordsAreCommitted() {
        val r = repo()
        val gate = CellularRunGate()
        val cellularOwner = Any()
        val vpnOwner = Any()
        repeat(10) {
            assertTrue(CaptureOwnership.acquire(cellularOwner))
            try {
                val token = requireNotNull(gate.begin())
                val initial = manifest().copy(captureId = "cell-full-${UUID.randomUUID()}", subscriptionResults = null)
                val fake = FullFakeTransport(); val wire = FullWire()
                fake.emit(wire.ready())
                fake.onStart = { fake.emit(wire.cap() + wire.record()) }
                fake.onStop = { reason ->
                    assertEquals(1, reason)
                    CaptureOwnership.release(vpnOwner)
                    assertFalse(CaptureOwnership.acquire(vpnOwner))
                    assertNull(gate.begin())
                    fake.emit(wire.record(id = 2) + wire.counters(listOf(2L, 0, 0, 0, 0, 2, 2, 0, 0)) +
                        wire.end(assigned = 2, emitted = 2))
                    fake.alive = false
                }
                r.create(initial).use { writer ->
                    val session = CellularFullSession(fake, fullSelection(), 2, { 0 }, { 100 },
                        { fail("No more expected input") }, { FullStopReason.User.takeIf { token.stopping } },
                        onCapability = writer::capability)
                    val stopped = session.run { record ->
                        writer.append(record)
                        if (record.recordId == 1L) assertTrue(gate.stop())
                    }
                    val saved = writer.finish(stopped)
                    assertTrue(saved.complete)
                    assertTrue(saved.cleanup.confirmed)
                    assertEquals(RawAppCounters(2, 2, 0, 0), saved.app)
                    assertEquals(listOf(1L, 2L), r.page(initial.captureId).map { it.recordId })
                    gate.finish(token, stopped.unsafe)
                }
            } finally { CaptureOwnership.release(cellularOwner) }
            assertTrue(CaptureOwnership.acquire(vpnOwner))
            try { assertFalse(CaptureOwnership.acquire(cellularOwner)) }
            finally { CaptureOwnership.release(vpnOwner) }
        }
        assertEquals(10, r.history().size)
    }

    @Test fun captureNamesAreIndependentAndPersistAcrossRepositoryInstances() {
        val repository = repo()
        val first = manifest()
        val second = first.copy(captureId = "cell-full-${UUID.randomUUID()}",
            clock = clock.copy(wallStartMillis = clock.wallStartMillis + 60_000))

        repository.create(first).use { writer ->
            assertTrue(repository.history().isEmpty())
            assertThrows(RawArchiveException::class.java) { repository.rename(first.captureId, "In progress") }
            writer.append(record())
            writer.finish(result(1))
        }
        repository.create(second).use { writer ->
            writer.append(record()); writer.finish(result(1))
        }
        val original = repository.history().associateBy { it.cellularRaw!!.captureId }
        assertEquals(setOf(first.captureId, second.captureId), original.keys)
        assertEquals(clock.wallStartMillis, original.getValue(first.captureId).cellularRaw!!.startedAtMillis)
        assertNotEquals(original.getValue(first.captureId).displayName, original.getValue(second.captureId).displayName)
        assertTrue(original.getValue(first.captureId).displayName.matches(Regex("[0-9]{4}-[0-9]{2}-[0-9]{2} .*")))

        val manifestBefore = repository.asset(first.captureId, "manifest.json").readText()
        assertEquals("地铁测试 / LTE", repository.rename(first.captureId, "  地铁测试 / LTE  "))
        assertThrows(RawArchiveException::class.java) { repository.rename(first.captureId, " ") }
        assertThrows(RawArchiveException::class.java) { repository.rename(first.captureId, "x".repeat(81)) }

        val reopened = repo()
        val saved = reopened.history().associateBy { it.cellularRaw!!.captureId }
        assertEquals("地铁测试 / LTE", saved.getValue(first.captureId).displayName)
        assertEquals(original.getValue(second.captureId), saved.getValue(second.captureId))
        assertEquals(manifestBefore, reopened.asset(first.captureId, "manifest.json").readText())
        assertArrayEquals(record().callbackBytes, reopened.page(first.captureId).single().callbackBytes)
    }

    @Test fun assetReferenceLimitStopsRatherThanOverwritingAndKeepsLastCommittedPrefix() {
        val r = repo(); val w = r.create(manifest(), 140)
        repeat(128) { w.append(record(it + 1L)) }
        assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) { w.append(record(129)) }.reason)
        assertEquals(FullStopReason.Quota, w.stopReason)
        assertThrows(RawArchiveException::class.java) { w.finish(result(129).copy(deliveryFailed = 1)) }
        assertEquals(listOf(id to null), r.recoverAtStartup())
        val m = r.read(id)
        assertEquals(128, m.rawSegments.size); assertEquals(128L, m.archived); assertEquals(false, m.rawComplete)
        assertEquals("quota", m.stopReason); assertTrue(m.finalized); assertFalse(m.complete)
        assertNull(m.app); assertNull(m.helperFinal); assertFalse(m.missingRanges.tailKnown)
        assertEquals(1, r.history().size)
        assertFalse(r.asset(id, "raw-0129.lacd.partial").exists())
        assertEquals(listOf(id to null), r.recoverAtStartup())
        assertEquals(m, r.read(id))
    }

    @Test fun committedMissingFileAndSessionBudgetRemainExplicitFailures() {
        val r = repo(); val w = r.create(manifest()); w.append(record()); w.close()
        Files.delete(r.asset(id, "raw-0001.lacd.partial").toPath())
        assertThrows(RawArchiveException::class.java) { r.recover(id) }
        assertEquals(false, r.read(id).rawComplete)
        val budget = r.asset(id, "record-frame-index-0001.jsonl")
        RandomAccessFile(budget, "rw").use { it.setLength(CellularRawLimits.SESSION) }
        assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) { r.checkBudget(id, 1) }.reason)
        assertTrue(budget.exists())
    }

    @Test fun unsubscribedZeroRecordsCanFinalizeWithoutInventingRawOrPcap() {
        val r = repo(); val m = manifest().copy(subscriptionResults = listOf(FullSubscription(0xb0c0, 2, 7)))
        val empty = FullCounters(0, 0, 0, 0, 0, 0, 0, listOf(FullCodeCounters(0xb0c0, 0, 0, 0, 0, 0, 0, 0, 0, 0)))
        val end = FullEnd(FullEndReason.BackendError, FullCleanup.NotNeeded, FullCleanup.Ok, FullCleanup.Ok, true, 0, 0)
        val stored = r.create(m).use { it.finish(CellularFullResult(0, 0, FullCapability(m.subscriptionResults!!), empty, end, true, true)) }
        assertTrue(stored.finalized); assertNull(stored.rawComplete); assertFalse(stored.complete)
        assertTrue(stored.rawSegments.isEmpty()); assertTrue(r.page(id).isEmpty()); assertEquals(1, r.history().size)
    }

    @Test fun recoveredCompleteTailIsSyncedBeforeItsManifestIsCommitted() {
        val events = mutableListOf<String>()
        var verifying = false
        val storage = object : CellularRawIo() {
            override fun sync(file: RandomAccessFile) { super.sync(file); if (verifying) events += "raw" }
            override fun syncManifest(file: FileOutputStream) {
                super.syncManifest(file)
                if (verifying) events += "manifest"
            }
            override fun syncDirectory(directory: File) {}
        }
        val r = repo(storage)
        r.create(manifest()).use { w -> w.append(record()); w.append(record(2)) }
        verifying = true
        val recovered = r.recover(id)
        assertEquals(listOf("manifest", "raw", "manifest"), events); assertEquals(2L, recovered.archived)
    }

    @Test fun cleanExitWithoutValidFinalCountersIsUnknownNotStorageFailure() {
        val r = repo()
        val final = result(1).copy(helperFinal = null, end = result(1).end!!.copy(countersValid = false))
        val m = r.create(manifest()).use { w -> w.append(record()); w.finish(final) }
        assertTrue(m.finalized); assertTrue(m.interrupted); assertNull(m.rawComplete)
        assertEquals("user_stop", m.stopReason); assertEquals(0L, m.app!!.storageFailed)
    }

    @Category(OptionalExternalCellularTest::class)
    @Test fun realCFakeWireCanBeArchivedByteForByteWithoutRoot() {
        val path = System.getenv("CELLULAR_FULL_WIRE_FIXTURE")
        assumeTrue(!path.isNullOrBlank() && File(path!!).isFile)
        val r = repo(); val ipc = CellularFullIpc(fullSelection(), 2)
        val w = r.create(manifest().copy(clock = RawClock(0, 0), subscriptionResults = null))
        val records = mutableListOf<ByteArray>()
        try {
            File(path!!).inputStream().use { input ->
                val buffer = ByteArray(257)
                while (true) {
                    val n = input.read(buffer); if (n < 0) break
                    ipc.feed(buffer, n) { frame -> when (frame) {
                        is FullReady -> ipc.start(0)
                        is FullCapability -> w.capability(frame)
                        is FullLogRecord -> { records += frame.callbackBytes; w.append(frame) }
                        else -> Unit
                    } }
                }
            }
            ipc.finish(0)
            w.finish(CellularFullResult(ipc.received, 0, ipc.capability, ipc.trustedCounters, ipc.end, true, true))
        } finally { w.close() }
        assertEquals(7, records.size)
        records.zip(r.page(id)).forEach { (expected, actual) -> assertArrayEquals(expected, actual.callbackBytes) }
        assertEquals(true, r.read(id).rawComplete)
    }

    @Test fun incrementalSegmentSha256MatchesFileDigestAcrossRotations() {
        val r = repo()
        val finalized = r.create(manifest(), 220).use { w ->
            (1L..7L).forEach { i -> w.append(record(id = i, size = 40, time = 1000 + i)) }
            w.finish(result(7))
        }
        assertTrue(finalized.rawSegments.size >= 3)
        finalized.rawSegments.forEach { segment ->
            assertEquals("closed", segment.state)
            val file = r.asset(id, segment.file)
            assertEquals(LacdArchive.sha256(file), segment.sha256)
        }
        assertEquals(true, r.read(id).rawComplete)
        assertEquals(7, r.page(id).size)
    }
}
