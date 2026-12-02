package com.example.layanalyzer.capture.cellular

import com.example.layanalyzer.data.CellularLteConversion
import com.example.layanalyzer.data.CellularRawIo
import com.example.layanalyzer.data.CellularRawRepository
import java.io.File
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CellularCoverageTest {
    @get:Rule val temporary = TemporaryFolder()
    private val id = "cell-full-00112233-4455-6677-8899-aabbccddeeff"
    private val samples = CellularReadableFixtures.samples

    private fun repository() = CellularRawRepository(temporary.newFolder(), File(temporary.root, "captures"),
        object : CellularRawIo() { override fun syncDirectory(directory: File) {} })

    @Test fun catalogMatchesFrozenSelectionAndKeepsEvidenceAtFixtureScope() {
        assertEquals(1, CellularCoverageCatalog.VERSION)
        val rows = CellularCoverageCatalog.rows
        assertEquals(11, rows.size)
        assertEquals(CellularFullItem.entries.flatMap { item -> item.codes.map { item to it } }, rows.map { it.item to it.code })
        assertEquals(11, CellularCoverageCatalog.byCode.size)
        assertEquals(listOf("lte_rrc_full", "eps_nas_full", "ims_sip_full", "nr_rrc_full", "fivegs_nas_full"),
            rows.map { it.item.id }.distinct())
        assertEquals(samples.map { it.code }.toSet(), rows.filter { it.reference != null }.map { it.code }.toSet())
        assertEquals(CoverageDirection.Unknown, CellularCoverageCatalog.byCode.getValue(0x156e).direction)
        assertEquals(CoverageDirection.Downlink, CellularCoverageCatalog.byCode.getValue(0xb80a).direction)
        assertEquals(CoverageDirection.Uplink, CellularCoverageCatalog.byCode.getValue(0xb80b).direction)
    }

    @Test fun subscriptionProjectionDistinguishesMissingFailedNotAttemptedAndNotSelected() {
        val items = listOf(CellularFullItem.Eps)
        val subscriptions = listOf(FullSubscription(0xb0e2, 1, 1001), FullSubscription(0xb0e3, 2, 17),
            FullSubscription(0xb0ec, 0, 0))
        val rows = cellularCoverageRows(items, subscriptions).associateBy { it.definition.code }
        assertEquals(CoverageSubscription.Subscribed, rows.getValue(0xb0e2).subscription)
        assertEquals(CoverageSubscription.Failed, rows.getValue(0xb0e3).subscription)
        assertEquals(17, rows.getValue(0xb0e3).subscriptionResult)
        assertEquals(CoverageSubscription.NotAttempted, rows.getValue(0xb0ec).subscription)
        assertEquals(CoverageSubscription.Unknown, rows.getValue(0xb0ed).subscription)
        assertEquals(CoverageSubscription.NotSelected, rows.getValue(0xb0c0).subscription)
        rows.values.forEach { assertNull(it.targetReceived); assertNull(it.archived); assertNull(it.conversion) }
    }

    @Test fun v4CoverageKeepsSnapshotProvenanceAndIndependentNullableCounts() {
        fun snapshot(id: String, numericId: Int, code: Int, rat: String, layer: String, selected: Boolean,
                     dependencies: List<String> = emptyList()) = RawSubscriptionSnapshot(
            subscriptionId = id, numericSourceId = numericId, name = "Archived $rat $layer fixture",
            backend = "vendor_dci_log", code = code, equipmentGroup = code ushr 12,
            rat = rat, layer = layer, contentKinds = listOf("measurement", "broadcast"),
            direction = "downlink", parserId = "fixture_parser", catalogued = false,
            sourceResolved = true, requestable = true, parserState = "supported", evidenceState = "fixture",
            rateClass = "low", dependencies = dependencies, layouts = listOf("${rat}_fixture_v1"),
            researchTasks = emptyList(), selected = selected
        )
        val lteSelected = snapshot("fixture.lte.rrc", 500, 0x901, "lte", "rrc", true)
        val lteDependency = snapshot("fixture.lte.rlc", 501, 0x902, "lte", "rlc", false, listOf(lteSelected.subscriptionId))
        val nrSelected = snapshot("fixture.nr.extended", 502, 0x903, "nr", "rrc", true)
        val nrMissing = snapshot("fixture.nr.measurement", 503, 0x904, "nr", "measurement", true)
        fun source(snapshot: RawSubscriptionSnapshot, status: Int?, result: Int?, archived: Long = 0,
                   statuses: Map<String, Long>? = null) = RawSourceCoverage(snapshot,
            status?.let { RawSourceSubscriptionResult(snapshot.numericSourceId, snapshot.subscriptionId, snapshot.code, it, result!!) },
            targetReceived = null, archived = archived, recordStatuses = statuses, contentStatuses = null,
            convertedRecords = statuses?.get("converted"), frameCount = null)
        val sources = listOf(
            source(lteSelected, 2, 17),
            source(lteDependency, 1, 1001, archived = 2,
                statuses = mapOf("partially_parsed" to 1L, "converted" to 1L)),
            source(nrSelected, 0, 0),
            source(nrMissing, null, null)
        )
        val archive = CellularArchiveCoverage(2, emptyList(), "complete", "fixture", null,
            sources = sources, schemaVersion = 4)

        assertEquals(4, archive.schemaVersion)
        assertEquals(setOf("lte", "nr"), archive.sources.map { it.source.rat }.toSet())
        assertEquals("Archived nr rrc fixture", archive.sources.first { it.source.subscriptionId == nrSelected.subscriptionId }.source.name)
        assertEquals(listOf("measurement", "broadcast"), archive.sources.first { it.source.subscriptionId == nrSelected.subscriptionId }.source.contentKinds)
        assertTrue(archive.sources.none { it.source.code in CellularCoverageCatalog.byCode })
        assertTrue(archive.sources.first { it.source.subscriptionId == lteDependency.subscriptionId }.source.selected.not())
        assertEquals(1, archive.sources.first { it.source.subscriptionId == lteDependency.subscriptionId }.subscription?.status)
        assertEquals(2, archive.sources.first { it.source.subscriptionId == lteSelected.subscriptionId }.subscription?.status)
        assertEquals(0, archive.sources.first { it.source.subscriptionId == nrSelected.subscriptionId }.subscription?.status)
        assertNull(archive.sources.first { it.source.subscriptionId == nrMissing.subscriptionId }.subscription)
        val dependency = archive.sources.first { it.source.subscriptionId == lteDependency.subscriptionId }
        assertNull(dependency.targetReceived)
        assertEquals(2L, dependency.archived)
        assertEquals(1L, dependency.convertedRecords)
        assertNull(dependency.frameCount)
        assertEquals(1L, dependency.recordStatuses?.get("partially_parsed"))
    }

    @Test fun v4CoverageReadsConvertedRecordAndFrameCountsFromCommittedV2Index() {
        val repository = repository()
        val catalog = CellularSubscriptionCatalog.bundled
        val selected = catalog.sources.single { it.numericSourceId == 2 }
        val request = CellularSubscriptionSelection.fromIds(listOf(selected.subscriptionId), catalog)!!
            .resolveRequest()!!
        val manifest = cellularRawManifestForV5(id, 2, request, LteFullFixtures.clock)
        val snapshot = manifest.subscriptionSnapshot.single()
        val fixture = CellularReadableFixtures.record(1, samples.single { it.code == snapshot.code })
        repository.create(manifest).use { writer ->
            writer.capability(CellularV5Capability(listOf(CellularV5Subscription(snapshot.numericSourceId,
                snapshot.code, 1, 1001))))
            writer.append(CellularV5LogRecord(fixture.recordId, fixture.receivedBoottimeNanos, fixture.code,
                fixture.flags, fixture.backend, fixture.source, snapshot.numericSourceId, fixture.callbackBytes))
            writer.finishV5(1, 0, null, null, false, false)
        }

        CellularLteConversion(repository).convert(id)
        val source = repository.coverage(id).sources.single()
        assertEquals(1L, source.archived)
        assertEquals(1L, source.recordStatuses?.get("converted"))
        assertEquals(1L, source.convertedRecords)
        assertEquals(1L, source.frameCount)
    }

    @Test fun existingV3ArchiveProjectsBeforeAndAfterConversionWithoutRewritingFiles() {
        val repo = repository()
        val records = samples.mapIndexed { index, sample -> CellularReadableFixtures.record(index + 1L, sample) } +
            CellularReadableFixtures.record(6, samples[3]).also { it.callbackBytes[12] = 99 }
        CellularReadableFixtures.write(repo, id, records)
        val before = repo.coverage(id)
        assertEquals("not_started", before.conversionState)
        assertTrue(before.rows.all { it.conversion == null })
        assertNull(before.committedLinkType)

        val converted = CellularLteConversion(repo).convert(id)
        val stored = repo.directory(id).listFiles()!!.associate { it.name to it.readBytes() }
        val coverage = repo.coverage(id)
        val rows = coverage.rows.associateBy { it.definition.code }
        assertEquals("complete", coverage.conversionState)
        assertEquals(CellularUpperPdu.PARSER_VERSION, coverage.parserVersion)
        assertEquals(252, coverage.committedLinkType)
        assertEquals(2L, rows.getValue(0xb0e2).targetReceived)
        assertEquals(2L, rows.getValue(0xb0e2).archived)
        assertEquals(mapOf(RawRecordStatus.Converted to 1L, RawRecordStatus.UnsupportedVersion to 1L), rows.getValue(0xb0e2).conversion)
        val silent = rows.getValue(0xb0e3)
        assertEquals(CoverageSubscription.Subscribed, silent.subscription)
        assertEquals(0L, silent.targetReceived)
        assertEquals(0L, silent.archived)
        assertEquals(emptyMap<RawRecordStatus, Long>(), silent.conversion)
        assertEquals(CoverageVerification.Unknown, coverage.appVerification)
        assertEquals(CoverageVerification.Unknown, coverage.desktopVerification)
        assertEquals(converted.archived, coverage.rows.sumOf { it.archived ?: 0L })
        assertEquals(RawRecordStatus.UnsupportedVersion, repo.recordStatuses(id, setOf(6L)).getValue(6L).first)
        assertEquals(stored.keys, repo.directory(id).list()!!.toSet())
        stored.forEach { (name, bytes) -> assertArrayEquals(bytes, File(repo.directory(id), name).readBytes()) }
    }

    @Test fun recoveredArchiveDoesNotReplaceUnknownReceiptWithRecoveredCount() {
        val repo = repository()
        val item = CellularFullItem.Lte
        val manifest = CellularRawManifest(id, 2, listOf(item), LteFullFixtures.clock)
        repo.create(manifest).use { writer ->
            writer.capability(FullCapability(listOf(FullSubscription(item.codes.single(), 1, 1001))))
            writer.append(CellularReadableFixtures.record(2, samples.first()))
        }
        repo.recover(id)
        val coverage = repo.coverage(id).rows.single { it.definition.item == item }
        assertEquals(CoverageSubscription.Subscribed, coverage.subscription)
        assertNull(coverage.targetReceived)
        assertEquals(1L, coverage.archived)
        assertNull(coverage.conversion)
        CellularLteConversion(repo).convert(id)
        assertEquals(101, repo.coverage(id).committedLinkType)
    }

    @Test fun zeroInputCommittedConversionHasNoOutputAndIsNotUnprocessed() {
        val repo = repository()
        CellularReadableFixtures.write(repo, id, emptyList())
        CellularLteConversion(repo).convert(id)
        val coverage = repo.coverage(id)
        assertEquals("complete", coverage.conversionState)
        assertNull(coverage.committedLinkType)
        assertTrue(coverage.rows.all { it.archived == 0L && it.conversion?.isEmpty() == true })
    }

    @Test fun rejectsCorruptOrMisboundIndexAndHonorsCancellation() {
        val repo = repository()
        CellularReadableFixtures.write(repo, id, listOf(CellularReadableFixtures.record(1, samples.first())))
        val manifest = CellularLteConversion(repo).convert(id)
        val ref = manifest.conversionIndex!!
        val index = repo.asset(id, ref.file)
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) { repo.coverage(id) { true } }.reason)
        index.writeText(index.readText().replace("\"recordId\":1", "\"recordId\":2"))
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) { repo.coverage(id) }.reason)
        repo.store(manifest.copy(conversionIndex = ref.copy(sha256 = LacdArchive.sha256(index))))
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) { repo.coverage(id) }.reason)
    }
}
