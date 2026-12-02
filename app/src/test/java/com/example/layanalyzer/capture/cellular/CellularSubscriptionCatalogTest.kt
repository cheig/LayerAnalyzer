package com.example.layanalyzer.capture.cellular

import org.junit.Assert.*
import org.junit.Test

class CellularSubscriptionCatalogTest {
    private val catalog = CellularSubscriptionCatalog.bundled
    private val requestable = (1..15).toSet() + setOf(22) + (24..29) + (32..48) + (50..60) + (62..105)

    @Test fun fixedIdsCodesProcessorAndLimitsMatchTheAllocationBaseline() {
        assertEquals(105, catalog.sources.size)
        assertEquals((1..105).toList(), catalog.sources.map { it.numericSourceId })
        assertEquals(requestable, catalog.requestableNumericSourceIds)
        val expected = mapOf(1 to 0xB0C0, 6 to 0x156E, 12 to 0x512F, 39 to 0xB063, 82 to 0xB0E0, 94 to 0x1007, 101 to 0x12B6)
        expected.forEach { (id, code) ->
            val source = catalog.byNumericId.getValue(id)
            assertEquals(code, source.code)
            assertSame(source, catalog.byBackendCode[CellularSubscriptionCode("vendor_dci_log", code)])
            assertEquals(code ushr 12, source.equipmentGroup)
        }
        assertEquals(2, catalog.backends.getValue("vendor_dci_log").processorMask)
        assertEquals(0, catalog.backends.getValue("vendor_dci_log").processorIndex)
        assertEquals("lte.mac.dl_transport_block", catalog.byNumericId.getValue(39).subscriptionId)
        assertEquals(CellularSubscriptionRateClass.HighVolume, catalog.byNumericId.getValue(39).rateClass)
        assertTrue("header_only" in catalog.byNumericId.getValue(39).contentKinds)
        assertEquals(CellularSubscriptionLimits(256, 65535, 131072, 128, 4194304, 1800), catalog.limits)
        assertNull(catalog.byBackendCode[CellularSubscriptionCode("unknown_backend", 0xB0C0)])
        assertNull(catalog.byNumericId[65535])
        assertEquals(32, catalog.sha256Bytes.size)
    }

    @Test fun everyExistingSourceCombinationFormsExactlyTheRequestedSet() {
        for (mask in 0 until (1 shl 11)) {
            val expected = (1..11).filter { mask and (1 shl (it - 1)) != 0 }
            val input = expected.reversed().map { catalog.byNumericId.getValue(it).subscriptionId }.toMutableList()
            val selection = requireNotNull(CellularSubscriptionSelection.fromIds(input))
            input.clear()
            assertEquals(expected.map { catalog.byNumericId.getValue(it).subscriptionId }.toSet(), selection.subscriptionIds)
            val request = selection.resolveRequest()
            if (mask == 0) {
                assertNull(request)
            } else {
                requireNotNull(request)
                assertEquals(expected, request.numericSourceIds)
                assertEquals(expected, request.selectedSubscriptions.map { it.numericSourceId })
                assertTrue(request.dependencySubscriptions.isEmpty())
                assertEquals(catalog.version, request.catalogVersion)
                assertEquals(catalog.sha256, request.catalogSha256)
            }
        }
    }

    @Test fun sourceAndAvailabilityValidationNeverSilentlyShrinksTheRequest() {
        assertNull(CellularSubscriptionSelection.fromIds(listOf("unknown.source")))
        assertNull(CellularSubscriptionSelection.fromIds(listOf(CellularSubscriptionIds.LTE_RRC_OTA, CellularSubscriptionIds.LTE_RRC_OTA)))
        assertNull(CellularSubscriptionSelection.fromIds(List(257) { CellularSubscriptionIds.LTE_RRC_OTA }))
        val selection = requireNotNull(CellularSubscriptionSelection.fromIds(listOf(CellularSubscriptionIds.LTE_RRC_OTA)))
        assertNull(selection.resolveRequest(emptyList()))
        assertNull(selection.resolveRequest(listOf(1, 1)))
        assertNull(selection.resolveRequest(listOf(1, 65535)))
        assertNull(selection.resolveRequest(listOf(1, 16)))
        val rawId = catalog.byNumericId.getValue(16).subscriptionId
        val rawChoice = requireNotNull(CellularSubscriptionSelection.fromIds(listOf(rawId)))
        assertEquals(setOf(rawId), rawChoice.subscriptionIds)
        assertNull(rawChoice.resolveRequest())
        val gsm = requireNotNull(CellularSubscriptionSelection.fromIds(listOf(CellularSubscriptionIds.GSM_RR_SIGNALING)))
        assertEquals(listOf(12), gsm.resolveRequest()!!.numericSourceIds)
    }

    @Test fun sharedAndTransitiveDependenciesAreAddedOnceAndPreserveExplicitChoices() {
        val fixture = dependencyCatalog()
        val selected = requireNotNull(CellularSubscriptionSelection.fromIds(listOf("lte.nas.emm.plain.dl", "lte.rrc.ota"), fixture))
        val available = mutableListOf(4, 3, 2, 1)
        val request = requireNotNull(selected.resolveRequest(available))
        available.clear()
        assertEquals(listOf(1, 2, 3, 4), request.numericSourceIds)
        assertEquals(listOf(1, 4), request.selectedSubscriptions.map { it.numericSourceId })
        assertEquals(listOf(2, 3), request.dependencySubscriptions.map { it.numericSourceId })
        assertEquals(setOf(1, 2, 3, 4), request.availableNumericSourceIds)
        assertEquals(setOf("lte.rrc.ota", "lte.nas.emm.plain.dl"), selected.subscriptionIds)
        assertNull(selected.resolveRequest(listOf(1, 4)))
        val partlyExplicit = requireNotNull(CellularSubscriptionSelection.fromIds(listOf("lte.rrc.ota", "lte.nas.esm.plain.ul"), fixture))
        assertEquals(listOf(2), partlyExplicit.resolveRequest()!!.dependencySubscriptions.map { it.numericSourceId })
    }

    @Test fun nonRequestableDependenciesBlockResolutionAndRawOnlyRequestableSourcesRemainSelectable() {
        val fixture = dependencyCatalog(requestableDependency = false)
        val selection = requireNotNull(CellularSubscriptionSelection.fromIds(listOf("lte.rrc.ota"), fixture))
        assertNull(selection.resolveRequest())
        val base = catalog.sources.first()
        val raw = sourceCopy(base, requestable = true, parserState = "not_implemented")
        val rawCatalog = testCatalog(listOf(raw))
        assertEquals(listOf(1), CellularSubscriptionSelection.selectAll(rawCatalog)!!.resolveRequest()!!.numericSourceIds)
    }

    @Test fun familiesHaveLeafBasedPartialSelectionAndSelectAllUsesCurrentAvailability() {
        val nas = CellularSubscriptionFamily("lte", "nas")
        val selection = requireNotNull(CellularSubscriptionSelection.fromIds(listOf("lte.nas.esm.plain.dl")))
        assertEquals(CellularSubscriptionGroupState.Partial, selection.groupState(nas))
        val allNas = requireNotNull(selection.withFamily(nas, true))
        assertEquals(listOf(2, 3, 4, 5, 82, 83, 84, 85), allNas.resolveRequest()!!.numericSourceIds)
        assertEquals(CellularSubscriptionGroupState.All, allNas.groupState(nas))
        assertEquals(CellularSubscriptionGroupState.None, allNas.withFamily(nas, false)!!.groupState(nas))
        assertEquals(CellularSubscriptionGroupState.All, selection.groupState(nas, listOf(2)))
        assertEquals(listOf(1, 2, 6), CellularSubscriptionSelection.selectAll(availableNumericSourceIds = listOf(6, 1, 2))!!.resolveRequest()!!.numericSourceIds)
        assertEquals(requestable.sorted(), CellularSubscriptionSelection.selectAll()!!.resolveRequest()!!.numericSourceIds)
    }

    @Test fun maximumCatalogSupportsSparseNonzeroU16IdsWithoutBitMasks() {
        val sources = (1..256).map { index ->
            CellularSubscriptionDefinition("synthetic.source_$index", if (index == 256) 65535 else index * 100,
                "Synthetic source $index", "vendor_dci_log", 0x5000 + index, 5, "gsm", "rr",
                listOf("complete_pdu"), "unknown", "synthetic", true, true, true, "not_implemented",
                "code_reference_only", CellularSubscriptionRateClass.Control, emptyList(), emptyList(), emptyList())
        }
        val fixture = testCatalog(sources.reversed())
        val request = CellularSubscriptionSelection.selectAll(fixture)!!.resolveRequest()!!
        assertEquals(256, request.numericSourceIds.size)
        assertEquals(sources.map { it.numericSourceId }, request.numericSourceIds)
        assertEquals(65535, request.numericSourceIds.last())
    }

    @Test fun catalogSelectionAndRequestCollectionsCannotBeMutated() {
        val dependencies = mutableListOf("lte.nas.esm.plain.dl")
        val source = sourceCopy(catalog.sources[0], dependencies)
        dependencies.clear()
        assertEquals(listOf("lte.nas.esm.plain.dl"), source.dependencies)
        val available = mutableListOf(1, 2)
        val request = requireNotNull(CellularSubscriptionSelection.fromIds(listOf(CellularSubscriptionIds.LTE_RRC_OTA))).resolveRequest(available)!!
        available.clear()
        assertEquals(setOf(1, 2), request.availableNumericSourceIds)
        assertThrows(UnsupportedOperationException::class.java) { (catalog.sources as MutableList<*>).clear() }
        assertThrows(UnsupportedOperationException::class.java) { (catalog.byId as MutableMap<*, *>).clear() }
        assertThrows(UnsupportedOperationException::class.java) { (source.dependencies as MutableList<*>).clear() }
        assertThrows(UnsupportedOperationException::class.java) { (request.numericSourceIds as MutableList<*>).clear() }
        val digest = catalog.sha256Bytes
        digest[0] = (digest[0].toInt() xor 0xff).toByte()
        assertFalse(digest.contentEquals(catalog.sha256Bytes))
    }

    @Test fun invalidDependencyGraphAndDuplicateSourceAllocationsAreRejected() {
        val first = sourceCopy(catalog.sources[0], listOf("lte.nas.esm.plain.dl"))
        val second = sourceCopy(catalog.sources[1], listOf("lte.rrc.ota"))
        assertThrows(IllegalArgumentException::class.java) { testCatalog(listOf(first, second)) }
        assertThrows(IllegalArgumentException::class.java) { testCatalog(listOf(first)) }
        assertThrows(IllegalArgumentException::class.java) { testCatalog(listOf(first, first)) }
    }

    companion object {
        internal fun sourceCopy(
            source: CellularSubscriptionDefinition, dependencies: Collection<String> = source.dependencies,
            requestable: Boolean = source.requestable, parserState: String = source.parserState
        ) = CellularSubscriptionDefinition(source.subscriptionId, source.numericSourceId, source.name, source.backend,
            source.code, source.equipmentGroup, source.rat, source.layer, source.contentKinds, source.direction,
            source.parserId, source.catalogued, source.sourceResolved, requestable, parserState, source.evidenceState,
            source.rateClass, dependencies, source.layouts, source.researchTasks)

        internal fun testCatalog(sources: List<CellularSubscriptionDefinition>) = CellularSubscriptionCatalog(
            1, "0".repeat(64), CellularSubscriptionCatalog.bundled.limits,
            CellularSubscriptionCatalog.bundled.backends.values, sources, emptyMap(), emptySet())

        internal fun dependencyCatalog(requestableDependency: Boolean = true): CellularSubscriptionCatalog {
            val base = CellularSubscriptionCatalog.bundled.sources
            return testCatalog(listOf(
                sourceCopy(base[0], listOf("lte.nas.esm.plain.dl")),
                sourceCopy(base[1], listOf("lte.nas.esm.plain.ul")),
                sourceCopy(base[2], requestable = requestableDependency),
                sourceCopy(base[3], listOf("lte.nas.esm.plain.ul"))
            ))
        }
    }
}
