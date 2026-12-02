package com.example.layanalyzer.capture.cellular

import org.junit.Assert.*
import org.junit.Test

class CellularMessageFilterTest {
    @Test fun lteClassificationUsesTheChannelAndPerChoiceNotSummary() {
        val cases = listOf(
            Triple(LteRrcChannel.UlCcch, 0x50, "RRC Connection Request"),
            Triple(LteRrcChannel.DlCcch, 0x60, "RRC Connection Setup"),
            Triple(LteRrcChannel.DlDcch, 0x20, "RRC Connection Reconfiguration"),
            Triple(LteRrcChannel.DlDcch, 0x28, "RRC Connection Release")
        )
        val results = cases.mapIndexed { i, (channel, first, _) ->
            classify(LteFullFixtures.record(i + 1L, channel.v30Number, byteArrayOf(first.toByte(), 0)))
        }
        assertEquals(cases.map { it.third }, results.map { it.messageName })
        assertEquals(listOf("uplink", "downlink", "downlink", "downlink"), results.map { it.direction })
        assertEquals(4, results.map { it.typePath }.distinct().size)
        assertTrue(classify(LteFullFixtures.record(channel = 9, pdu = byteArrayOf(0x80.toByte()))).unknown)
        assertTrue(classify(LteFullFixtures.record(channel = 9, pdu = byteArrayOf(0x28), fragment = 1)).unknown)
    }

    @Test fun nasAndSipUseStableTypeValuesInsteadOfSummaryText() {
        val messages = CellularReadableFixtures.samples.mapIndexed { i, sample -> classify(CellularReadableFixtures.record(i + 1L, sample)) }
        assertEquals(listOf("MIB", "MIB", "INVITE", "ESM Information Request", "Registration Complete"),
            messages.map { it.messageName })
        assertEquals("downlink", messages[3].direction)
        assertNull(messages[2].direction)
    }

    @Test fun parentOverridesAndDirectionsAreIndependent() {
        val up = classify(LteFullFixtures.record(channel = 10, pdu = byteArrayOf(0x50, 0)))
        val down = classify(LteFullFixtures.record(channel = 9, pdu = byteArrayOf(0x28, 0)))
        val tree = CellularMessageFilter.tree(listOf(up, down)).flatten()
        val lte = tree.getValue("type/lte")
        val uplink = tree.getValue("direction/uplink")
        val release = tree.getValue(down.typePath)
        val onlyRelease = CellularMessageFilter.selectNone().toggle(release)
        assertTrue(onlyRelease.matches(down))
        assertFalse(onlyRelease.matches(up))
        assertEquals(CellularMessageSelectionState.Partial, onlyRelease.state(lte))
        val exceptUplink = onlyRelease.toggle(lte).toggle(uplink)
        assertEquals(CellularMessageSelectionState.All, exceptUplink.state(lte))
        assertFalse(exceptUplink.matches(up))
        assertTrue(exceptUplink.matches(down))
        assertFalse(exceptUplink.toggle(lte).matches(down))
    }

    @Test fun unknownBecomesClassifiedAndTreeSearchDoesNotChangeSelectionScope() {
        val record = LteFullFixtures.record(channel = 9, pdu = byteArrayOf(0x28, 0))
        val pending = CellularMessageFilter.classify(CellularLiveMessage(record, 0,
            source = CellularRecordParser().parse(record).source))
        val decoded = classify(record)
        val tree = CellularMessageFilter.tree(listOf(pending, decoded), "connection release").flatten()
        assertTrue(pending.unknown)
        assertTrue("type/lte" in tree)
        assertFalse("type/nr" in tree)
        val onlyRelease = CellularMessageFilter.selectNone().toggle(tree.getValue(decoded.typePath))
        assertFalse(onlyRelease.matches(pending))
        assertTrue(onlyRelease.matches(decoded))
    }

    @Test fun dynamicTypesAndPersistedRulesAreBounded() {
        val dynamic = (0..300).map { CellularLiveClassification("lte", "phy", null, null,
            CellularMessageType("sample$it", "Measurement $it", "measurement")) }
        val tree = CellularMessageFilter.tree(dynamic).flatten()
        assertEquals(CellularMessageFilter.MAX_DYNAMIC_MESSAGES, tree.getValue("type/lte/phy/none/measurement").children.size)
        var saved = setOf("-type/lte", "-type/\u0001invalid", "x".repeat(257))
        val store = CellularMessageFilterStore({ key -> if (key == "cellular_message_filter_v1") saved else null },
            { _, keys -> saved = keys })
        assertEquals(setOf("-type/lte"), store.load())
        store.save(setOf("-type/nr", "\u0001bad"))
        assertEquals(setOf("-type/nr"), saved)
    }

    private fun classify(record: FullLogRecord): CellularLiveClassification {
        val result = CellularRecordParser().parse(record)
        return CellularMessageFilter.classify(liveRow(record, 0, result.source, entry = result.entries.single()).copy(info = "Misleading summary"))
    }

    private fun List<CellularMessageFilterNode>.flatten(): Map<String, CellularMessageFilterNode> = buildMap {
        fun add(node: CellularMessageFilterNode) { put(node.key, node); node.children.forEach(::add) }
        this@flatten.forEach(::add)
    }
}
