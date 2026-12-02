import copy
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import check_cellular_subscriptions as checker


# Independent allocation baseline from plan sections 5.2..5.7. IDs are not
# derived from catalog sorting or from the evidence values being checked.
ALLOCATED_CODES = [
    0xB0C0, 0xB0E2, 0xB0E3, 0xB0EC, 0xB0ED, 0x156E, 0xB821, 0xB800, 0xB801, 0xB80A, 0xB80B,
    0x512F, 0x5B2F, 0x5226, 0x5230, 0x51FD, 0x51FE, 0x51FF, 0x5BFD, 0x5BFE, 0x5BFF,
    0x412F, 0x412B, 0x713A, 0x7B3A, 0x4135, 0x413C, 0x4145, 0x4146, 0x4168, 0x4169,
    0x7130, 0x7131, 0x7135, 0x4125, 0x4127,
    0xB061, 0xB062, 0xB063, 0xB064, 0xB081, 0xB091, 0xB082, 0xB092, 0xB087, 0xB097,
    0xB0A0, 0xB0B0, 0xB0A1, 0xB0B1, 0xB0A2, 0xB0B2, 0xB0A3, 0xB0B3, 0xB0A4, 0xB0B4,
    0xB0A5, 0xB0B5, 0xB0C1, 0xB0C2, 0xB0CD, 0xB17F, 0xB180, 0xB193, 0xB197,
    0xB167, 0xB168, 0xB169, 0xB16A,
    0xB822, 0xB823, 0xB825, 0xB826, 0xB97F, 0xB881, 0xB883, 0xB888, 0xB889, 0xB88A,
    0xB84D, 0xB861,
    0xB0E0, 0xB0E1, 0xB0EA, 0xB0EB, 0xB808, 0xB809, 0xB814, 0xB80C,
    0x1830, 0x1831, 0x1832, 0x17F2,
    0x1007, 0x107C, 0x106E, 0x1071, 0x1277, 0x118A, 0x12A1, 0x12B6,
    0x1004, 0x1005, 0x1006, 0x1008,
]
LEGACY_CODES = {
    "lte_rrc_full": [0xB0C0],
    "eps_nas_full": [0xB0E2, 0xB0E3, 0xB0EC, 0xB0ED],
    "ims_sip_full": [0x156E],
    "nr_rrc_full": [0xB821],
    "fivegs_nas_full": [0xB800, 0xB801, 0xB80A, 0xB80B],
}
REQUIRED_TYPES = {
    "gsm.rr", "gsm.mm", "gsm.cc", "gsm.sms", "gsm.ss_ussd", "gsm.lapdm",
    "gprs.gmm", "gprs.sm", "gprs.rlc_mac", "gprs.packet_system_information",
    "umts.rrc", "umts.nas.cc", "umts.nas.mm", "umts.nas.gmm", "umts.nas.sm", "umts.nas.sms",
    "umts.system_information", "umts.rlc", "umts.state_configuration",
    "cdma.paging", "cdma.access", "cdma.sync", "cdma.forward", "cdma.reverse",
    "evdo.control", "evdo.connection", "evdo.rlp", "evdo.measurement",
    "lte.rrc", "lte.nas.emm", "lte.nas.esm", "lte.mib", "lte.serving_configuration",
    "lte.mac.transport_block", "lte.mac.rach", "lte.rlc.configuration", "lte.rlc.pdu", "lte.rlc.statistics",
    "lte.pdcp.configuration", "lte.pdcp.pdu", "lte.pdcp.statistics",
    "nr.rrc", "nr.nas.mm", "nr.nas.sm", "nr.nas.protected", "nr.mib", "nr.serving_configuration",
    "nr.mac.rach", "nr.mac.schedule", "nr.mac.statistics", "nr.rlc.statistics", "nr.pdcp.control_pdu",
    "nr.mac.complete_pdu", "nr.rlc.configuration_pdu", "nr.pdcp.configuration_data_pdu", "nr.sdap",
    "phy.lte.serving_neighbor", "phy.nr.serving_neighbor_beam", "phy.lte.rach", "phy.harq",
    "phy.pusch_power", "phy.pucch_power", "phy.scheduling", "phy.transport_block", "phy.iq",
    "ims.sip", "ims.sdp", "ims.registration", "ims.volte", "ims.call_statistics",
    "associated.nas_sms", "associated.lpp", "associated.sip_message_sms", "associated.cbs",
}
SOURCE_GAPS = {
    "nr.mac.complete_pdu", "nr.rlc.configuration_pdu", "nr.pdcp.configuration_data_pdu", "nr.sdap", "phy.pusch_power",
    "phy.pucch_power", "phy.transport_block", "phy.iq", "associated.cbs",
}


class CellularSubscriptionCatalogTest(unittest.TestCase):
    def setUp(self):
        self.catalog = checker.load_catalog()
        self.sources = self.catalog.definition["subscriptions"]
        self.by_code = {int(source["code"], 16): source for source in self.sources}

    def test_all_named_codes_and_fixed_numeric_allocations(self):
        self.assertEqual(len(ALLOCATED_CODES), checker.validate(self.catalog)["subscriptions"])
        self.assertEqual(set(ALLOCATED_CODES), set(self.by_code))
        for numeric_id, code in enumerate(ALLOCATED_CODES, 1):
            with self.subTest(code=hex(code)):
                self.assertEqual(numeric_id, self.by_code[code]["numericSourceId"])
                self.assertEqual(f"0x{code >> 12:X}", self.by_code[code]["equipmentGroup"])
        self.assertEqual("lte.mac.dl_transport_block", self.by_code[0xB063]["subscriptionId"])
        self.assertEqual("lte.mac.ul_transport_block", self.by_code[0xB064]["subscriptionId"])

    def test_old_five_aliases_expand_to_exactly_the_old_eleven_sources(self):
        by_id = {source["subscriptionId"]: int(source["code"], 16) for source in self.sources}
        actual = {alias: [by_id[sid] for sid in selected]
                  for alias, selected in self.catalog.definition["legacySelections"].items()}
        self.assertEqual(LEGACY_CODES, actual)

    def test_requestable_and_implemented_distinguish_raw_only_sources(self):
        expected = set(ALLOCATED_CODES[:15]) | {0x412F, 0x713A, 0x7B3A, 0x4135, 0x413C, 0x4145,
                                                 0x4146, 0x7130, 0x7131, 0x7135, 0x4125, 0x4127,
                                                 0xB0C1, 0xB0C2, 0xB822, 0xB823, 0xB0E0, 0xB0E1, 0xB0EA,
                                                 0xB0EB, 0xB808, 0xB809, 0xB814, 0xB80C}
        expected |= set(ALLOCATED_CODES[36:58]) - {0xB0A1}
        expected |= {0xB97F, 0xB881, 0xB883, 0xB888, 0xB889, 0xB84D, 0xB861}
        expected |= {0x1007, 0x107C, 0x106E, 0x1071, 0x1277, 0x118A, 0x12A1}
        expected |= {0xB17F, 0xB180, 0xB193, 0xB197, 0x1830, 0x1832}
        raw_only = {0xB825, 0xB826, 0xB88A, 0x12B6, 0x1004, 0x1005, 0x1006, 0x1008,
                    0xB167, 0xB168, 0xB169, 0xB16A, 0x1831, 0x17F2}
        self.assertEqual(expected | raw_only, {int(source["code"], 16) for source in self.sources if source["requestable"]})
        self.assertEqual(expected, {int(source["code"], 16) for source in self.sources if source["parserState"] == "implemented"})

    def test_every_product_type_has_a_source_or_a_concrete_source_task(self):
        types = {entry["typeId"]: entry for entry in self.catalog.types["types"]}
        tasks = {entry["taskId"]: entry for entry in self.catalog.tasks["tasks"]}
        self.assertTrue(REQUIRED_TYPES <= types.keys())
        self.assertEqual(SOURCE_GAPS, {tid for tid, entry in types.items() if not entry["subscriptionIds"]})
        for tid in SOURCE_GAPS:
            entry = types[tid]
            self.assertTrue(any(tasks[task_id]["kind"] == "source" for task_id in entry["researchTasks"]))
        self.assertEqual(types["gsm.rr"]["subscriptionIds"], types["gsm.mm"]["subscriptionIds"])
        self.assertEqual(types["ims.sip"]["subscriptionIds"], types["ims.sdp"]["subscriptionIds"])

    def test_content_and_ambiguous_direction_do_not_imply_full_pdu_support(self):
        self.assertIn("header_only", self.by_code[0xB063]["contentKinds"])
        self.assertIn("header_only", self.by_code[0xB064]["contentKinds"])
        self.assertEqual(["statistics"], self.by_code[0xB881]["contentKinds"])
        self.assertEqual(["statistics"], self.by_code[0xB888]["contentKinds"])
        self.assertEqual(["header_only"], self.by_code[0xB861]["contentKinds"])
        self.assertEqual(["configuration"], self.by_code[0xB0C1]["contentKinds"])
        self.assertEqual(["configuration"], self.by_code[0xB822]["contentKinds"])
        self.assertNotIn("complete_pdu", self.by_code[0x1277]["contentKinds"])
        self.assertEqual("nr.nas.protected.dl", self.by_code[0xB808]["subscriptionId"])
        self.assertEqual("nr.nas.protected.ul", self.by_code[0xB809]["subscriptionId"])
        self.assertEqual("unknown", self.by_code[0xB814]["direction"])
        self.assertEqual("unknown", self.by_code[0x156E]["direction"])
        self.assertEqual("0x0002", self.catalog.definition["backends"][0]["processorMask"])

    def test_existing_layout_offsets_use_the_callback_body_base(self):
        layouts = {entry["layoutId"]: entry for entry in self.catalog.layouts}
        for lid, version, fields in [
            ("lte_rrc_ota_v30", 30, {"channel": 14, "pdu_length": 19, "fragment": 23, "pdu": 24}),
            ("nr_rrc_ota_v23", 23, {"channel": 24, "pdu_length": 29, "fragment": 34, "pdu": 35}),
            ("eps_nas_plain_v1", 1, {"pdu": 4}),
            ("fivegs_nas_plain_v1", 1, {"pdu": 7}),
            ("ims_sip_v1", 1, {"call_id_length": 3, "logged_message_length": 6, "call_id": 16}),
        ]:
            with self.subTest(layout=lid):
                self.assertEqual([version], layouts[lid]["versions"])
                offsets = {field["name"]: field["offset"] for field in layouts[lid]["fields"]}
                for name, offset in fields.items():
                    self.assertEqual(offset, offsets[name])
        self.assertEqual(72, layouts["nr_mac_pdsch_stats_reference"]["arrays"][0]["minEntryBytes"])
        for lid, subpacket_id, versions in [
            ("lte_rlc_dl_config_reference", "0x40", [1, 2]),
            ("lte_rlc_ul_config_reference", "0x45", [1, 3]),
            ("lte_rlc_dl_am_pdu_reference", "0x41", [3, 4]),
            ("lte_rlc_ul_am_pdu_reference", "0x46", [3, 4]),
            ("lte_pdcp_config_dl_reference", "0xC0", [2, 4, 24]),
            ("lte_pdcp_config_ul_reference", "0xC1", [2, 3, 24]),
            ("lte_pdcp_control_pdu_dl_reference", "0xC2", [1, 24]),
            ("lte_pdcp_control_pdu_ul_reference", "0xC2", [1, 24]),
            ("lte_serving_measurement_response_reference", "0x19", [36, 48, 50]),
        ]:
            with self.subTest(layout=lid):
                self.assertEqual([1], layouts[lid]["versions"])
                self.assertEqual(subpacket_id, layouts[lid]["subpackets"][0]["id"])
                self.assertEqual(versions, layouts[lid]["subpackets"][0]["versions"])

    def reject(self, mutate, message):
        catalog = copy.deepcopy(self.catalog)
        mutate(catalog)
        with self.assertRaisesRegex(checker.CatalogError, message):
            checker.validate(catalog)

    def test_duplicate_numeric_id_and_backend_code_are_rejected(self):
        self.reject(lambda c: c.definition["subscriptions"][1].update(numericSourceId=1), "numericSourceId")
        self.reject(lambda c: c.definition["subscriptions"][1].update(code="0xB0C0"), "backend/code")

    def test_item_id_cannot_replace_the_complete_diag_code(self):
        self.reject(lambda c: c.definition["subscriptions"][0].update(code="0x00C0"), "equipment group")
        self.reject(lambda c: c.definition["subscriptions"][0]["evidence"][0].update(groupBase="0x5000"), "full code")

    def test_missing_dependencies_and_cycles_are_rejected(self):
        self.reject(lambda c: c.definition["subscriptions"][0].update(dependencies=["unknown.source"]), "unknown ID")

        def cycle(catalog):
            sources = catalog.definition["subscriptions"]
            sources[0]["dependencies"] = [sources[1]["subscriptionId"]]
            sources[1]["dependencies"] = [sources[0]["subscriptionId"]]

        self.reject(cycle, "dependency cycle")

    def test_unresolved_types_and_layouts_cannot_lose_their_gaps(self):
        def clear_gap(catalog):
            next(entry for entry in catalog.types["types"] if entry["typeId"] == "nr.sdap")["researchTasks"] = []

        self.reject(clear_gap, "source research task")
        self.reject(lambda c: c.definition["subscriptions"][15].update(parserState="implemented"), "parserState")
        self.reject(lambda c: c.layouts[-1].update(versions=[1]), "unresolved layout")

    def test_catalog_limit_and_unpinned_references_are_rejected(self):
        self.reject(lambda c: c.definition.update(maxSources=100), "catalog limit")
        self.reject(lambda c: c.references["references"][0].update(commit="main"), "full commit")
        self.reject(lambda c: c.references["references"][0].update(url="https://github.com/fgsect/scat/blob/master/diagcmd.py"), "unpinned")

    def test_duplicate_json_keys_cannot_silently_override_a_source(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "catalog.json"
            path.write_text('{"schemaVersion":1,"code":"0xB0C0","code":"0x00C0"}', encoding="utf-8")
            with self.assertRaisesRegex(checker.CatalogError, "duplicate JSON key"):
                checker.read_json(path)


if __name__ == "__main__":
    unittest.main()
