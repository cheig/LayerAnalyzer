"""Compile and exercise CELL-S02 C tables/resolution on a host C11 compiler."""
import copy
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import check_cellular_subscriptions as checker
from tools import generate_cellular_subscriptions as generator
from tools.tests.test_cellular_subscriptions import ALLOCATED_CODES, LEGACY_CODES


def numbers(value):
    return [int(item) for item in value.split(",")] if value else []


@unittest.skipUnless(shutil.which(os.environ.get("CC", "cc")), "A host C11 compiler is required (run through WSL on Windows)")
class CellularSubscriptionNativeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.catalog = checker.load_catalog()
        cls.binary = cls.compile(cls.catalog, "bundled")

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    @classmethod
    def compile(cls, catalog, name):
        output_root = Path(cls.directory.name) / name
        generator.write_or_check(catalog, output_root)
        cpp = checker.ROOT / "app/src/main/cpp/cellular"
        binary = output_root / "catalog-test"
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic",
                        "-I", str(output_root / generator.C_HEADER_PATH.parent), "-I", str(cpp),
                        str(output_root / generator.C_SOURCE_PATH), str(cpp / "subscription_selection.c"),
                        str(checker.ROOT / "app/src/test/cpp/cellular_subscription_test.c"), "-o", str(binary)],
                       check=True, capture_output=True, text=True)
        return binary

    def resolve(self, cases, binary=None):
        transcript = []
        for selected, available in cases:
            transcript.append(" ".join(map(str, [len(selected), len(available), *selected, *available])))
        output = subprocess.run([str(binary or self.binary), "resolve"], input="\n".join(transcript) + "\n",
                                check=True, capture_output=True, text=True).stdout
        rows = [line.split("\t") for line in output.splitlines()]
        self.assertEqual(len(cases), len(rows))
        return [(int(row[1]), *[numbers(value) for value in row[2:]]) for row in rows]

    def test_compiled_c_catalog_matches_every_source_backend_limit_and_legacy_alias(self):
        rows = [line.split("\t") for line in subprocess.check_output([str(self.binary)], text=True).splitlines()]
        self.assertEqual(["META", str(self.catalog.definition["catalogVersion"]), str(len(ALLOCATED_CODES)), "256", "65535", "131072", "128", "4194304", "1800",
                          generator.catalog_sha256(self.catalog)], rows[0])
        actual = [row[1:] for row in rows if row[0] == "SRC"]
        self.assertEqual(len(ALLOCATED_CODES), len(actual))
        expected = []
        kind_bits = {"complete_pdu": 1, "configuration": 2, "header_only": 4, "measurement": 8,
                     "partial_pdu": 16, "protected_pdu": 32, "state_event": 64, "statistics": 128}
        rate_ids = {"control": 1, "configuration": 2, "high_volume": 3}
        by_id = {source["subscriptionId"]: source["numericSourceId"] for source in self.catalog.definition["subscriptions"]}
        for numeric_id, (code, source) in enumerate(zip(ALLOCATED_CODES, self.catalog.definition["subscriptions"]), 1):
            expected.append(list(map(str, [numeric_id, source["subscriptionId"], source["name"], f"0x{code:04X}", code >> 12,
                "vendor_dci_log", 2, 0, rate_ids[source["rateClass"]], int(source["requestable"]), 1, 1,
                int(source["parserState"] == "implemented"), sum(kind_bits[kind] for kind in source["contentKinds"]),
                source["rat"], source["layer"], source["direction"], source["parserId"], source["evidenceState"],
                ",".join(map(str, sorted(by_id[sid] for sid in source["dependencies"])))])))
        self.assertEqual(expected, actual)
        expected_aliases = {alias: [ALLOCATED_CODES.index(code) + 1 for code in codes] for alias, codes in LEGACY_CODES.items()}
        self.assertEqual(expected_aliases, {row[1]: numbers(row[2]) for row in rows if row[0] == "LEGACY"})
        self.assertEqual(["RETIRED", ""], rows[-1])

    def test_every_original_source_subset_resolves_exactly_and_rejects_empty(self):
        available = list(range(11, 0, -1))
        cases = [([source for source in available if mask & (1 << (source - 1))], available) for mask in range(2048)]
        for (selected, _), actual in zip(cases, self.resolve(cases)):
            self.assertEqual((0, sorted(selected), [], sorted(selected), sorted(available)) if selected else (1, [], [], [], []), actual)

    def test_invalid_ids_duplicates_unavailable_and_oversized_lists_leave_no_partial_request(self):
        cases = [([0], [1]), ([65535], [1]), ([1, 1], [1]), ([1], [1, 1]), ([1], []),
                 ([16], [1]), ([1], [1, 16]), ([1], [1, 65535]), ([1] * 257, [1]), ([1], [1] * 257)]
        expected_status = [4, 4, 3, 3, 6, 5, 5, 4, 2, 2]
        self.assertEqual([(status, [], [], [], []) for status in expected_status], self.resolve(cases))

    def test_shared_transitive_dependencies_and_backend_support_match_an_independent_oracle(self):
        catalog = copy.deepcopy(self.catalog)
        graph = {1: [2], 2: [3], 4: [3]}
        for numeric_id, dependencies in graph.items():
            catalog.definition["subscriptions"][numeric_id - 1]["dependencies"] = [
                catalog.definition["subscriptions"][dependency - 1]["subscriptionId"] for dependency in dependencies]
        binary = self.compile(catalog, "dependencies")
        rng = random.Random(20261124)
        cases = [([4, 1], [4, 3, 2, 1]), ([1], [1]), ([3, 1], [1, 2, 3]), ([4], [3, 4])]
        cases += [([i for i in range(1, 12) if rng.getrandbits(1)],
                   [i for i in range(1, 12) if rng.getrandbits(1)]) for _ in range(500)]
        for (selected, available), actual in zip(cases, self.resolve(cases, binary)):
            required = set(selected)
            pending = list(selected)
            while pending:
                for dependency in graph.get(pending.pop(), []):
                    if dependency not in required:
                        required.add(dependency)
                        pending.append(dependency)
            if not selected:
                expected = (1, [], [], [], [])
            elif not required <= set(available):
                expected = (6, [], [], [], [])
            else:
                expected = (0, sorted(selected), sorted(required - set(selected)), sorted(required), sorted(available))
            self.assertEqual(expected, actual)
        catalog.definition["subscriptions"][2]["requestable"] = False
        blocked = self.compile(catalog, "blocked-dependency")
        self.assertEqual([(5, [], [], [], [])], self.resolve([([1], [1, 2])], blocked))

    def test_maximum_catalog_sparse_u16_ids_and_full_directory_resolution(self):
        catalog = copy.deepcopy(self.catalog)
        for source in catalog.definition["subscriptions"]:
            source["requestable"] = True
        layout = next(layout for layout in catalog.layouts if layout["layoutId"] == "lte_rrc_ota_v30")
        group = next(entry for entry in catalog.types["types"] if entry["typeId"] == "lte.rrc")
        for index in range(len(ALLOCATED_CODES) + 1, 257):
            source = copy.deepcopy(catalog.definition["subscriptions"][0])
            source.update(subscriptionId=f"synthetic.source_{index}", numericSourceId=index if index < 256 else 65535,
                          name=f"Synthetic source {index}", code=f"0x{0x6000 + index:04X}", equipmentGroup="0x6",
                          layouts=[layout["layoutId"]])
            # Synthetic-only allocation; never written to the production catalog or device evidence.
            source["evidence"] = [{"referenceId": "qcsuper.log_types.py", "symbol": "SYNTHETIC_TEST_LOG", "value": source["code"]}]
            catalog.definition["subscriptions"].append(source)
            layout["subscriptionIds"].append(source["subscriptionId"])
            group["subscriptionIds"].append(source["subscriptionId"])
        binary = self.compile(catalog, "maximum")
        selected = list(range(1, 256)) + [65535]
        self.assertEqual([(0, selected, [], selected, selected)], self.resolve([(selected[::-1], selected[::-1])], binary))
        self.assertEqual([(4, [], [], [], [])], self.resolve([([256], selected)], binary))


if __name__ == "__main__":
    unittest.main()
