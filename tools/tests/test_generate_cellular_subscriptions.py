import copy
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import check_cellular_subscriptions as checker
from tools import generate_cellular_subscriptions as generator
from tools.tests.test_cellular_subscriptions import ALLOCATED_CODES, LEGACY_CODES


class CellularSubscriptionGeneratorTest(unittest.TestCase):
    def setUp(self):
        self.catalog = checker.load_catalog()

    def test_checked_in_kotlin_and_c_are_exact_outputs_of_the_validated_catalog(self):
        self.assertEqual(3, generator.write_or_check(self.catalog, check=True))
        digest = generator.catalog_sha256(self.catalog)
        self.assertEqual(hashlib.sha256(generator.canonical_json(self.catalog).encode("utf-8")).hexdigest(), digest)
        files = generator.generated_files(self.catalog)
        for path, content in files.items():
            expected = ", ".join("0x" + digest[i:i + 2] for i in range(0, 64, 2)) if path == generator.C_SOURCE_PATH else digest
            self.assertIn(expected, content, path)
        self.assertIn(f"CELLULAR_SUBSCRIPTION_SOURCE_COUNT {len(ALLOCATED_CODES)}u", files[generator.C_HEADER_PATH])
        self.assertIn(f"SOURCE_COUNT = {len(ALLOCATED_CODES)}", files[generator.KOTLIN_PATH])

    def test_whitespace_object_order_and_set_order_do_not_change_digest_or_outputs(self):
        shuffled = copy.deepcopy(self.catalog)
        shuffled.definition = json.loads(json.dumps(shuffled.definition, indent=4))
        shuffled.definition = dict(reversed(list(shuffled.definition.items())))
        shuffled.definition["subscriptions"].reverse()
        shuffled.definition["backends"].reverse()
        shuffled.definition["layoutFiles"].reverse()
        for ids in shuffled.definition["legacySelections"].values():
            ids.reverse()
        for source in shuffled.definition["subscriptions"]:
            for key in ("contentKinds", "dependencies", "layouts", "evidence", "researchTasks"):
                source[key].reverse()
        self.assertEqual(generator.catalog_sha256(self.catalog), generator.catalog_sha256(shuffled))
        self.assertEqual(generator.generated_files(self.catalog), generator.generated_files(shuffled))

    def test_kotlin_source_ids_codes_and_legacy_aliases_match_the_independent_allocation_baseline(self):
        kotlin = generator.generated_files(self.catalog)[generator.KOTLIN_PATH]
        stable_ids = dict(re.findall(r'const val ([A-Z0-9_]+) = "([a-z0-9_.]+)"', kotlin))
        blocks = re.findall(r"CellularSubscriptionDefinition\((.*?)\n            \)", kotlin, re.S)
        self.assertEqual(len(ALLOCATED_CODES), len(blocks))
        actual = []
        for block in blocks:
            key = re.search(r"subscriptionId = CellularSubscriptionIds\.([A-Z0-9_]+)", block)[1]
            numeric_id = int(re.search(r"numericSourceId = (\d+)", block)[1])
            code = int(re.search(r"code = (0x[0-9A-F]+)", block)[1], 16)
            actual.append((numeric_id, stable_ids[key], code))
        self.assertEqual(list(enumerate(ALLOCATED_CODES, 1)), [(numeric_id, code) for numeric_id, _, code in actual])
        codes_by_id = {sid: code for _, sid, code in actual}
        aliases = {}
        for alias, values in re.findall(r'"([a-z_]+_full)" to listOf\((.*?)\)', kotlin):
            aliases[alias] = [codes_by_id[sid] for sid in re.findall(r'"([a-z0-9_.]+)"', values)]
        self.assertEqual(LEGACY_CODES, aliases)

    def test_runtime_definition_dependency_and_requestability_changes_change_digest(self):
        original = generator.catalog_sha256(self.catalog)
        for update in ({"name": "Renamed LTE RRC"}, {"requestable": False},
                       {"dependencies": ["lte.nas.esm.plain.dl"]}):
            changed = copy.deepcopy(self.catalog)
            changed.definition["subscriptions"][0].update(update)
            checker.validate(changed)
            self.assertNotEqual(original, generator.catalog_sha256(changed))

    def test_stale_and_missing_files_fail_without_overwriting_any_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generator.write_or_check(self.catalog, root)
            generator.write_or_check(self.catalog, root, check=True)
            path = root / generator.C_SOURCE_PATH
            path.write_text("stale data\n", encoding="utf-8")
            before = {relative: (root / relative).read_bytes() for relative in generator.generated_files(self.catalog)}
            with self.assertRaisesRegex(checker.CatalogError, "stale generated catalog"):
                generator.write_or_check(self.catalog, root, check=True)
            self.assertEqual(before, {relative: (root / relative).read_bytes() for relative in before})
            path.unlink()
            with self.assertRaisesRegex(checker.CatalogError, "stale generated catalog"):
                generator.write_or_check(self.catalog, root, check=True)

    def test_regeneration_preserves_unchanged_files_and_accepts_checkout_line_endings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generator.write_or_check(self.catalog, root)
            times = {relative: (root / relative).stat().st_mtime_ns for relative in generator.generated_files(self.catalog)}
            generator.write_or_check(self.catalog, root)
            self.assertEqual(times, {relative: (root / relative).stat().st_mtime_ns for relative in times})
            for relative in times:
                path = root / relative
                path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
            generator.write_or_check(self.catalog, root, check=True)

    def test_invalid_catalogs_are_rejected_before_any_generation(self):
        def duplicate_id(catalog):
            catalog.definition["subscriptions"][1]["subscriptionId"] = catalog.definition["subscriptions"][0]["subscriptionId"]

        def cycle(catalog):
            catalog.definition["subscriptions"][0]["dependencies"] = ["lte.nas.esm.plain.dl"]
            catalog.definition["subscriptions"][1]["dependencies"] = ["lte.rrc.ota"]

        for mutate in (duplicate_id, cycle, lambda c: c.definition.update(maxSources=100),
                       lambda c: c.definition["resourceLimits"].update(maxRecordBytes=65536),
                       lambda c: c.definition["resourceLimits"].update(maxIpcFrameBytes=131073)):
            invalid = copy.deepcopy(self.catalog)
            mutate(invalid)
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(checker.CatalogError):
                    generator.write_or_check(invalid, directory)
                self.assertEqual([], list(Path(directory).iterdir()))

    def test_string_literals_do_not_turn_catalog_names_into_kotlin_expressions(self):
        changed = copy.deepcopy(self.catalog)
        changed.definition["subscriptions"][0]["name"] = 'LTE $name "OTA" \\ trace'
        output = generator.generated_files(changed)[generator.KOTLIN_PATH]
        self.assertIn('name = "LTE \\$name \\"OTA\\" \\\\ trace"', output)

    def test_legacy_mapping_cannot_expand_to_new_sources_or_lose_aliases(self):
        expanded = copy.deepcopy(self.catalog)
        expanded.definition["legacySelections"]["lte_rrc_full"].append("gsm.rr.signaling")
        with self.assertRaisesRegex(checker.CatalogError, "legacy source allocation changed"):
            generator.generated_files(expanded)
        missing = copy.deepcopy(self.catalog)
        missing.definition["legacySelections"].pop("lte_rrc_full")
        with self.assertRaisesRegex(checker.CatalogError, "five v4 aliases"):
            generator.generated_files(missing)
        reused = copy.deepcopy(self.catalog)
        reused.definition["retiredNumericSourceIds"] = [1]
        with self.assertRaisesRegex(checker.CatalogError, "retired numericSourceId"):
            generator.generated_files(reused)

    def test_distinct_stable_ids_cannot_collide_in_generated_constant_names(self):
        def rename(value):
            if isinstance(value, str):
                return "lte.rrc_ota" if value == "gsm.rr.signaling" else value
            if isinstance(value, list):
                return [rename(item) for item in value]
            if isinstance(value, dict):
                return {key: rename(item) for key, item in value.items()}
            return value

        collision = checker.Catalog(rename(self.catalog.definition), rename(self.catalog.types),
                                    rename(self.catalog.tasks), rename(self.catalog.references), rename(self.catalog.layouts))
        checker.validate(collision)
        with self.assertRaisesRegex(checker.CatalogError, "conflicting generated source symbols"):
            generator.generated_files(collision)


if __name__ == "__main__":
    unittest.main()
