#!/usr/bin/env python3
"""Validate the CELL-S01 source catalog without a device or network access.

--reference-root optionally verifies the pinned upstream files downloaded into
<root>/<project>/<path>. This checker does not generate Kotlin/C or enable logs.
"""
import argparse
import ast
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CATALOG = ROOT / "app/src/main/cellular/subscriptions.json"
CONTENT_KINDS = {
    "complete_pdu", "header_only", "partial_pdu", "configuration", "measurement",
    "statistics", "state_event", "protected_pdu",
}
DIRECTIONS = {"uplink", "downlink", "by_channel", "from_record", "unknown", "not_applicable"}
RATS = {"gsm", "gprs", "umts", "cdma", "evdo", "lte", "nr", "ims"}
VERSION_ENCODINGS = {"u8", "u32le", "minor_u16le_major_u16le", "absent_in_reference", "unresolved"}
RESOURCE_LIMITS = {
    "maxRecordBytes": 65535,
    "maxIpcFrameBytes": 131072,
    "queueMaxRecords": 128,
    "queueMaxBytes": 4194304,
    "captureMaxSeconds": 1800,
}
# IPC v4/old preferences are frozen independently of additions to the catalog.
LEGACY_SOURCE_ALLOCATIONS = {
    "lte_rrc_full": {"lte.rrc.ota": (1, 0xB0C0)},
    "eps_nas_full": {
        "lte.nas.esm.plain.dl": (2, 0xB0E2), "lte.nas.esm.plain.ul": (3, 0xB0E3),
        "lte.nas.emm.plain.dl": (4, 0xB0EC), "lte.nas.emm.plain.ul": (5, 0xB0ED),
    },
    "ims_sip_full": {"ims.sip.message": (6, 0x156E)},
    "nr_rrc_full": {"nr.rrc.ota": (7, 0xB821)},
    "fivegs_nas_full": {
        "nr.nas.sm.plain.dl": (8, 0xB800), "nr.nas.sm.plain.ul": (9, 0xB801),
        "nr.nas.mm.plain.dl": (10, 0xB80A), "nr.nas.mm.plain.ul": (11, 0xB80B),
    },
}


class CatalogError(ValueError):
    pass


@dataclass
class Catalog:
    definition: dict
    types: dict
    tasks: dict
    references: dict
    layouts: list


def require(condition, message):
    if not condition:
        raise CatalogError(message)


def integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def hex_value(value, digits, context):
    require(isinstance(value, str) and re.fullmatch(r"0x[0-9A-F]{" + str(digits) + "}", value),
            f"{context}: expected a complete uppercase {digits}-digit hex value")
    return int(value, 16)


def relative_path(value):
    require(isinstance(value, str) and value and "\\" not in value and ":" not in value,
            f"invalid relative path: {value!r}")
    path = PurePosixPath(value)
    require(not path.is_absolute() and ".." not in path.parts, f"invalid relative path: {value!r}")
    return path


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path):
    with path.open(encoding="utf-8") as source:
        data = json.load(source, object_pairs_hook=unique_object)
    require(isinstance(data, dict) and integer(data.get("schemaVersion"), 1, 1), f"{path.name}: schemaVersion must be 1")
    return data


def load_catalog(path=DEFAULT_CATALOG):
    path = Path(path)
    definition = read_json(path)

    def companion(key):
        return read_json(path.parent / relative_path(definition[key]))

    layouts = []
    for filename in definition["layoutFiles"]:
        layouts.extend(read_json(path.parent / relative_path(filename))["layouts"])
    return Catalog(definition, companion("typeCatalogFile"), companion("researchTasksFile"),
                   companion("referencesFile"), layouts)


def index_unique(rows, key, context):
    require(isinstance(rows, list), f"{context}: expected a list")
    index = {}
    for row in rows:
        require(isinstance(row, dict), f"{context}: expected an object")
        value = row.get(key)
        require(isinstance(value, str) and value, f"{context}: missing {key}")
        require(value not in index, f"{context}: duplicate {key} {value}")
        index[value] = row
    return index


def links(values, index, context, nonempty=False):
    require(isinstance(values, list) and all(isinstance(value, str) for value in values),
            f"{context}: expected a list of IDs")
    require(len(values) == len(set(values)), f"{context}: duplicate ID")
    require(not nonempty or values, f"{context}: must not be empty")
    for value in values:
        require(value in index, f"{context}: unknown ID {value}")


def evidence_links(evidence, references, context, nonempty=True):
    require(isinstance(evidence, list) and (evidence or not nonempty), f"{context}: missing evidence")
    for item in evidence:
        require(isinstance(item, dict) and item.get("referenceId") in references, f"{context}: unknown reference")
        require(isinstance(item.get("symbol"), str) and item["symbol"], f"{context}: missing reference symbol")


def validate(catalog):
    definition = catalog.definition
    sources = index_unique(definition["subscriptions"], "subscriptionId", "sources")
    backends = index_unique(definition["backends"], "backendId", "backends")
    references = index_unique(catalog.references["references"], "referenceId", "references")
    layouts = index_unique(catalog.layouts, "layoutId", "layouts")
    tasks = index_unique(catalog.tasks["tasks"], "taskId", "tasks")
    types = index_unique(catalog.types["types"], "typeId", "types")
    groups = index_unique(catalog.types["groups"], "groupId", "groups")
    require(integer(definition["catalogVersion"], 1, 0xffffffff), "invalid catalogVersion")
    require(integer(definition["maxSources"], 1, 256) and 0 < len(sources) <= definition["maxSources"],
            "source count exceeds catalog limit")
    limits = definition.get("resourceLimits")
    require(isinstance(limits, dict) and limits.keys() == RESOURCE_LIMITS.keys(), "invalid resourceLimits")
    for key, expected in RESOURCE_LIMITS.items():
        require(integer(limits[key], expected, expected), f"resourceLimits: invalid {key}")
    require(definition["numericSourceIdPolicy"] == "append_only_nonzero_u16", "invalid numericSourceIdPolicy")
    retired = definition["retiredNumericSourceIds"]
    require(isinstance(retired, list) and all(integer(value, 1, 65535) for value in retired)
            and len(set(retired)) == len(retired), "invalid retired numeric source IDs")

    for ref in references.values():
        require(isinstance(ref.get("commit"), str) and re.fullmatch(r"[0-9a-f]{40}", ref["commit"]),
                f"{ref['referenceId']}: reference must pin a full commit")
        require(isinstance(ref.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]),
                f"{ref['referenceId']}: missing file SHA-256")
        relative_path(ref["path"])
        if ref["project"] == "layeranalyzer":
            require(ref["commit"] == catalog.references["projectBaselineCommit"], "project baseline mismatch")
        else:
            require(ref["project"] in {"scat", "qcsuper", "mobileinsight", "modemmanager"}, "unknown reference project")
            expected = f"https://github.com/{ref['repository']}/blob/{ref['commit']}/{ref['path']}"
            require(ref["url"] == expected, f"{ref['referenceId']}: unpinned reference URL")
    for backend in backends.values():
        require(re.fullmatch(r"[a-z][a-z0-9_]*", backend["backendId"]), "invalid backendId")
        require(isinstance(backend.get("processorName"), str) and backend["processorName"], "missing processorName")
        hex_value(backend["processorMask"], 4, "DCI processorMask")
        require(integer(backend["processorIndex"], 0, 65535), "invalid DCI processorIndex")
        evidence_links([backend["processorEvidence"]], references, backend["backendId"])

    numeric_ids = set(retired)
    backend_codes = set()
    for sid, source in sources.items():
        require(re.fullmatch(r"[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+", sid), f"{sid}: invalid stable ID")
        require(isinstance(source.get("name"), str) and source["name"] and "\x00" not in source["name"],
                f"{sid}: missing or invalid name")
        numeric_id = source["numericSourceId"]
        require(integer(numeric_id, 1, 65535), f"{sid}: invalid numericSourceId")
        require(numeric_id not in numeric_ids, f"{sid}: duplicate or retired numericSourceId {numeric_id}")
        numeric_ids.add(numeric_id)
        code = hex_value(source["code"], 4, sid)
        group = hex_value(source["equipmentGroup"], 1, sid)
        require(code >> 12 == group and group != 0, f"{sid}: equipment group does not match full code")
        require(source["backend"] in backends, f"{sid}: unknown backend")
        backend_code = (source["backend"], code)
        require(backend_code not in backend_codes, f"{sid}: duplicate backend/code")
        backend_codes.add(backend_code)
        require(source["rat"] in RATS and isinstance(source["layer"], str) and source["layer"], f"{sid}: invalid RAT/layer")
        links(source["contentKinds"], CONTENT_KINDS, sid + " contentKinds", nonempty=True)
        require(source["direction"] in DIRECTIONS, f"{sid}: invalid direction")
        require(source["rateClass"] in {"control", "configuration", "high_volume"}, f"{sid}: invalid rateClass")
        require(source["catalogued"] is True and source["sourceResolved"] is True, f"{sid}: unresolved source cannot have a fixed code")
        require(type(source["requestable"]) is bool, f"{sid}: invalid requestable state")
        require(source["parserState"] in {"implemented", "not_implemented"}, f"{sid}: invalid parserState")
        require(source["evidenceState"] == "code_reference_only", f"{sid}: catalog must not claim device/session verification")
        require(isinstance(source["parserId"], str) and source["parserId"], f"{sid}: missing parserId")
        links(source["dependencies"], sources, sid + " dependencies")
        links(source["layouts"], layouts, sid + " layouts", nonempty=True)
        links(source["researchTasks"], tasks, sid + " researchTasks")
        evidence_links(source["evidence"], references, sid)
        for item in source["evidence"]:
            value = hex_value(item["value"], 4, sid + " evidence")
            if "groupBase" in item:
                base = hex_value(item["groupBase"], 4, sid + " groupBase")
                require(base & 0xfff == 0 and value <= 0xfff, f"{sid}: invalid group/item encoding")
                value += base
            require(value == code, f"{sid}: evidence value does not resolve to full code")
        implemented = any(layouts[lid]["status"] == "implemented" for lid in source["layouts"])
        require((source["parserState"] == "implemented") == implemented, f"{sid}: parserState disagrees with layouts")
        for lid in source["layouts"]:
            require(sid in layouts[lid]["subscriptionIds"], f"{sid}: layout/source mismatch {lid}")
        if not implemented:
            require(source["researchTasks"], f"{sid}: unimplemented layout needs a research task")

    visiting, complete = set(), set()

    def visit(sid):
        require(sid not in visiting, f"dependency cycle at {sid}")
        if sid in complete:
            return
        visiting.add(sid)
        for dependency in sources[sid]["dependencies"]:
            visit(dependency)
        visiting.remove(sid)
        complete.add(sid)

    for sid in sources:
        visit(sid)
    legacy_selections = definition["legacySelections"]
    require(isinstance(legacy_selections, dict) and legacy_selections.keys() == LEGACY_SOURCE_ALLOCATIONS.keys(),
            "legacy selections must retain the five v4 aliases")
    legacy_seen = set()
    for old_id, selected in legacy_selections.items():
        links(selected, sources, old_id, nonempty=True)
        allocated = {sid: (sources[sid]["numericSourceId"], int(sources[sid]["code"], 16)) for sid in selected}
        require(allocated == LEGACY_SOURCE_ALLOCATIONS[old_id], f"{old_id}: legacy source allocation changed")
        require(not legacy_seen.intersection(selected), f"{old_id}: duplicate legacy source mapping")
        legacy_seen.update(selected)

    covered_sources, used_tasks, used_groups = set(), set(), set()
    for type_id, entry in types.items():
        require(entry["groupId"] in groups, f"{type_id}: unknown type group")
        used_groups.add(entry["groupId"])
        links(entry["subscriptionIds"], sources, type_id + " sources")
        links(entry["researchTasks"], tasks, type_id + " tasks")
        require(entry["subscriptionIds"] or any(tasks[tid]["kind"] == "source" for tid in entry["researchTasks"]),
                f"{type_id}: unknown code needs a source research task")
        covered_sources.update(entry["subscriptionIds"])
        used_tasks.update(entry["researchTasks"])
    require(covered_sources == set(sources), f"sources missing type coverage: {sorted(set(sources) - covered_sources)}")
    require(used_groups == set(groups), "empty type group")

    for lid, entry in layouts.items():
        links(entry["subscriptionIds"], sources, lid + " sources", nonempty=True)
        links(entry["researchTasks"], tasks, lid + " tasks")
        used_tasks.update(entry["researchTasks"])
        require(entry["status"] in {"implemented", "reference_only", "unresolved"}, f"{lid}: invalid layout state")
        require(entry["offsetBase"] == "body_after_12_byte_diag_envelope", f"{lid}: ambiguous offset base")
        require(entry["versionField"]["encoding"] in VERSION_ENCODINGS, f"{lid}: invalid version encoding")
        version_offset = entry["versionField"]["offset"]
        require(version_offset is None or integer(version_offset, 0, 65534), f"{lid}: invalid version offset")
        for version in entry["versions"]:
            require(integer(version, 0, 0xffffffff) or (isinstance(version, dict)
                    and integer(version.get("major"), 0, 65535) and integer(version.get("minor"), 0, 65535)),
                    f"{lid}: invalid version")
        for subpacket in entry["subpackets"]:
            hex_value(subpacket["id"], 2, lid + " subpacket ID")
            require(subpacket["versions"] and all(integer(version, 0, 255) for version in subpacket["versions"]),
                    f"{lid}: invalid subpacket version")
        index_unique(entry["fields"], "name", lid + " fields")
        for field in entry["fields"]:
            offset = field["offset"]
            require(integer(offset, 0, 65534) or (isinstance(offset, str) and offset), f"{lid}: invalid field offset")
            require(isinstance(field["encoding"], str) and field["encoding"], f"{lid}: missing field encoding")
        for array in entry["arrays"]:
            require(integer(array["maxEncodedCount"], 1, 65535), f"{lid}: missing array bound")
            require(array["minEntryBytes"] is None or integer(array["minEntryBytes"], 1, 65535), f"{lid}: invalid array entry size")
        for sid in entry["subscriptionIds"]:
            require(lid in sources[sid]["layouts"], f"{lid}: source/layout mismatch {sid}")
        if entry["status"] == "implemented":
            encoding = entry["versionField"]["encoding"]
            # Earlier unversioned layouts used 0 as a sentinel, not as a wire value.
            has_layout_version = (encoding == "absent_in_reference" and version_offset is None and entry["versions"] in ([], [0])) or (
                encoding not in {"absent_in_reference", "unresolved"} and version_offset is not None and bool(entry["versions"]))
            require(has_layout_version and entry["fields"] and entry["lengths"], f"{lid}: implemented layout needs exact bounds/version")
        else:
            require(entry["gaps"] and entry["researchTasks"], f"{lid}: incomplete layout needs a documented gap")
        if entry["status"] == "unresolved":
            require(entry["versionField"]["encoding"] == "unresolved" and not entry["versions"] and not entry["fields"],
                    f"{lid}: unresolved layout cannot claim known fields/versions")
        evidence_links(entry["evidence"], references, lid)
        require(entry["sampleEvidence"]["state"] in {"none", "existing_synthetic"}, f"{lid}: invalid sample evidence state")
        for sample in entry["sampleEvidence"]["paths"]:
            require((ROOT / relative_path(sample)).is_file(), f"{lid}: missing sample evidence {sample}")
    for sid, source in sources.items():
        used_tasks.update(source["researchTasks"])
    require(used_tasks == set(tasks), "orphan research task")
    for tid, entry in tasks.items():
        require(re.fullmatch(r"CELL-S01-R\d{2}", tid), f"{tid}: invalid research task ID")
        require(re.fullmatch(r"CELL-S\d{2}", entry["ownerTask"]), f"{tid}: missing owner task")
        require(entry["kind"] in {"source", "layout", "backend"} and entry["status"] == "open", f"{tid}: invalid task state")
        require(entry["questions"] and entry["acceptance"], f"{tid}: missing research scope/acceptance")
        links(entry["subscriptionIds"], sources, tid + " sources")
        evidence_links(entry["references"], references, tid, nonempty=False)
        if entry["kind"] == "source":
            require(not entry["subscriptionIds"], f"{tid}: unresolved source must not have a placeholder code")
    return {"subscriptions": len(sources), "types": len(types), "layouts": len(layouts), "researchTasks": len(tasks)}


def numeric_symbols(text, path):
    """Read only literal constants; never execute downloaded reference code."""
    if path.endswith(".py"):
        values = {}
        for node in ast.parse(text).body:
            statements = node.body if isinstance(node, ast.ClassDef) else [node]
            for statement in statements:
                if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Constant):
                    value = statement.value.value
                    if type(value) is int and isinstance(statement.targets[0], ast.Name):
                        name = statement.targets[0].id
                        if isinstance(node, ast.ClassDef):
                            name = node.name + "." + name
                        values[name] = value
        return values
    return {name: int(value, 16) for name, value in re.findall(r"^\s*(\w+)\s*=\s*(0x[0-9a-fA-F]+)", text, re.M)}


def verify_reference_files(catalog, reference_root):
    references = {ref["referenceId"]: ref for ref in catalog.references["references"]}
    contents = {}
    for ref_id, ref in references.items():
        if ref["project"] == "layeranalyzer":
            data = subprocess.check_output(["git", "show", f"{ref['commit']}:{ref['path']}"], cwd=ROOT)
        else:
            data = (Path(reference_root) / ref["project"] / relative_path(ref["path"])).read_bytes()
        require(hashlib.sha256(data).hexdigest() == ref["sha256"], f"{ref_id}: pinned file hash mismatch")
        contents[ref_id] = data.decode("utf-8")

    evidence = [item for source in catalog.definition["subscriptions"] for item in source["evidence"]]
    evidence += [item for layout in catalog.layouts for item in layout["evidence"]]
    evidence += [item for task in catalog.tasks["tasks"] for item in task["references"]]
    evidence += [backend["processorEvidence"] for backend in catalog.definition["backends"]]
    values = {}
    for item in evidence:
        ref_id = item["referenceId"]
        text = contents[ref_id]
        for symbol in item["symbol"].split(" / "):
            token = symbol.rsplit(".", 1)[-1]
            require(re.search(r"\b" + re.escape(token) + r"\b", text), f"{ref_id}: missing symbol {symbol}")
        if "value" in item:
            if ref_id not in values:
                values[ref_id] = numeric_symbols(text, references[ref_id]["path"])
            require(values[ref_id].get(item["symbol"]) == int(item["value"], 16),
                    f"{ref_id}: code constant differs from evidence {item['symbol']}")
    return len(references)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--reference-root", type=Path, help="optional cache of the pinned upstream files")
    args = parser.parse_args(argv)
    try:
        catalog = load_catalog(args.catalog)
        summary = validate(catalog)
        if args.reference_root:
            summary["verifiedReferenceFiles"] = verify_reference_files(catalog, args.reference_root)
        print(json.dumps(summary, sort_keys=True))
        return 0
    except (CatalogError, OSError, KeyError, TypeError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f"cellular catalog: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
