#!/usr/bin/env python3
"""Create or verify a flat release attachment set from a clean committed checkout."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from urllib.parse import quote

if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_runtime_licenses import check as check_licenses
from check_release_inventory import checked_build, checked_apk, BRIDGE

ROOT = Path(__file__).resolve().parents[1]
SAFE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*\Z')


def stream_digest(stream):
    checksum = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        checksum.update(chunk)
    return checksum.hexdigest()


def digest(path):
    with path.open('rb') as stream:
        return stream_digest(stream)


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def write_text(path, value):
    path.write_text(value, encoding='utf-8', newline='\n')


def write_json(path, value):
    write_text(path, json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def payloads(stage):
    result = {}
    for path in sorted(stage.iterdir()):
        if path.is_symlink() or not path.is_file() or not SAFE_NAME.fullmatch(path.name):
            raise ValueError('Not a flat, portable attachment: ' + path.name)
        if path.name != 'SHA256SUMS':
            result[path.name] = digest(path)
    if not result:
        raise ValueError('Empty attachment set')
    return result


def write_checksums(stage):
    write_text(stage / 'SHA256SUMS', ''.join(
        f'{sha}  {name}\n' for name, sha in payloads(stage).items()))


def verify_checksums(stage):
    raw = (stage / 'SHA256SUMS').read_bytes()
    if b'\r' in raw or not raw.endswith(b'\n'):
        raise ValueError('SHA256SUMS must use UTF-8/LF with a final newline')
    expected = {}
    for line in raw.decode('utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)', line)
        if not match or match[2] in expected or match[2] == 'SHA256SUMS':
            raise ValueError('Invalid or duplicate checksum entry: ' + line)
        expected[match[2]] = match[1]
    actual = payloads(stage)
    if actual != expected:
        raise ValueError('Attachment set or hashes differ from SHA256SUMS')
    return actual


def verify(stage):
    actual = verify_checksums(stage)
    delivery = read_json(stage / 'delivery-manifest.json')
    if delivery['attachments'] != {k: v for k, v in actual.items()
                                   if k != 'delivery-manifest.json'}:
        raise ValueError('Attachments differ from delivery-manifest.json')
    return len(actual)


def verify_apk(stage, tag=None):
    actual = verify_checksums(stage)
    if len(actual) != 1:
        raise ValueError('APK release must contain only one APK and SHA256SUMS')
    name = next(iter(actual))
    match = re.fullmatch(r'LayerAnalyzer-(arm64-v8a|x86_64)-([0-9][A-Za-z0-9._-]*)\.apk', name)
    if not match or (tag is not None and tag != 'v' + match[2]):
        raise ValueError('APK name must contain the architecture and matching release version')
    return stage / name


def runtime_native_libraries(inventory):
    # A reviewed Maven AAR, not a native-deps output. Never permit arbitrary
    # libraries merely because they appear in an APK or a runtime inventory.
    coordinate = 'androidx.graphics:graphics-path:1.0.1'
    components = {c['coordinate']: c for c in inventory['components']}
    if coordinate not in components:
        return {}
    expected = [{'file': 'graphics-path-1.0.1.aar',
                 'sha256': '8ca4032b6d79b351f0b59ad4b580eddbb9423e1652f7c958830687f1eee2ec03'}]
    if components[coordinate]['artifacts'] != expected:
        raise ValueError('Unreviewed graphics-path native AAR')
    return {'libandroidx.graphics.path.so': coordinate}


def packaged_members(archive, kind, abis, libraries):
    prefix = 'lib/' if kind == 'apk' else 'base/lib/'
    members = [n for n in archive.namelist() if n.startswith(prefix) and n.endswith('.so')]
    expected = {prefix + abi + '/' + name for abi in abis for name in libraries if name.endswith('.so')}
    if set(members) != expected or len(members) != len(expected):
        raise ValueError('Packaged native library set differs from build inventory: ' + kind)
    return sorted(members)


def native_materials():
    deps = read_json(ROOT / 'native_build/native-deps.json')
    sources = read_json(ROOT / 'native_build/native-sources.json')
    provenance = read_json(ROOT / sources['verificationRecord'])
    if (deps['sha256'] != sources['binaryArchiveSha256'] or
            provenance['pinnedBinaryArchiveSha256'] != deps['sha256'] or
            provenance['sourceArchiveSha256'] != sources['sha256']):
        raise ValueError('Native source, binary and provenance archive linkage differs')
    return deps, sources, provenance


def cellular_probe_expected(build):
    return (bool(build.get('featureFlags', {}).get('CELLULAR_CAPTURE_ENABLED'))
            and 'arm64-v8a' in build.get('abis', []))


def checked_apk_inputs(inventory_path, apk):
    """Read-only validation; never stages or bypasses create_apk's clean guard."""
    inventory = read_json(inventory_path)
    checked_inventory(inventory, read_json(ROOT / 'docs/dependency-licenses.json'))
    build = checked_apk(inventory, apk, ROOT)
    failures = check_licenses(inventory_path, apk)
    if failures:
        raise ValueError('\n'.join(failures))
    if len(build['abis']) != 1 or build['abis'][0] not in ('arm64-v8a', 'x86_64'):
        raise ValueError('APK release requires one supported architecture')
    if not re.fullmatch(r'[0-9][A-Za-z0-9._-]*', build['versionName']):
        raise ValueError('APK version must be portable in a filename')
    deps, sources, provenance = native_materials()
    outputs = [name for component in provenance['components'] for name in component['outputs']]
    if (len(outputs) != len(set(outputs)) or
            {c['name'] for c in provenance['components']} != {c['name'] for c in sources['components']} or
            set(deps['files']) != {abi + '/' + name for abi in deps['abis'] for name in outputs}):
        raise ValueError('Native binary file set differs from provenance')
    libraries = set(outputs) | {'liblayanalyzer.so', 'liblayanalyzer_tunnel.so', 'libc++_shared.so'}
    libraries.update(runtime_native_libraries(inventory))
    if build['tlsEnabled']:
        libraries.add(BRIDGE)
    if cellular_probe_expected(build):
        libraries.add('libcellular_probe.so')
    with zipfile.ZipFile(apk) as archive:
        packaged_members(archive, 'apk', build['abis'], libraries)
    return build, libraries


def apk_release_name(build):
    return f'LayerAnalyzer-{build["abis"][0]}-{build["versionName"]}.apk'


def create_apk(stage, inventory_path, apk):
    if stage.exists() and any(stage.iterdir()):
        raise ValueError('Staging must be new or empty; do not reuse old attachments')
    if subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all'], cwd=ROOT):
        raise ValueError('Commit reviewed changes before packaging; checkout must be clean')
    build, _ = checked_apk_inputs(inventory_path, apk)
    stage.mkdir(parents=True, exist_ok=True)
    name = apk_release_name(build)
    shutil.copyfile(apk, stage / name)
    write_checksums(stage)
    verify_apk(stage, 'v' + build['versionName'])
    return 1


def checked_inventory(inventory, review):
    checked_build(inventory, ROOT)
    def indexed(components):
        result = {c['coordinate']: c for c in components}
        if len(result) != len(components):
            raise ValueError('Duplicate runtime component')
        return result
    current, reviewed = indexed(inventory['components']), indexed(review['components'])
    if inventory['configuration'] != 'releaseRuntimeClasspath' or current.keys() != reviewed.keys():
        raise ValueError('Runtime component set needs license review')
    for name, component in current.items():
        if component['artifacts'] != reviewed[name]['artifacts']:
            raise ValueError('Runtime artifact needs license review: ' + name)
    return reviewed


def make_sbom(inventory, commit, source_name, stage, deps, sources, provenance, *, candidate_apk=None):
    reviewed = checked_inventory(inventory, read_json(ROOT / 'docs/dependency-licenses.json'))
    packages, files, relationships = [], [], []
    maven_ids = {}

    def relation(left, kind, right):
        relationships.append({'spdxElementId': left, 'relationshipType': kind,
                              'relatedSpdxElement': right})

    def package(identifier, name, version, license_id='NOASSERTION', url='NOASSERTION', comment=''):
        packages.append({'SPDXID': identifier, 'name': name, 'versionInfo': version,
                         'downloadLocation': url, 'filesAnalyzed': False,
                         'licenseConcluded': 'NOASSERTION', 'licenseDeclared': license_id,
                         'copyrightText': 'NOASSERTION', 'comment': comment})
        return identifier

    def file(identifier, name, sha, owner):
        files.append({'SPDXID': identifier, 'fileName': name,
                      'checksums': [{'algorithm': 'SHA256', 'checksumValue': sha}],
                      'licenseConcluded': 'NOASSERTION', 'copyrightText': 'NOASSERTION'})
        relation(owner, 'CONTAINS', identifier)

    app = package('SPDXRef-App', 'LayerAnalyzer', inventory['build']['versionName'],
                  'GPL-3.0-only', comment='Source commit: ' + commit)
    relation('SPDXRef-DOCUMENT', 'DESCRIBES', app)
    if source_name is not None:
        file('SPDXRef-AppSource', './' + source_name, digest(stage / source_name), app)
    for index, (coordinate, component) in enumerate(sorted(reviewed.items())):
        group, name, version = coordinate.split(':')
        identifier = package(f'SPDXRef-Maven-{index}', coordinate, version,
                             ' AND '.join(component['licenses']),
                             comment='Resolved releaseRuntimeClasspath before R8; metadata-only='
                             + str(not component['artifacts']).lower())
        packages[-1]['externalRefs'] = [{'referenceCategory': 'PACKAGE-MANAGER',
                                        'referenceType': 'purl',
                                        'referenceLocator': f'pkg:maven/{quote(group)}/{quote(name)}@{quote(version)}'}]
        maven_ids[coordinate] = identifier
        relation(app, 'DEPENDS_ON', identifier)
        for number, artifact in enumerate(component['artifacts']):
            file(f'{identifier}-Artifact-{number}', f'./gradle/{group}/{artifact["file"]}',
                 artifact['sha256'], identifier)

    native_ids = {}
    source_components = {c['name']: c for c in sources['components']}
    if {c['name'] for c in provenance['components']} != source_components.keys():
        raise ValueError('Native provenance component set differs from source manifest')
    for index, component in enumerate(provenance['components']):
        name = component['name']
        identifier = package(f'SPDXRef-Native-{index}', name, name.rsplit('-', 1)[-1],
                             url=sources['url'], comment=json.dumps({
                                 'source': source_components[name],
                                 'verificationStatus': sources['verificationStatus']}, sort_keys=True))
        relation(app, 'DEPENDS_ON', identifier)
        for output in component['outputs']:
            if output in native_ids:
                raise ValueError('Duplicate native output: ' + output)
            native_ids[output] = identifier
    for index, (name, sha) in enumerate(sorted(deps['files'].items())):
        if candidate_apk is not None and name.split('/')[0] not in inventory['build']['abis']:
            continue
        owner = native_ids[Path(name).name]
        file(f'SPDXRef-NativeInput-{index}', './native-inputs/' + name, sha, owner)
    if set(deps['files']) != {abi + '/' + name for abi in deps['abis'] for name in native_ids}:
        raise ValueError('Native binary file set differs from provenance')

    # Vendored revisions are reviewed against THIRD_PARTY_NOTICES.md and CMake.
    vendored = [
        ('nlohmann-json', '3.11.3', 'MIT AND Apache-2.0'),
        ('spandsp', '8f1e1646bdec99eac5fd2cd92c35563f736b9b89', 'LGPL-2.1-only'),
        ('hev-socks5-tunnel', '00c7eb9ad7ca381b0f1fee880abc1077fe9b93be', 'MIT'),
        ('hev-socks5-core', 'ee0f24505d344f14b14624fa2249e6ccfaed138b', 'MIT'),
        ('hev-task-system', '8d83bbbf79557138726c8ee5a5fae99cbb978d61', 'MIT'),
        ('lwIP', '8c69dfbe537835d5f2a5fd8c08c859f667b108ea', 'BSD-3-Clause'),
        ('libyaml', '0.2.5-wrapper-efa36117a8646d26d12b58e05bac472d7854a70d', 'MIT'),
        ('NDK-runtime', inventory['build']['ndkVersion'], 'NOASSERTION'),
    ]
    if inventory['build']['g729']:
        vendored.append(('bcg729', '1.1.1', 'GPL-3.0-only'))
    if inventory['build']['ilbc']:
        vendored.append(('libilbc', 'e99f6879f6ae1c8c53f9ce7024abb33ce3173795', 'BSD-3-Clause'))
    for name, version, license_id in vendored:
        identifier = package('SPDXRef-Vendored-' + name, name, version, license_id,
                             comment='Build input; see THIRD_PARTY_NOTICES.md and the corresponding source. '
                             'NDK runtime comes from the toolchain.')
        relation(app, 'DEPENDS_ON', identifier)

    if inventory['build']['tlsEnabled']:
        go = package('SPDXRef-TLS-Go', 'Go', inventory['build']['tlsBridge']['goVersion'], 'BSD-3-Clause',
                     comment='Reviewed Go distribution and standard-library vendor notices: native_go/tlsbridge/dependencies.json')
        relation(app, 'DEPENDS_ON', go)
        bridge = package('SPDXRef-TLS-Bridge', 'LayerAnalyzer TLS bridge', inventory['build']['versionName'],
                         'GPL-3.0-only', comment='Application-owned bridge source; embeds the reviewed Go runtime.')
        relation(app, 'DEPENDS_ON', bridge)
        relation(bridge, 'DEPENDS_ON', go)

    # Release .so files are stripped. Record actual bytes separately from pinned input hashes.
    known_libraries = set(native_ids) | {'liblayanalyzer.so', 'liblayanalyzer_tunnel.so', 'libc++_shared.so'}
    runtime_libraries = runtime_native_libraries(inventory)
    known_libraries.update(runtime_libraries)
    if inventory['build']['tlsEnabled']:
        known_libraries.add(BRIDGE)
    if cellular_probe_expected(inventory['build']):
        known_libraries.add('libcellular_probe.so')
    archives = ([candidate_apk] if candidate_apk is not None else
                sorted(list(stage.glob('*.apk')) + list(stage.glob('*.aab'))))
    for archive_path in archives:
        kind = archive_path.suffix[1:]
        artifact_id = 'SPDXRef-' + kind
        file(artifact_id, './' + archive_path.name, digest(archive_path), app)
        if kind == 'apk':
            checked_apk(inventory, archive_path, ROOT)
        with zipfile.ZipFile(archive_path) as archive:
            for index, name in enumerate(packaged_members(
                    archive, kind, inventory['build']['abis'], known_libraries)):
                basename = Path(name).name
                owner = 'SPDXRef-TLS-Bridge' if basename == BRIDGE else native_ids.get(basename, 'SPDXRef-Vendored-NDK-runtime'
                                       if basename == 'libc++_shared.so' else app)
                if basename in runtime_libraries:
                    owner = maven_ids[runtime_libraries[basename]]
                identifier = f'SPDXRef-{kind}-Library-{index}'
                with archive.open(name) as member:
                    file(identifier, './' + archive_path.name + '!/' + name, stream_digest(member), owner)
                relation(artifact_id, 'CONTAINS', identifier)

    return {'spdxVersion': 'SPDX-2.3', 'dataLicense': 'CC0-1.0',
            'SPDXID': 'SPDXRef-DOCUMENT', 'name': 'LayerAnalyzer release inputs',
            'documentNamespace': 'https://spdx.org/spdxdocs/LayerAnalyzer-' + commit + '-'
            + hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(),
            'creationInfo': {'creators': ['Tool: LayerAnalyzer-stage-release'],
                             'created': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')},
            'comment': 'Resolved Gradle inputs (including metadata), pinned native inputs, '
            'enabled vendored components and actual packaged shared libraries when APK/AAB supplied. '
            'Not a DEX reachability analysis, vulnerability clearance or corresponding-source certification. '
            'Native license conclusions remain NOASSERTION; consult the supplied notices and source. '
            'Android system libraries and host/test/compiler dependencies are outside scope.',
            'packages': packages, 'files': files, 'relationships': relationships}


def candidate_native_inputs(build, deps, sources, provenance):
    """Distinguish the historical archive from the reviewed local replacement."""
    abi = build['abis'][0]
    inputs = dict(deps['files'])
    kind = 'pinned-archive-inputs'
    build_record_path = ROOT / sources['verificationRecord']
    overlay = deps.get('requiredLocalRebuild') or deps.get('localRebuild')
    if overlay:
        kind = 'pinned-archive-plus-local-rebuild'
        build_record_path = ROOT / overlay.get('verificationRecord', 'native_build/provenance/wireshark-4.0.10-r3.json')
        local = read_json(build_record_path)
        if (local['baseBinaryArchiveSha256'] != deps['sha256'] or
                local['baseSourceArchiveSha256'] != sources['sha256'] or
                local['historicalVerificationRecordSha256'] != digest(ROOT / sources['verificationRecord']) or
                local['buildRecord']['patchSha256'] != overlay['patchSha256'] or
                digest(ROOT / overlay['patch']) != overlay['patchSha256'] or
                overlay['files'] != {a + '/libwireshark.so': local['buildRecord']['builds'][a]['librarySha256']
                                     for a in deps['abis']}):
            raise ValueError('Local overlay differs from reviewed native build record')
        inputs.update(overlay['files'])
        provenance = local
    expected = {k: v for k, v in inputs.items() if k.startswith(abi + '/')}
    if build.get('nativeInputs') != expected:
        raise ValueError('Resolved pre-strip native inputs differ from the candidate ABI pin/overlay')
    native_build = provenance.get('buildRecord', {})
    abi_build = native_build.get('builds', {}).get(abi, {})
    if (type(abi_build.get('exitCode')) is not int or abi_build['exitCode'] != 0 or
            not abi_build.get('command') or not abi_build.get('toolchain') or
            abi_build.get('librarySha256') != expected[abi + '/libwireshark.so'] or
            native_build.get('sourceArchiveSha256') != provenance.get('baseSourceArchiveSha256', sources['sha256'])):
        raise ValueError('Missing or mismatched Wireshark ABI build record')
    return inputs, {'inputMode': kind, 'buildRecordPath': build_record_path.relative_to(ROOT).as_posix(),
                    'buildRecordFileSha256': digest(build_record_path), 'wiresharkBuildRecord': abi_build}


def candidate_record(inventory_path, apk):
    """Check one existing candidate as data; no packaging, git, signing or network."""
    if apk.suffix != '.apk':
        raise ValueError('Candidate must be an APK')
    inventory_hash = digest(inventory_path)
    build, _ = checked_apk_inputs(inventory_path, apk)
    inventory = read_json(inventory_path)
    if inventory['build'] != build or digest(inventory_path) != inventory_hash:
        raise ValueError('Inventory changed during verification')
    for flag in ('g729', 'ilbc'):
        if type(build.get(flag)) is not bool:
            raise ValueError('Missing/non-boolean inventory codec flag: ' + flag)
    flags = build.get('featureFlags', {})
    if any(type(flags.get(k)) is not bool for k in (
            'STATISTICS_V2', 'CELLULAR_CAPTURE_ENABLED', 'CELLULAR_IMS_ENABLED',
            'CELLULAR_VENDOR_ACCEPTANCE', 'CELLULAR_EPS_ACCEPTANCE')):
        raise ValueError('Missing/non-boolean Release feature flags')

    deps_path = ROOT / 'native_build/native-deps.json'
    sources_path = ROOT / 'native_build/native-sources.json'
    deps, sources, provenance = native_materials()
    record_path = ROOT / sources['verificationRecord']
    inputs, native = candidate_native_inputs(build, deps, sources, provenance)
    sbom = make_sbom(inventory, 'NOASSERTION', None, None, dict(deps, files=inputs), sources,
                     provenance, candidate_apk=apk)
    with zipfile.ZipFile(apk) as archive:
        licenses = {n: hashlib.sha256(archive.read(n)).hexdigest() for n in sorted(archive.namelist())
                    if n in ('assets/THIRD_PARTY_NOTICES.txt', 'assets/wireshark-data/COPYING')
                    or (n.startswith('assets/licenses/') and not n.endswith('/'))}
    if digest(apk) != build['apkSha256']:
        raise ValueError('APK changed during verification')
    return {'schemaVersion': 1, 'apkSha256': build['apkSha256'], 'apkName': apk.name,
            'inventorySha256': inventory_hash, 'build': build, 'packagedLicenseSha256': licenses,
            'spdx': sbom, 'native': {
                'binaryArchiveSha256': deps['sha256'], 'sourceArchiveSha256': sources['sha256'],
                'binaryManifestSha256': digest(deps_path), 'sourceManifestSha256': digest(sources_path),
                'verificationRecord': sources['verificationRecord'], 'verificationRecordSha256': digest(record_path),
                **native},
            'notVerifiedByThisCommand': ['signature', 'deviceAcceptance', 'cleanContainerRebuild',
                                         'archiveBytes', 'anonymousArchiveAvailability', 'applicationSourceCommit']}


def create(stage, inventory_path, apk=None, aab=None):
    if aab and not apk:
        raise ValueError('AAB requires the matching APK')
    if stage.exists() and any(stage.iterdir()):
        raise ValueError('Staging must be new or empty; do not reuse old attachments')
    if subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all'], cwd=ROOT):
        raise ValueError('Commit reviewed changes before packaging; checkout must be clean')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    inventory = read_json(inventory_path)
    checked_inventory(inventory, read_json(ROOT / 'docs/dependency-licenses.json'))
    if apk:
        checked_apk(inventory, apk, ROOT)
    failures = check_licenses(inventory_path, apk)
    if failures:
        raise ValueError('\n'.join(failures))
    deps = read_json(ROOT / 'native_build/native-deps.json')
    sources = read_json(ROOT / 'native_build/native-sources.json')
    if deps['sha256'] != sources['binaryArchiveSha256']:
        raise ValueError('Native source/binary archive linkage differs')
    provenance = read_json(ROOT / sources['verificationRecord'])
    if (provenance['sourceArchiveSha256'] != sources['sha256'] or
            provenance['pinnedBinaryArchiveSha256'] != deps['sha256']):
        raise ValueError('Native provenance archive hashes differ')
    stage.mkdir(parents=True, exist_ok=True)
    source_name = f'LayerAnalyzer-source-{commit[:12]}.zip'
    subprocess.run(['git', '-c', 'core.autocrlf=false', 'archive', '--format=zip',
                    '--prefix=LayerAnalyzer/', '-o', str(stage / source_name), commit], cwd=ROOT, check=True)
    for source in [ROOT / 'LICENSE', ROOT / 'THIRD_PARTY_NOTICES.md', ROOT / 'CONTRIBUTING.md',
                   ROOT / 'native_build/native-deps.json', ROOT / 'native_build/native-sources.json']:
        shutil.copyfile(source, stage / source.name)
    for adjustment in sources.get('rebuildAdjustments', []):
        path = ROOT / adjustment['path']
        if digest(path) != adjustment['sha256']:
            raise ValueError('Changed rebuild adjustment: ' + adjustment['path'])
        if (stage / path.name).exists():
            raise ValueError('Duplicate attachment name: ' + path.name)
        shutil.copyfile(path, stage / path.name)
    with zipfile.ZipFile(stage / 'license-materials.zip', 'w', zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((ROOT / 'app/src/main/assets/licenses').glob('*.txt')):
            archive.write(path, 'licenses/' + path.name)
        archive.write(ROOT / 'app/src/main/assets/wireshark-data/COPYING', 'wireshark/COPYING')
    shutil.copyfile(inventory_path, stage / 'releaseRuntimeClasspath.json')
    for path in [apk, aab]:
        if path:
            shutil.copyfile(path, stage / ('LayerAnalyzer-' + commit[:12] + path.suffix))
    write_json(stage / 'layeranalyzer.spdx.json', make_sbom(
        inventory, commit, source_name, stage, deps, sources, provenance))
    write_text(stage / 'SOURCE_AND_BUILD.md',
               '# Source and build material\n\n'
               f'Application commit: `{commit}`. Complete source: [{source_name}]({source_name}).\n\n'
               f'Native source: {sources["url"]}\n\nSHA-256: `{sources["sha256"]}`.\n\n'
               f'Native binaries: {deps["url"]}\n\nSHA-256: `{deps["sha256"]}`.\n\n'
               'Use native-sources.json for source modifications and required rebuild patches '
               '(also attached), and CONTRIBUTING.md for the toolchain and build order. '
               'The application ZIP includes the provenance record, patches and build scripts. '
               'License materials are in LICENSE, THIRD_PARTY_NOTICES.md, license-materials.zip '
               'and the corresponding source trees. The two native archives remain separate downloads.\n\n'
               'Verify every source download anonymously before binary distribution. '
               'This staging operation does not verify remote availability, signing, device behavior '
               'or security readiness. Actions artifacts are not GitHub Releases. '
               'SHA256SUMS covers all attachments except itself; run `sha256sum -c SHA256SUMS` '
               'from this directory after download.\n\n'
               f'Native verification status: {sources["verificationStatus"]}\n')
    write_json(stage / 'delivery-manifest.json', {
        'schemaVersion': 1, 'applicationSourceCommit': commit, 'build': inventory['build'],
        'mode': 'application' if apk else 'source', 'nativeSourceUrl': sources['url'],
        'nativeSourceSha256': sources['sha256'], 'nativeBinarySha256': deps['sha256'],
        'attachments': payloads(stage)})
    write_checksums(stage)
    return verify(stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['create', 'verify', 'create-apk', 'verify-apk', 'candidate-record'])
    parser.add_argument('--staging', type=Path)
    parser.add_argument('--inventory', type=Path)
    parser.add_argument('--apk', type=Path)
    parser.add_argument('--aab', type=Path)
    parser.add_argument('--tag')
    args = parser.parse_args()
    if args.command == 'candidate-record':
        if (not args.inventory or bool(args.apk) == bool(args.staging) or args.aab or args.tag):
            parser.error('candidate-record requires --inventory and exactly one of --apk or --staging')
    elif not args.staging:
        parser.error('--staging is required')
    if args.command in ('create', 'create-apk') and not args.inventory:
        parser.error('create requires --inventory')
    if args.command == 'create-apk' and (not args.apk or args.aab):
        parser.error('create-apk requires --apk and does not accept --aab')
    try:
        if args.command == 'candidate-record':
            apk = args.apk if args.apk else verify_apk(args.staging)
            result = candidate_record(args.inventory, apk)
            if args.staging and apk.name != apk_release_name(result['build']):
                raise ValueError('Staged APK name differs from runtime inventory')
            print(json.dumps(result, indent=2))
            return
        stage = args.staging.resolve()
        if args.command == 'verify-apk':
            verify_apk(stage, args.tag)
            count = 1
        elif args.command == 'create-apk':
            count = create_apk(stage, args.inventory, args.apk)
        else:
            count = (verify(stage) if args.command == 'verify' else
                     create(stage, args.inventory, args.apk, args.aab))
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        raise SystemExit(str(error)) from error
    print(f'Verified {count} attachments plus SHA256SUMS in {stage}')


if __name__ == '__main__':
    main()
