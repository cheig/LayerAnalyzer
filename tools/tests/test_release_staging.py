"""Release failures must stop before uploading a misleading attachment set."""
import copy
from pathlib import Path
import shutil
import sys
from unittest.mock import patch
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import stage_release as release


class ChecksumsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.stage = Path(self.temp.name)
        (self.stage / 'app.apk').write_bytes(b'fixture APK')
        (self.stage / 'source.zip').write_bytes(b'fixture source')
        release.write_json(self.stage / 'delivery-manifest.json', {
            'attachments': release.payloads(self.stage)})
        release.write_checksums(self.stage)

    def test_portable_flat_round_trip(self):
        self.assertEqual(3, release.verify(self.stage))
        raw = (self.stage / 'SHA256SUMS').read_bytes()
        self.assertNotIn(b'\r', raw)
        self.assertNotIn(b'./', raw)
        self.assertTrue(raw.endswith(b'\n'))

    def test_missing_attachment(self):
        (self.stage / 'source.zip').unlink()
        with self.assertRaises(ValueError):
            release.verify(self.stage)

    def test_extra_output_metadata(self):
        (self.stage / 'output-metadata.json').write_text('{}')
        with self.assertRaises(ValueError):
            release.verify(self.stage)

    def test_tampered_attachment(self):
        (self.stage / 'app.apk').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            release.verify(self.stage)

    def test_duplicate_entry(self):
        path = self.stage / 'SHA256SUMS'
        path.write_bytes(path.read_bytes() + path.read_bytes().splitlines(keepends=True)[0])
        with self.assertRaises(ValueError):
            release.verify(self.stage)

    def test_crlf_rejected(self):
        path = self.stage / 'SHA256SUMS'
        path.write_bytes(path.read_bytes().replace(b'\n', b'\r\n'))
        with self.assertRaises(ValueError):
            release.verify(self.stage)

    def test_directory_rejected(self):
        (self.stage / 'nested').mkdir()
        with self.assertRaises(ValueError):
            release.verify(self.stage)

    def test_hidden_attachment_rejected(self):
        (self.stage / '.hidden').write_text('not uploaded by Actions')
        with self.assertRaises(ValueError):
            release.write_checksums(self.stage)

    def test_rewritten_checksums_cannot_hide_injection(self):
        (self.stage / 'extra.json').write_text('{}')
        release.write_checksums(self.stage)
        with self.assertRaisesRegex(ValueError, 'delivery-manifest'):
            release.verify(self.stage)

    def test_nonempty_stage_not_overwritten(self):
        before = (self.stage / 'app.apk').read_bytes()
        with self.assertRaisesRegex(ValueError, 'new or empty'):
            release.create(self.stage, Path('unused.json'))
        self.assertEqual(before, (self.stage / 'app.apk').read_bytes())

    def test_aab_requires_apk(self):
        with self.assertRaisesRegex(ValueError, 'matching APK'):
            release.create(self.stage, Path('unused.json'), aab=Path('unused.aab'))


class SbomTest(unittest.TestCase):
    def setUp(self):
        self.review = release.read_json(release.ROOT / 'docs/dependency-licenses.json')
        self.inventory = copy.deepcopy(self.review)
        self.inventory['build'] = {'versionName': '1.0', 'ndkVersion': '27.0.12077973',
                                   'abis': ['arm64-v8a'], 'g729': True, 'ilbc': False,
                                   'tlsEnabled': False, 'tlsProbe': False, 'tlsBridge': None}
        self.deps = release.read_json(release.ROOT / 'native_build/native-deps.json')
        self.sources = release.read_json(release.ROOT / 'native_build/native-sources.json')
        self.provenance = release.read_json(release.ROOT / self.sources['verificationRecord'])
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.stage = Path(self.temp.name)
        (self.stage / 'source.zip').write_bytes(b'fixture source archive')

    def build_sbom(self):
        return release.make_sbom(self.inventory, 'a' * 40, 'source.zip', self.stage,
                                 self.deps, self.sources, self.provenance)

    def fixture_binary(self, kind='apk', omit=None, extra=None):
        prefix = 'lib/' if kind == 'apk' else 'base/lib/'
        names = {n for n in self.deps['files'] if n.startswith('arm64-v8a/') and n.endswith('.so')}
        names |= {'arm64-v8a/' + n for n in ['liblayanalyzer.so', 'liblayanalyzer_tunnel.so', 'libc++_shared.so', 'libandroidx.graphics.path.so']}
        if omit:
            names.remove('arm64-v8a/' + omit)
        if extra:
            names.add('arm64-v8a/' + extra)
        with zipfile.ZipFile(self.stage / ('app.' + kind), 'w') as archive:
            for name in names:
                archive.writestr(prefix + name, b'fixture library')
        if kind == 'apk':
            self.inventory['build']['apkSha256'] = release.digest(self.stage / 'app.apk')

    def test_complete_input_coverage(self):
        sbom = self.build_sbom()
        self.assertEqual(len(self.review['components']), sum(
            p['SPDXID'].startswith('SPDXRef-Maven-') for p in sbom['packages']))
        self.assertEqual(len(self.sources['components']), sum(
            p['SPDXID'].startswith('SPDXRef-Native-') for p in sbom['packages']))
        self.assertEqual(len(self.deps['files']), sum(
            f['SPDXID'].startswith('SPDXRef-NativeInput-') for f in sbom['files']))
        self.assertEqual(sum(len(c['artifacts']) for c in self.review['components']), sum(
            '-Artifact-' in f['SPDXID'] for f in sbom['files']))
        ids = {p['SPDXID'] for p in sbom['packages']} | {f['SPDXID'] for f in sbom['files']}
        ids.add('SPDXRef-DOCUMENT')
        for relationship in sbom['relationships']:
            self.assertIn(relationship['spdxElementId'], ids)
            self.assertIn(relationship['relatedSpdxElement'], ids)

    def test_inventory_drift_rejected(self):
        for mutation in ['missing', 'extra', 'hash', 'duplicate']:
            with self.subTest(mutation=mutation):
                inventory = copy.deepcopy(self.inventory)
                components = inventory['components']
                if mutation == 'missing':
                    components.pop()
                elif mutation == 'extra':
                    components.append({'coordinate': 'new:library:1', 'artifacts': []})
                elif mutation == 'duplicate':
                    components.append(components[0])
                else:
                    next(c for c in components if c['artifacts'])['artifacts'][0]['sha256'] = '0' * 64
                with self.assertRaises(ValueError):
                    release.checked_inventory(inventory, self.review)

    def test_unknown_native_input_rejected(self):
        self.deps['files']['arm64-v8a/libunknown.so'] = '0' * 64
        with self.assertRaises((ValueError, KeyError)):
            self.build_sbom()

    def test_missing_native_input_rejected(self):
        self.deps['files'].pop(next(iter(self.deps['files'])))
        with self.assertRaises(ValueError):
            self.build_sbom()

    def test_codec_flags(self):
        self.inventory['build'].update(g729=False, ilbc=True)
        names = {p['name'] for p in self.build_sbom()['packages']}
        self.assertNotIn('bcg729', names)
        self.assertIn('libilbc', names)

    def candidate_fixture(self):
        # Synthetic pre-strip evidence in a temporary root. No public pins or APKs replaced.
        root = self.stage / 'fixture'
        (root / 'docs').mkdir(parents=True)
        shutil.copy(release.ROOT / 'docs/dependency-licenses.json', root / 'docs')
        deps = self.deps.copy()
        deps.pop('requiredLocalRebuild', None)
        native = root / 'native_build'
        native.mkdir()
        release.write_json(native / 'native-deps.json', deps)
        release.write_json(native / 'native-sources.json', self.sources)
        record = root / self.sources['verificationRecord']
        record.parent.mkdir()
        output = 'arm64-v8a/libwireshark.so'
        self.provenance['buildRecord'] = {'sourceArchiveSha256': self.provenance.get('baseSourceArchiveSha256', self.sources['sha256']), 'builds': {
            'arm64-v8a': {'exitCode': 0, 'command': 'fixture only', 'toolchain': {'host': 'fixture'},
                          'librarySha256': deps['files'][output]}}}
        release.write_json(record, self.provenance)
        self.fixture_binary()
        apk = self.stage / 'app.apk'
        assets = release.ROOT / 'app/src/main/assets'
        with zipfile.ZipFile(apk, 'a') as archive:
            for name in ['THIRD_PARTY_NOTICES.txt', 'wireshark-data/COPYING',
                         *('licenses/' + n for n in self.review['licenseFiles'])]:
                archive.write(assets / name, 'assets/' + name)
        self.inventory['build'].update(apkSha256=release.digest(apk), featureFlags={k: False for k in (
            'STATISTICS_V2', 'CELLULAR_CAPTURE_ENABLED', 'CELLULAR_IMS_ENABLED',
            'CELLULAR_VENDOR_ACCEPTANCE', 'CELLULAR_EPS_ACCEPTANCE')},
            nativeInputs={k: v for k, v in deps['files'].items() if k.startswith('arm64-v8a/')})
        inventory = self.stage / 'inventory.json'
        release.write_json(inventory, self.inventory)
        return root, apk, inventory

    def test_record_binds_one_apk_only(self):
        root, apk, inventory = self.candidate_fixture()
        (self.stage / 'unrelated.apk').write_bytes(b'not an APK')
        with patch.object(release, 'ROOT', root):
            result = release.candidate_record(inventory, apk)
        self.assertEqual(release.digest(apk), result['apkSha256'])
        self.assertEqual(release.digest(inventory), result['inventorySha256'])
        self.assertEqual(release.digest(root / self.sources['verificationRecord']),
                         result['native']['verificationRecordSha256'])
        files = {f['fileName']: f['checksums'][0]['checksumValue'] for f in result['spdx']['files']}
        self.assertEqual(result['apkSha256'], files['./app.apk'])
        self.assertFalse(any('/x86_64/' in name for name in files))
        self.assertEqual(len(self.review['licenseFiles']) + 2, len(result['packagedLicenseSha256']))
        self.assertIn('signature', result['notVerifiedByThisCommand'])

    def test_record_rejects_missing_flags_and_wrong_native_inputs(self):
        root, apk, inventory = self.candidate_fixture()
        with patch.object(release, 'ROOT', root):
            for name, value in [('g729', 'false'), ('featureFlags', {}), ('nativeInputs', {})]:
                with self.subTest(name=name):
                    data = copy.deepcopy(self.inventory)
                    data['build'][name] = value
                    release.write_json(inventory, data)
                    with self.assertRaises(ValueError):
                        release.candidate_record(inventory, apk)
            release.write_json(inventory, self.inventory)
            self.provenance['buildRecord']['builds']['arm64-v8a']['librarySha256'] = '0' * 64
            release.write_json(root / self.sources['verificationRecord'], self.provenance)
            with self.assertRaisesRegex(ValueError, 'ABI build record'):
                release.candidate_record(inventory, apk)

    def test_local_overlay_is_not_the_public_archive(self):
        deps = self.deps
        overlay = deps.get('requiredLocalRebuild') or deps.get('localRebuild')
        build = self.inventory['build']
        if not overlay:  # After promotion the same check follows the active pin's record.
            build['nativeInputs'] = {k: v for k, v in deps['files'].items() if k.startswith('arm64-v8a/')}
            _, native = release.candidate_native_inputs(build, deps, self.sources, self.provenance)
            self.assertEqual('pinned-archive-inputs', native['inputMode'])
            return
        build['nativeInputs'] = {k: v for k, v in (deps['files'] | overlay['files']).items()
                                 if k.startswith('arm64-v8a/')}
        _, native = release.candidate_native_inputs(build, deps, self.sources, self.provenance)
        self.assertEqual('pinned-archive-plus-local-rebuild', native['inputMode'])
        name = 'arm64-v8a/libwireshark.so'
        self.assertEqual(overlay['files'][name], native['wiresharkBuildRecord']['librarySha256'])
        build['nativeInputs'][name] = deps['files'][name]
        with self.assertRaisesRegex(ValueError, 'pre-strip native inputs'):
            release.candidate_native_inputs(build, deps, self.sources, self.provenance)

    def test_record_rejects_unreviewed_packaged_license(self):
        root, apk, inventory = self.candidate_fixture()
        with zipfile.ZipFile(apk, 'a') as archive:
            archive.writestr('assets/licenses/extra.txt', 'not reviewed')
        self.inventory['build']['apkSha256'] = release.digest(apk)
        release.write_json(inventory, self.inventory)
        with patch.object(release, 'ROOT', root), self.assertRaisesRegex(ValueError, 'license asset set'):
            release.candidate_record(inventory, apk)

    def test_actual_apk_and_aab_libraries(self):
        self.fixture_binary()
        self.fixture_binary('aab')
        sbom = self.build_sbom()
        for kind in ['apk', 'aab']:
            self.assertEqual(14, sum(f['SPDXID'].startswith(f'SPDXRef-{kind}-Library-') for f in sbom['files']))

    def test_missing_packaged_library_rejected(self):
        self.fixture_binary(omit='libwireshark.so')
        with self.assertRaisesRegex(ValueError, 'Packaged native library set'):
            self.build_sbom()

    def test_unknown_packaged_library_rejected(self):
        self.fixture_binary(extra='libunknown.so')
        with self.assertRaisesRegex(ValueError, 'Packaged native library set'):
            self.build_sbom()

    def test_cellular_probe_packaging_matches_feature_flag(self):
        root, apk, inventory = self.candidate_fixture()
        self.inventory['build']['featureFlags']['CELLULAR_CAPTURE_ENABLED'] = True
        release.write_json(inventory, self.inventory)
        with patch.object(release, 'ROOT', root), self.assertRaisesRegex(ValueError, 'Packaged native library set'):
            release.checked_apk_inputs(inventory, apk)
        with zipfile.ZipFile(apk, 'a') as archive:
            archive.writestr('lib/arm64-v8a/libcellular_probe.so', b'fixture probe')
        self.inventory['build']['apkSha256'] = release.digest(apk)
        release.write_json(inventory, self.inventory)
        with patch.object(release, 'ROOT', root):
            _, libs = release.checked_apk_inputs(inventory, apk)
        self.assertIn('libcellular_probe.so', libs)
        self.inventory['build']['featureFlags']['CELLULAR_CAPTURE_ENABLED'] = False
        release.write_json(inventory, self.inventory)
        with patch.object(release, 'ROOT', root), self.assertRaisesRegex(ValueError, 'Packaged native library set'):
            release.checked_apk_inputs(inventory, apk)


if __name__ == '__main__':
    unittest.main()
