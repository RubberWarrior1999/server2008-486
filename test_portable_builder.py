"""Offline contract tests; no Windows media, VM or installed system is modified."""
from pathlib import Path
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'recovery/scripts'))
import build_dependencies as deps
import recovery_common as recovery


class RecoveryContract(unittest.TestCase):
    def test_resource_mask_matches_only_pinned_original_identifier(self):
        synthetic = '-'.join(('s', '1', '5', '21', '1', '2', '3', '500'))
        mask = [{'identifier_sha256': hashlib.sha256(synthetic.encode('ascii')).hexdigest(),
                 'placeholder': '__original_media_admin_sid__'}]
        self.assertEqual(recovery.resource_key('Users/Administrator/' + synthetic, mask),
                         'users/administrator/__original_media_admin_sid__')
        self.assertNotEqual(recovery.resource_key('Users/Administrator/' + synthetic + '0', mask),
                            'users/administrator/__original_media_admin_sid__')

    def test_complete_asset_set(self):
        self.assertEqual(recovery.verify_assets()['assets'], 58)

    def test_wrong_base_and_corrupt_delta_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            original_root = recovery.ROOT
            recovery.ROOT = Path(d)
            try:
                (Path(d) / 'patches').mkdir()
                before, after = b'original\0component', b'patched\0component and extension'
                spec = recovery.create_patch(before, after)
                self.assertEqual(recovery.apply_patch(spec, before), after)
                with self.assertRaisesRegex(ValueError, 'Wrong original'):
                    recovery.apply_patch(spec, b'another original')
                path = recovery.inside(spec['file'])
                path.write_bytes(path.read_bytes() + b'x')
                with self.assertRaisesRegex(ValueError, 'Corrupted patch'):
                    recovery.apply_patch(spec, before)
                with self.assertRaisesRegex(ValueError, 'outside'):
                    recovery.inside('../outside')
            finally:
                recovery.ROOT = original_root


class DependencyContract(unittest.TestCase):
    def archive(self, path, name='package/file.txt'):
        with zipfile.ZipFile(path, 'w') as z:
            z.writestr(name, b'test dependency')

    def test_cache_corruption_is_not_silently_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            raw = b'expected download'
            row = {'archive': 'download.zip', 'bytes': len(raw),
                   'sha256': hashlib.sha256(raw).hexdigest()}
            (folder / row['archive']).write_bytes(b'wrong')
            with self.assertRaisesRegex(ValueError, 'differs'):
                deps.download(row, folder, offline=True)

    def test_dependency_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            self.archive(folder / 'bad.zip', '../outside.txt')
            with self.assertRaisesRegex(ValueError, 'Unsafe'):
                deps.extract_checked(folder / 'bad.zip', folder / 'installed')
            self.assertFalse((folder / 'outside.txt').exists())
            self.assertFalse((folder / 'installed').exists())

    def test_installed_dependency_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            self.archive(folder / 'good.zip')
            deps.extract_checked(folder / 'good.zip', folder / 'installed')
            deps.extract_checked(folder / 'good.zip', folder / 'installed')
            (folder / 'installed/package/file.txt').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'changed'):
                deps.extract_checked(folder / 'good.zip', folder / 'installed')
            inventory = folder / 'installed/installed-files.json'
            rows = json.loads(inventory.read_text())
            rows[0]['sha256'] = hashlib.sha256(b'changed').hexdigest()
            inventory.write_text(json.dumps(rows))
            with self.assertRaisesRegex(ValueError, 'pinned archive'):
                deps.extract_checked(folder / 'good.zip', folder / 'installed')


@unittest.skipUnless(os.name == 'nt', 'Public builder targets Windows')
class CommandContract(unittest.TestCase):
    def test_wrong_original_refused_before_cache_or_build_writes(self):
        with tempfile.TemporaryDirectory(prefix='Server builder test ') as d:
            folder = Path(d)
            original = folder / 'wrong.iso'
            original.write_bytes(b'not the required Windows media')
            result = subprocess.run([sys.executable, '-B', str(ROOT / 'build_iso.py'),
                '--original', str(original), '--output', str(folder / 'out.iso'),
                '--work-dir', str(folder / 'work'), '--cache-dir', str(folder / 'cache')],
                cwd=folder, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Wrong original ISO size', result.stderr)
            self.assertFalse((folder / 'cache').exists())
            self.assertFalse((folder / 'work').exists())
            self.assertFalse((folder / 'out.iso').exists())


if __name__ == '__main__':
    unittest.main()
