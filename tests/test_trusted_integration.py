"""Checks for the trusted integration test inventory and skip contract."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import windknot_verification as verification


@unittest.skipUnless(sys.version_info[:2] == (3, 14), 'Python 3.14 integration driver')
class TrustedIntegrationDriverTests(unittest.TestCase):
    def run_suite(self, source, ids, skips=None, import_root='.'):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'tests').mkdir()
            (root / 'tests/test_sample.py').write_text(source)
            config = root / 'config.json'
            config.write_text(json.dumps({'import_root': import_root, 'test_ids': ids, 'allowed_skips': skips or {}}))
            return subprocess.run([sys.executable, '-I', '-B', '-c',
                                   verification.TRUSTED_INTEGRATION_DRIVER, str(config)],
                                  cwd=root, capture_output=True, text=True)

    def test_complete_inventory_passes(self):
        result = self.run_suite('import unittest\nclass Sample(unittest.TestCase):\n'
                                ' def test_one(self): self.assertEqual(1, 1)\n',
                                ['test_sample.Sample.test_one'])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_failures_missing_tests_and_unexpected_skips_block(self):
        cases = [
            (' def test_one(self): self.fail("failed")\n', ['test_sample.Sample.test_one'], 'suite failed'),
            (' def test_one(self): pass\n', ['test_sample.Sample.test_missing'], 'test inventory mismatch'),
            (' @unittest.skip("unexpected")\n def test_one(self): pass\n', ['test_sample.Sample.test_one'], 'unexpected or missing skips'),
            (' @unittest.expectedFailure\n def test_one(self): self.fail()\n', ['test_sample.Sample.test_one'], 'suite failed'),
        ]
        for body, ids, reason in cases:
            with self.subTest(body=body):
                result = self.run_suite('import unittest\nclass Sample(unittest.TestCase):\n' + body, ids)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)

    def test_import_root_outside_checkout_is_rejected(self):
        source = 'import unittest\nclass Sample(unittest.TestCase):\n def test_one(self): pass\n'
        result = self.run_suite(source, ['test_sample.Sample.test_one'], import_root='..')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('import_root.is_relative_to(root)', result.stderr)

    def test_working_directory_alias_uses_resolved_containment(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target, alias = base / 'target', base / 'alias'
            target.mkdir()
            if os.name == 'nt':
                subprocess.run(['cmd.exe', '/c', 'mklink', '/J', str(alias), str(target)],
                               check=True, capture_output=True)
                self.addCleanup(lambda: alias.rmdir() if alias.exists() else None)
            else:
                alias.symlink_to(target, target_is_directory=True)
            (target / 'tests').mkdir()
            (target / 'tests/test_sample.py').write_text(
                'import unittest\nclass Sample(unittest.TestCase):\n def test_one(self): pass\n')
            config = target / 'config.json'
            config.write_text(json.dumps({'import_root': '.',
                'test_ids': ['test_sample.Sample.test_one'], 'allowed_skips': {}}))
            result = subprocess.run([sys.executable, '-I', '-B', '-c',
                verification.TRUSTED_INTEGRATION_DRIVER, str(config)],
                cwd=alias, capture_output=True, text=True)
            if os.name == 'nt':
                alias.rmdir()
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_named_skip_requires_exact_reason(self):
        source = ('import unittest\nclass Sample(unittest.TestCase):\n'
                  ' @unittest.skip("platform")\n def test_one(self): pass\n')
        ids = ['test_sample.Sample.test_one']
        accepted = self.run_suite(source, ids, {ids[0]: 'platform'})
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        rejected = self.run_suite(source, ids, {ids[0]: 'other'})
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn('unexpected or missing skips', rejected.stderr)


if __name__ == '__main__':
    unittest.main()
