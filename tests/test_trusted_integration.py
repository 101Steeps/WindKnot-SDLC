"""Checks for the trusted integration test inventory and skip contract."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import windknot_verification as verification


@unittest.skipUnless(sys.version_info[:2] == (3, 14), 'Python 3.14 integration driver')
class TrustedIntegrationDriverTests(unittest.TestCase):
    def run_suite(self, source, ids, skips=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'tests').mkdir()
            (root / 'tests/test_sample.py').write_text(source)
            config = root / 'config.json'
            config.write_text(json.dumps({'import_root': '.', 'test_ids': ids, 'allowed_skips': skips or {}}))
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
            (' def test_one(self): self.fail("failed")\n', ['test_sample.Sample.test_one']),
            (' def test_one(self): pass\n', ['test_sample.Sample.test_missing']),
            (' @unittest.skip("unexpected")\n def test_one(self): pass\n', ['test_sample.Sample.test_one']),
            (' @unittest.expectedFailure\n def test_one(self): self.fail()\n', ['test_sample.Sample.test_one']),
        ]
        for body, ids in cases:
            with self.subTest(body=body):
                result = self.run_suite('import unittest\nclass Sample(unittest.TestCase):\n' + body, ids)
                self.assertNotEqual(result.returncode, 0)

    def test_named_skip_requires_exact_reason(self):
        source = ('import unittest\nclass Sample(unittest.TestCase):\n'
                  ' @unittest.skip("platform")\n def test_one(self): pass\n')
        ids = ['test_sample.Sample.test_one']
        self.assertEqual(self.run_suite(source, ids, {ids[0]: 'platform'}).returncode, 0)
        self.assertNotEqual(self.run_suite(source, ids, {ids[0]: 'other'}).returncode, 0)


if __name__ == '__main__':
    unittest.main()
