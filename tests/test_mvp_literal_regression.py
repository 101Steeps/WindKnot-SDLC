import sys
import json
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import lite_mission
import lite_opencode_policy
import lite_opencode_consumer
import windknot_verification


class TestStrictJson(unittest.TestCase):
    def test_import_root_rejects_traversal_and_noncanonical_paths(self):
        for valid in ('', '.', 'scripts', 'src/package'):
            self.assertEqual(lite_opencode_policy.validate_import_root(valid), valid)
        for invalid in ('..', '../scripts', '/scripts', 'a/../b', 'a//b', 'a\\b',
                        'a/./b', 'a/', '1bad', None):
            with self.subTest(root=invalid), self.assertRaisesRegex(ValueError, 'invalid_import_root'):
                lite_opencode_policy.validate_import_root(invalid)

    def test_nested_regression_and_repository_driver_bind_module_path(self):
        selector = {'module': 'sample', 'symbol': 'choose',
                    'regression': {'args': [[0, None]], 'baseline': [], 'expected': [0]},
                    'compatibility': []}
        regression = lite_opencode_consumer.literal_regression(selector)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'scripts').mkdir()
            (root / 'tests').mkdir()
            (root / 'scripts/sample.py').write_text('def choose(values):\n    return [v for v in values if v is not None]\n')
            (root / 'tests/test_regression.py').write_bytes(regression)
            driver = root / '_check_consumer.py'
            driver.write_bytes(windknot_verification.NESTED_REPOSITORY_DRIVER)
            config = {'test': 'tests/test_regression.py', 'expected_tests': 1,
                      'import_root': 'scripts', 'source': 'scripts/sample.py', 'module': 'sample'}
            (root / '_verification.json').write_text(json.dumps(config))
            result = subprocess.run([sys.executable, '-I', '-B', str(driver), 'repository'],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            config['source'] = 'scripts/other.py'
            (root / '_verification.json').write_text(json.dumps(config))
            result = subprocess.run([sys.executable, '-I', '-B', str(driver), 'repository'],
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)

    @unittest.skipUnless(sys.version_info[:2] == (3, 14), 'Python 3.14 driver')
    def test_python314_driver_requires_exact_inventory_and_rejects_skips(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'scripts').mkdir()
            (root / 'tests').mkdir()
            (root / 'scripts/sample.py').write_text('def value():\n    return 1\n')
            test = root / 'tests/test_sample.py'
            test.write_text('import unittest\nfrom sample import value\n'
                            'class Contract(unittest.TestCase):\n'
                            '    def test_value(self):\n        self.assertEqual(value(), 1)\n')
            driver = root / '_check_consumer.py'
            driver.write_bytes(windknot_verification.PY314_REPOSITORY_DRIVER)
            config = {'test': 'tests/test_sample.py', 'import_root': 'scripts',
                      'source': 'scripts/sample.py', 'module': 'sample',
                      'test_ids': ['test_sample.Contract.test_value'],
                      'regression_test_id': 'test_sample.Contract.test_value'}
            config_path = root / '_verification.json'
            def run():
                config_path.write_text(json.dumps(config))
                return subprocess.run([sys.executable, '-I', '-B', str(driver), 'repository'],
                                      capture_output=True, timeout=5)
            self.assertEqual(run().returncode, 0)
            config['test_ids'] = ['test_sample.Contract.test_other']
            self.assertNotEqual(run().returncode, 0)
            config['test_ids'] = ['test_sample.Contract.test_value'] * 2
            self.assertNotEqual(run().returncode, 0)
            config['test_ids'] = ['test_sample.Contract.test_value']
            test.write_text(test.read_text().replace('    def test_value', '    @unittest.skip("not approved")\n    def test_value'))
            self.assertNotEqual(run().returncode, 0)

    @unittest.skipUnless(sys.version_info[:2] == (3, 14), 'Python 3.14 driver')
    def test_python314_driver_requires_exact_red_and_green_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'scripts').mkdir()
            (root / 'tests').mkdir()
            source = root / 'scripts/sample.py'
            source.write_text('def value():\n    return 1\n')
            (root / 'tests/test_sample.py').write_text(
                'import unittest\nfrom sample import value\n'
                'class Contract(unittest.TestCase):\n'
                '    def test_value(self):\n        self.assertEqual(value(), 2)\n')
            driver = root / '_check_consumer.py'
            driver.write_bytes(windknot_verification.PY314_REPOSITORY_DRIVER)
            (root / '_verification.json').write_text(json.dumps({
                'test': 'tests/test_sample.py', 'import_root': 'scripts',
                'source': 'scripts/sample.py', 'module': 'sample',
                'regression_test_id': 'test_sample.Contract.test_value'}))
            def run(mode):
                return subprocess.run([sys.executable, '-I', '-B', str(driver), mode],
                                      capture_output=True, timeout=5)
            self.assertEqual(run('standalone-red').returncode, 0)
            self.assertNotEqual(run('standalone-green').returncode, 0)
            source.write_text('def value():\n    return 2\n')
            self.assertEqual(run('standalone-green').returncode, 0)
            self.assertNotEqual(run('standalone-red').returncode, 0)
            self.assertNotEqual(run('unknown').returncode, 0)

    @unittest.skipUnless(sys.version_info[:2] == (3, 14), 'Python 3.14 driver')
    def test_python314_linux_skips_are_exact_and_never_cover_other_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'scripts').mkdir()
            (root / 'tests').mkdir()
            (root / 'scripts/sample.py').write_text('def value():\n    return 1\n')
            (root / 'tests/test_sample.py').write_text(
                'import unittest\nclass Contract(unittest.TestCase):\n'
                '    def test_value(self):\n        self.assertEqual(1, 1)\n')
            (root / 'tests/test_windknot_runtime.py').write_text(
                'import unittest\nclass RuntimeTests(unittest.TestCase):\n'
                '    @unittest.skip("Windows installer")\n'
                '    def test_install_and_run_from_unrelated_powershell_directory(self):\n        pass\n')
            (root / 'tests/test_windknot_opencode_v2.py').write_text(
                'import unittest\nclass OpenCodeStartupTests(unittest.TestCase):\n'
                '    @unittest.skip("enable explicitly with WINDKNOT_LIVE_OPENCODE=1")\n'
                '    def test_live_opencode_connects_to_its_lite_backend(self):\n        pass\n')
            allowed = dict(windknot_verification.LINUX_WINDOWS_SKIPS)
            config = {'test': 'tests/test_sample.py', 'import_root': 'scripts',
                      'source': 'scripts/sample.py', 'module': 'sample',
                      'test_ids': sorted(['test_sample.Contract.test_value', *allowed]),
                      'regression_test_id': 'test_sample.Contract.test_value', 'allowed_skips': allowed}
            (root / '_verification.json').write_text(json.dumps(config))
            driver = root / '_check_consumer.py'
            driver.write_bytes(windknot_verification.PY314_WINDOWS_REPOSITORY_DRIVER)
            def run():
                return subprocess.run([sys.executable, '-I', '-B', str(driver), 'repository'],
                                      capture_output=True, timeout=5)
            first = run()
            if not sys.platform.startswith('linux'):
                self.assertNotEqual(first.returncode, 0)
                self.assertIn(b'assert sys.platform.startswith("linux")', first.stderr)
                return
            self.assertEqual(first.returncode, 0, first.stderr)
            path = root / 'tests/test_windknot_runtime.py'
            path.write_text(path.read_text().replace('Windows installer', 'different reason'))
            self.assertNotEqual(run().returncode, 0)
            path.write_text(path.read_text().replace('different reason', 'Windows installer'))
            driver.write_bytes(windknot_verification.PY314_WINDOWS_INVENTORY_DRIVER)
            config['regression_test_id'] = 'test_future.ApprovedRegression.test_approved_behavior'
            config['test_ids'] = sorted([*config['test_ids'], config['regression_test_id']])
            (root / '_verification.json').write_text(json.dumps(config))
            self.assertEqual(run().returncode, 0)
            path = root / 'tests/test_sample.py'
            path.write_text(path.read_text().replace('    def test_value',
                            '    @unittest.skip("not approved")\n    def test_value'))
            self.assertNotEqual(run().returncode, 0)

    def test_python314_exclusion_profile_requires_exact_approved_identities(self):
        skips = dict(windknot_verification.LINUX_WINDOWS_SKIPS)
        regression = 'test_new.ApprovedRegression.test_approved_behavior'
        verification = {'kind': 'python314-unittest-nested-linux-windows-skips',
            'image': lite_opencode_consumer.PY314_REPOSITORY_IMAGE,
            'driver_sha256': windknot_verification.digest(windknot_verification.PY314_WINDOWS_REPOSITORY_DRIVER),
            'inventory_driver_sha256': windknot_verification.digest(windknot_verification.PY314_WINDOWS_INVENTORY_DRIVER),
            'expected_tests': 3, 'import_root': 'scripts', 'module': 'sample', 'source': 'scripts/sample.py',
            'test_ids': sorted([regression, *skips]), 'regression_test_id': regression, 'allowed_skips': skips}
        value = {'verification': verification, 'allow_local_commit': True,
                 'review': {'digest': 'a' * 64, 'fresh_context': True, 'qualification': '/approved',
                            'qualification_sha256': 'b' * 64},
                 'author': {'name': 'Fixture', 'email': 'fixture@example.test'}}
        qualification = {'digest': 'a' * 64, 'role': 'independent-review',
                         'seeded_defects': 'pass', 'false_positives': 'pass'}
        with patch.object(windknot_verification, 'document', return_value=(qualification, 'b' * 64)):
            self.assertEqual(windknot_verification.check_profile(value), verification)
            verification['allowed_skips'] = {'test_other': 'Windows installer'}
            with self.assertRaisesRegex(ValueError, 'test_exclusions_not_approved'):
                windknot_verification.check_profile(value)

    def test_invalid_numbers_and_duplicate_keys(self):
        for item in ('NaN', 'Infinity', '-Infinity', '1e9999', '[1e9999]', '{"a":1,"a":2}'):
            with self.subTest(item=item), self.assertRaises(ValueError):
                lite_mission.strict_json(item)

    def test_finite_values_and_json_types(self):
        result = lite_mission.strict_json('[0,false,{"x":1.25}]')
        self.assertEqual(result, [0, False, {"x": 1.25}])
        self.assertIs(type(result[0]), int)
        self.assertIs(type(result[1]), bool)
