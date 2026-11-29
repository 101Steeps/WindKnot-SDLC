import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from pragmatic_admission import admit, scan, accept_initializer


class AdmissionTests(unittest.TestCase):
    def test_exact_inventory_and_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'module.py').write_text('"""Module."""\n')
            inventory = {'module.py': scan('module.py', (root / 'module.py').read_bytes())}
            self.assertEqual(admit(root, inventory, ['module.py'], ['module.py'])['execution'], 'static-only')
            (root / 'extra.py').write_text('')
            with self.assertRaises(ValueError):
                admit(root, inventory, ['module.py'], ['module.py'])

    def test_secrets_and_escape_rejected(self):
        for path, content in [('../a.py', b''), ('.git/config', b''),
                              ('a.py', b'password="fabricated-secret-value"'),
                              ('a.py', b'C:\\Users\\fabricated')]:
            with self.assertRaises(ValueError):
                scan(path, content)

    def test_generated_execution_rejected(self):
        accept_initializer('"""Harness package."""\n')
        for source in ['import os', '"doc"\nopen("x", "w")', '42', '']:
            with self.assertRaises(ValueError):
                accept_initializer(source)
