"""No-provider admission and read-only status controls."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import windknot_verification as v
from windknot_store import atomic_json


class IntakeTests(unittest.TestCase):
    url = 'https://github.com/example/project/issues/7'

    def test_status_never_resolves_issue_or_dispatches(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = v.IssueRun(Path(tmp), self.url, 'candidate-tree')
            with patch.object(v.github, 'fetch_issue', side_effect=AssertionError('network')):
                self.assertEqual(run.status()['status'], 'pending')
                self.assertFalse(run.directory.exists())

    def test_missing_capability_has_no_admission_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            atomic_json(home / 'policy.json', {})
            run = v.IssueRun(home, self.url, 'candidate-tree')
            with self.assertRaises(FileNotFoundError):
                run.start()
            self.assertFalse(run.directory.exists())

    def test_repeat_start_reuses_exact_bound_admission(self):
        admission = {'baseline': 'a' * 40, 'url': self.url}
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            value = {'registries': {key: {'path': str(home / key)}
                                   for key in ('github', 'roots', 'policies')}}
            with patch.object(v, 'capability', return_value=(value, 'capability-hash')), \
                    patch.object(v, 'admitted', return_value=admission):
                run = v.IssueRun(home, self.url, 'runtime-tree')
                first = run.start()
                self.assertEqual(first, run.start())
                with patch.object(v, 'admitted', return_value={**admission, 'baseline': 'b' * 40}):
                    with self.assertRaisesRegex(ValueError, 'issue_approval_changed'):
                        run.start()

    def test_noncanonical_url_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'noncanonical_issue_url'):
            v.IssueRun(Path('.'), self.url + '/', 'runtime-tree')
