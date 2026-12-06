"""Resume forwards review evidence to the existing validated submission path."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import windknot_verification as verification
import windknot_runtime as runtime


class ResumeReviewTests(unittest.TestCase):
    def test_advance_stops_on_review_and_blocked_states(self):
        for status in ('AWAITING_CLOUD_REVIEW', 'BLOCKED', 'READY_FOR_INTEGRATION'):
            with self.subTest(status=status), \
                 patch.object(verification, 'progress_issue', return_value={'status': status}), \
                 patch.object(verification, 'trusted_integration') as integrate:
                self.assertEqual(verification.advance_issue(object()), {'status': status})
                integrate.assert_not_called()

    def test_launcher_forwards_optional_review_file(self):
        source = Path(__file__).resolve().parents[1]
        argv = ['windknot', 'resume', 'https://github.com/a/b/issues/1',
                '--review-file', '/tmp/review.json']
        with patch.object(sys, 'argv', argv), \
             patch.object(runtime, 'read_json', return_value={'schema': runtime.SCHEMA, 'source': str(source)}), \
             patch.object(runtime, 'load_policy', return_value=({'consumer_sha256': 'a' * 64}, None)), \
             patch.object(runtime, 'Runtime') as manager, \
             patch.object(runtime.subprocess, 'run') as process:
            manager.return_value.select.return_value = ({'source_sha256': 'b' * 64}, source, {'consumer_sha256': 'a' * 64})
            process.return_value.returncode = 0
            self.assertEqual(runtime.main(), 0)
            arguments = process.call_args.args[0]
            self.assertEqual(arguments[4], 'resume')
            self.assertEqual(arguments[-2:], ['--review-file', str(Path('/tmp/review.json'))])
            self.assertEqual(process.call_args.kwargs['timeout'], 7500)

    def test_resume_selects_submission_only_when_review_file_supplied(self):
        with TemporaryDirectory() as home:
            base = ['windknot', 'resume', 'https://github.com/a/b/issues/1',
                    '--home', home, '--runtime', 'runtime']
            with patch.object(verification, 'IssueRun') as run, \
                 patch.object(verification, 'submit_cloud_review', return_value={'status': 'SCOPED_VERIFIED'}) as submit, \
                 patch.object(verification, 'progress_issue', return_value={'status': 'AWAITING_CLOUD_REVIEW'}) as progress, \
                 patch.object(verification, 'trusted_integration', return_value={'status': 'READY_FOR_INTEGRATION'}) as integrate, \
                 redirect_stdout(StringIO()):
                with patch.object(sys, 'argv', base):
                    self.assertEqual(verification.main(), 0)
                progress.assert_called_once_with(run.return_value)
                submit.assert_not_called()
                with patch.object(sys, 'argv', base + ['--review-file', '/tmp/review.json']):
                    self.assertEqual(verification.main(), 0)
                submit.assert_called_once_with(run.return_value, Path('/tmp/review.json'))
                self.assertEqual(progress.call_count, 1)
                integrate.assert_called_once_with(run.return_value, automatic=True)
