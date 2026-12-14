import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import windknot_verification as delivery  # noqa: E402


ORIGINAL = b'def rounded_avg(n, m):\n    return bin(round((n + m) / 2 + 1))\n'


def finding(identifier='req-001', args=None, expected=None, detail='Wrong.'):
    return {'id': identifier, 'path': 'calc.py', 'symbol': 'rounded_avg', 'detail': detail,
            'counterexample': {'args': [1, 5] if args is None else args, 'expected': expected}}


class RequirementExampleTests(unittest.TestCase):
    def mine(self, text):
        return delivery.requirement_examples(text, 'rounded_avg', ['n', 'm'])

    def test_stated_examples_are_mined(self):
        text = ('Example:\nrounded_avg(1, 5) => "0b11"\nrounded_avg(7, 5) == -1\n'
                '>>> rounded_avg(n=10, m=20)\n"0b1111"\n')
        self.assertEqual(self.mine(text), [{'args': [1, 5], 'expected': '0b11'},
                                           {'args': [7, 5], 'expected': -1},
                                           {'args': [10, 20], 'expected': '0b1111'}])

    def test_a_bug_report_yields_only_the_corrected_value(self):
        self.assertEqual(self.mine('rounded_avg(1, 5) returns "0b100" but should return "0b11".'),
                         [{'args': [1, 5], 'expected': '0b11'}])
        self.assertEqual(self.mine('rounded_avg(1, 5) returns "0b100"; expected "0b11"'),
                         [{'args': [1, 5], 'expected': '0b11'}])
        # A description of the current (buggy) output alone is not an example.
        self.assertEqual(self.mine('rounded_avg(1, 5) returns "0b100" but that is wrong'), [])

    def test_unliteral_or_unknown_calls_are_skipped(self):
        for text in ('rounded_avg(x, 5) => 3', 'rounded_avg(*[1, 5]) => "0b11"', 'rounded_avg(q=1) => 3',
                     'other_rounded_avg(1, 5) => 3', 'rounded_avg(1, 5) => float("nan")', 'rounded_avg(1, 5)'):
            with self.subTest(text=text):
                self.assertEqual(self.mine(text), [])

    def test_examples_are_bounded(self):
        text = '\n'.join(f'rounded_avg({i}, {i}) => {i}' for i in range(20))
        self.assertEqual(len(self.mine(text)), delivery.MAX_REVIEW_EXAMPLES)


class JudgeTests(unittest.TestCase):
    @unittest.skipIf(os.name == 'nt', 'the judge runs only in the Linux offline container (SIGALRM)')
    def test_judge_runs_both_trees_with_literal_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / '_check_consumer.py').write_text(delivery.EXECUTABLE_REVIEW_JUDGE)
            for name, body in (('original', 'return [values[0]]'), ('candidate', 'return list(values)')):
                (root / name).mkdir()
                (root / name / 'pick.py').write_text(f'def pick(values):\n    {body}\n')
            cases = [{'args': [[1, 2]], 'expected': [1, 2]}, {'args': [[1, 2]], 'expected': [1.0, 2.0]},
                     {'args': [1, 2], 'expected': [1]}]
            (root / '_cases.json').write_text(json.dumps({'import_root': '', 'module': 'pick', 'symbol': 'pick',
                                                          'cases': cases, 'typed': True}))
            run = subprocess.run([sys.executable, '-I', '-B', str(root / '_check_consumer.py'), 'review'],
                                 capture_output=True, timeout=60, check=True)
            result = json.loads(run.stdout)
        self.assertEqual(result['candidate'], [[True, [1, 2], None], [False, [1, 2], None],
                                               [False, None, 'TypeError']])
        self.assertEqual(result['original'], [[False, [1], None], [False, [1], None],
                                              [False, None, 'TypeError']])


class ExecutableReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.artifacts = Path(self.tmp.name)
        self.task = SimpleNamespace(
            spec={'source': 'calc.py', 'requirement': 'rounded_avg(1, 5) => "0b11"'},
            selector={'import_root': '', 'module': 'calc', 'symbol': 'rounded_avg'},
            policy=lambda *_: {})
        self.receipt = {'candidate_sha256': 'c' * 64}

    def tearDown(self):
        self.tmp.cleanup()

    def review(self, findings, candidate, original=None, requirement=None):
        """candidate/original: one [ok, actual, error] row per executed case, in case order."""
        if requirement is not None:
            self.task.spec['requirement'] = requirement
        verdict = {'candidate_sha256': 'c' * 64, 'verdict': 'reject' if findings else 'accept',
                   'findings': findings}
        result = {'candidate': candidate, 'original': original or [[False, None, None]] * len(candidate)}
        with mock.patch.object(delivery.consumer, 'read_inputs', return_value={'calc.py': ORIGINAL}), \
                mock.patch.object(delivery, 'run_review_cases', return_value=result) as run:
            checked = delivery.executable_review(self.task, self.receipt, verdict, self.artifacts)
        return checked, run

    def test_a_satisfied_counterexample_refutes_its_finding(self):
        # Two-argument counterexamples also run wrapped; the requirement example comes last.
        checked, _ = self.review([finding(expected='0b11')], [[True, '0b11', None], [False, None, 'TypeError'],
                                                              [True, '0b11', None]],
                                 original=[[False, '0b100', None]] * 3)
        self.assertEqual(checked['verdict'], 'accept')
        self.assertEqual(checked['findings'], [])
        evidence = json.loads(next(self.artifacts.glob('*.executable-review.json')).read_text())
        self.assertEqual(evidence['decisions'], [['req-001', 'refuted']])

    def test_a_confirmed_counterexample_keeps_its_finding_with_the_observation(self):
        checked, _ = self.review([finding(expected='0b11')], [[False, '0b100', None], [False, None, 'TypeError'],
                                                              [True, '0b11', None]],
                                 original=[[False, '0b100', None]] * 3)
        self.assertEqual(checked['verdict'], 'reject')
        self.assertEqual(len(checked['findings']), 1)
        self.assertIn('actual="0b100"', checked['findings'][0]['detail'])

    def test_a_single_unwrapped_list_argument_is_retried_wrapped(self):
        f = finding(args=[1, 2, 3], expected=[1, 2, 3])
        checked, run = self.review([f], [[False, None, 'TypeError'], [True, [1, 2, 3], None], [True, '0b11', None]])
        self.assertEqual(run.call_args.args[2][:2], [{'args': [1, 2, 3], 'expected': [1, 2, 3]},
                                                     {'args': [[1, 2, 3]], 'expected': [1, 2, 3]}])
        self.assertEqual(checked['verdict'], 'accept')

    def test_unexecutable_findings_stand(self):
        for row in ([False, None, 'TypeError'], [False, None, 'load:ImportError']):
            with self.subTest(row=row):
                f = finding(args=[1], expected=1)
                checked, _ = self.review([f], [row, [True, '0b11', None]])
                self.assertEqual(checked['findings'], [f])

    def test_a_judge_failure_leaves_the_verdict_unchanged(self):
        verdict = {'candidate_sha256': 'c' * 64, 'verdict': 'reject', 'findings': [finding(expected='0b11')]}
        with mock.patch.object(delivery.consumer, 'read_inputs', return_value={'calc.py': ORIGINAL}), \
                mock.patch.object(delivery, 'run_review_cases', side_effect=ValueError('offline_cleanup_failed')):
            self.assertIs(delivery.executable_review(self.task, self.receipt, verdict, self.artifacts), verdict)
        with mock.patch.object(delivery.consumer, 'read_inputs', side_effect=ValueError('stale')):
            self.assertIs(delivery.executable_review(self.task, self.receipt, verdict, self.artifacts), verdict)

    def test_an_unmet_requirement_example_rejects_an_accepted_candidate(self):
        checked, _ = self.review([], [[False, '0b100', None]], original=[[False, '0b100', None]])
        self.assertEqual(checked['verdict'], 'reject')
        self.assertEqual(checked['findings'][0]['id'], 'requirement-example-1')
        self.assertEqual(checked['findings'][0]['counterexample'], {'args': [1, 5], 'expected': '0b11'})
        self.assertIn('candidate gives "0b100"', checked['findings'][0]['detail'])

    def test_an_example_the_original_already_meets_is_not_a_finding(self):
        # The candidate changed behaviour the requirement only quotes; that is for review, not this gate.
        verdict = {'candidate_sha256': 'c' * 64, 'verdict': 'accept', 'findings': []}
        checked, _ = self.review([], [[False, '0b100', None]], original=[[True, '0b11', None]])
        self.assertEqual(checked, verdict)

    def test_findings_stay_within_four(self):
        requirement = '\n'.join(f'rounded_avg({i}, {i}) => "x"' for i in range(6))
        checked, _ = self.review([finding(identifier=f'req-{i}', args=[i], expected=1) for i in range(3)],
                                 [[False, 0, None]] * 3 + [[False, 'y', None]] * 6,
                                 original=[[False, 0, None]] * 9, requirement=requirement)
        self.assertEqual(len(checked['findings']), 4)
        self.assertEqual(checked['findings'][3]['id'], 'requirement-example-1')

    def test_git_selector_and_unrunnable_tasks_are_left_alone(self):
        verdict = {'candidate_sha256': 'c' * 64, 'verdict': 'accept', 'findings': []}
        for task in (SimpleNamespace(git_selector=True, selector={'import_root': '', 'module': 'm', 'symbol': 's'}),
                     SimpleNamespace(spec={'source': 'example.py'}, selector={'compatibility': []})):
            with self.subTest(task=task):
                self.assertIs(delivery.executable_review(task, self.receipt, verdict, self.artifacts), verdict)


if __name__ == '__main__':
    unittest.main()
