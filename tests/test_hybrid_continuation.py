"""Focused coverage for the explicit, owner-approved hybrid handoff."""
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import lite_hybrid as hybrid
import lite_mission as lite
import lite_profiles as bound


class HybridHandoffTests(unittest.TestCase):
    def _approve(self, request_sha, response):
        synthetic_pwd = SimpleNamespace(
            getpwuid=lambda uid: SimpleNamespace(pw_name='synthetic-test-owner'))
        with redirect_stdout(StringIO()), \
                patch.dict(sys.modules, {'pwd': synthetic_pwd}), \
                patch.object(hybrid.os, 'getuid', return_value=4242, create=True):
            return hybrid.approve(request_sha, response, lambda _: True)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.consumer = self.root / 'consumer'
        self.consumer.mkdir()
        self.source = b'def limit(value):\n    return value or None\n'
        (self.consumer / 'bounds.py').write_bytes(self.source)
        self.store = self.root / 'runs'
        self.patches = [patch.object(lite, 'STORE', self.store)]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)
        self.mission = {'schema_version': 2, 'mission_id': 'mission', 'change_id': 'change',
            'consumer_root': str(self.consumer), 'local_inference': True,
            'inputs': {'bounds.py': {'role': 'production', 'sha256': lite.sha(self.source)}},
            'tasks': [{'id': 'task', 'route': 'local_model', 'stage': 'implementation',
                'profile': 'bounded_functional', 'requirement': 'Preserve zero values',
                'failure': 'Zero should be preserved by the limit function.',
                'invariants': ['Keep the public signature unchanged.'],
                'required_checks': ['offline_focus'], 'allowed_imports': [],
                'allowed_edits': {'bounds.py': {'role': 'production', 'operation': 'modify',
                    'base_sha256': lite.sha(self.source), 'symbols': ['limit']}}}]}

    def _failed_parent(self):
        bad = {'task_id': 'task', 'status': 'proposal', 'edits': [{'path': 'bounds.py',
            'operation': 'replace', 'old': 'return value or None', 'new': 'return value or 1'}]}
        path = self.root / 'mission.json'
        path.write_text(json.dumps(self.mission))
        receipt = lite.run(path, 'parent', _OneProposal(bad))
        receipt = lite.resume('parent')
        # The test adapter uses the same sealed execution-evidence reader as the
        # production acceptance runner; no verifier result is synthesized later.
        execution = {'run_id': 'parent', 'candidate_sha256': receipt['candidate_sha256'],
            'exit_code': 1, 'selector_id': 'offline_focus', 'driver_sha256': '1' * 64,
            'stderr_sha256': '2' * 64, 'image': 'sha256:' + '3' * 64,
            'candidate_inventory': receipt['candidate_inventory']}
        (self.store / 'parent' / 'execution.json').write_text(json.dumps(execution))
        return lite.resume('parent')

    def _request(self):
        parent = self._failed_parent()
        authority = {'mission_id': 'mission', 'capability_sha256': 'a' * 64,
            'approval_sha256': 'b' * 64, 'standing_policy_sha256': None}
        result = hybrid.prepare('parent', authority,
            {'candidate_sha256': parent['candidate_sha256'], 'failure': 'focused test failed'},
            self.root, [])
        return result

    def _response(self, request, replacement='def limit(value):\n    return value\n'):
        package = request['package']
        path = self.root / 'response.json'
        path.write_text(json.dumps({'task_id': package['continuation_task_id'], 'status': 'proposal',
            'edits': [{'path': 'bounds.py', 'operation': 'replace', 'new': replacement}]}))
        return path

    def test_compact_package_and_single_symbol_codex_response(self):
        request = self._request()
        self.assertLessEqual(Path(request['package_path']).stat().st_size, hybrid.PACKAGE_LIMIT)
        response = self._response(request)
        checked = hybrid.validate_response(request['request_sha256'], response)
        self.assertEqual(checked['edits']['bounds.py']['role'], 'production')
        self.assertNotEqual(checked['candidate_sha256'], request['package']['parent']['candidate_sha256'])

    def test_rejects_malformed_out_of_scope_stale_and_unchanged_response(self):
        request = self._request()
        cases = [b'{']
        for replacement in ('def other(value):\n    return value\n',
                'def limit(value, extra=0):\n    return value\n',
                'def limit(value):\n    return value or 1\n'):
            cases.append(self._response(request, replacement).read_bytes())
        for index, raw in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(ValueError):
                hybrid.validate_response(request['request_sha256'], raw)

    def test_owner_receipt_binds_exact_request_parent_and_intervention(self):
        request = self._request()
        response = self._response(request)
        approved = self._approve(request['request_sha256'], response)
        checked = hybrid.validate_approval(request['request_sha256'], approved,
                                            approved['intervention_sha256'])
        self.assertEqual(checked['parent']['candidate_sha256'], approved['candidate_sha256'])
        altered = dict(approved, candidate_sha256='c' * 64)
        with self.assertRaisesRegex(ValueError, 'hybrid_approval_invalid'):
            hybrid.validate_approval(request['request_sha256'], altered,
                                     approved['intervention_sha256'])

    def test_registered_intervention_preserves_parent_lineage(self):
        request = self._request()
        response = self._response(request)
        approval = self._approve(request['request_sha256'], response)
        parent_execution = json.loads((self.store / 'parent' / 'execution.json').read_text())
        checks = self.root / 'checks'
        checks.mkdir()
        (checks / 'check.acceptance.json').write_text(json.dumps(parent_execution))
        continuation = hybrid.run_intervention('parent', request['request_sha256'], response,
            approval, request['package']['continuation_task_id'], checks,
            self.root / 'continuation-contract.json')
        self.assertEqual(continuation['status'], 'static_candidate')
        self.assertEqual(continuation['parent']['candidate_sha256'],
                         request['package']['parent']['candidate_sha256'])
        self.assertEqual(continuation['cloud_calls'], 1)
        self.assertEqual(continuation['provenance'][0]['origin'], 'cloud_model')
        self.assertEqual(lite.resume('parent')['provenance'][0]['origin'], 'local_model')
        self.assertEqual(len(bound.candidate_lineage(continuation['run_id'])), 2)


class _OneProposal:
    identity = {'digest': '4' * 64}

    def __init__(self, value):
        self.value = value

    def generate(self, prompt, timeout):
        return {'model': lite.MODEL, 'done': True, 'done_reason': 'stop',
            'prompt_eval_count': 1, 'eval_count': 1, 'message': {'content': json.dumps(self.value)}}


if __name__ == '__main__':
    unittest.main()
