"""Owner-pinned fallback engineer: phase routing, model identity and contract guards. Synthetic inputs only."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import lite_mission as lite
import lite_profiles as bound
from lite_opencode_workflow import next_action

SOURCE = b'def limit(value):\n    return value or None\n'
SCOPE = {'role': 'production', 'operation': 'modify', 'symbols': ['limit'], 'base_sha256': bound.digest(SOURCE)}


class Client:
    identity = {'digest': '1' * 64}

    def __init__(self, model, reply_model=None):
        self.model, self.reply_model = model, reply_model or model

    def generate(self, prompt, timeout):
        content = {'task_id': 'fix', 'status': 'proposal', 'edits': [
            {'path': 'bounds.py', 'operation': 'replace', 'new': 'def limit(value):\n    return value\n'}]}
        return {'model': self.reply_model, 'done': True, 'done_reason': 'stop', 'eval_count': 3,
                'message': {'content': json.dumps(content)}}


def task(**extra):
    return {'id': 'fix', 'stage': 'executable_repair', 'symbol_replacement': True, 'allowed_imports': [],
            'allowed_edits': {'bounds.py': SCOPE}, **extra}


class RoutingTests(unittest.TestCase):
    def test_fallback_follows_only_a_failed_primary_engineer(self):
        for args, plain, with_fallback in [
                (('repair', 'static_candidate', 'executable_fail'), 'blocked', 'fallback'),
                (('repair', 'partial', 'pending'), 'blocked', 'fallback'),
                (('implementation', 'partial', 'pending'), 'blocked', 'impl_fallback'),
                (('implementation', 'static_candidate', 'pending'), 'author_tests', 'author_tests'),
                (('impl_fallback', 'static_candidate', 'pending'), 'author_tests', 'author_tests'),
                (('impl_fallback', 'partial', 'pending'), 'blocked', 'blocked'),
                (('tests', 'static_candidate', 'executable_fail'), 'repair', 'repair'),
                (('repair', 'static_candidate', 'executable_pass'), 'complete', 'complete'),
                (('fallback', 'static_candidate', 'pending'), 'validate', 'validate'),
                (('fallback', 'static_candidate', 'executable_pass'), 'complete', 'complete'),
                (('fallback', 'static_candidate', 'executable_fail'), 'blocked', 'blocked'),
                (('fallback', 'partial', 'pending'), 'blocked', 'blocked')]:
            with self.subTest(args=args):
                self.assertEqual(next_action(*args), plain)
                self.assertEqual(next_action(*args, True), with_fallback)


class IdentityTests(unittest.TestCase):
    def test_ollama_names_a_model_only_with_its_approved_digest(self):
        self.assertEqual(lite.Ollama().model, lite.MODEL)
        self.assertEqual(lite.Ollama(model=lite.FALLBACK_MODEL, expected_digest='2' * 64).model, lite.FALLBACK_MODEL)
        self.assertEqual(lite.Ollama(model='ornith-1.5:9b', expected_digest='2' * 64).model, 'ornith-1.5:9b')
        for kwargs in ({'model': lite.FALLBACK_MODEL}, {'model': 'bad tag!', 'expected_digest': '2' * 64},
                       {'model': '', 'expected_digest': '2' * 64}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, 'invalid_model_identity'):
                lite.Ollama(**kwargs)

    def test_ollama_requests_the_fallback_model_and_checks_its_digest(self):
        client = lite.Ollama(model=lite.FALLBACK_MODEL, expected_digest='2' * 64)
        sent = []

        def request(method, path, body=None, timeout=120):
            sent.append(body)
            return {'/api/version': {'version': 't'},
                    '/api/tags': {'models': [{'name': lite.MODEL, 'digest': '1' * 64},
                                             {'name': lite.FALLBACK_MODEL, 'digest': '2' * 64}]}}.get(path, {})
        with patch.object(client, 'request', side_effect=request):
            client.generate('prompt', 5)
        self.assertEqual(sent[-1]['model'], lite.FALLBACK_MODEL)
        client = lite.Ollama(model=lite.FALLBACK_MODEL, expected_digest='1' * 64)
        with patch.object(client, 'request', side_effect=request), \
                self.assertRaisesRegex(ValueError, 'model_identity_mismatch'):
            client.generate('prompt', 5)

    def test_dispatch_binds_the_call_to_the_contracted_model(self):
        cases = [(task(), Client(lite.MODEL), None),
                 (task(model=lite.FALLBACK_MODEL), Client(lite.FALLBACK_MODEL), None),
                 (task(model=lite.FALLBACK_MODEL), Client(lite.MODEL), 'model_identity_mismatch'),
                 (task(), Client(lite.FALLBACK_MODEL), 'model_identity_mismatch'),
                 (task(model=lite.FALLBACK_MODEL), Client(lite.FALLBACK_MODEL, lite.MODEL), 'generation_limit')]
        for contract, client, error in cases:
            with self.subTest(model=contract.get('model'), client=client.model), \
                    tempfile.TemporaryDirectory() as directory, patch.object(bound.core, 'save'):
                receipt = {'calls': []}
                run = lambda: bound.dispatch(Path(directory), receipt, contract, client,
                                             {'bounds.py': SOURCE}, time.monotonic(), 0, '')
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        run()
                else:
                    call, _ = run()
                    self.assertEqual(call['model'], contract.get('model', lite.MODEL))


class ContractTests(unittest.TestCase):
    def policy(self, **extra):
        contract = {'id': 'fix', 'route': 'local_model', 'profile': 'bounded_functional',
                    'stage': 'executable_repair', 'requirement': 'Keep zero', 'required_checks': ['check'],
                    'allowed_edits': {'bounds.py': dict(SCOPE)}, **extra}
        return {'change_id': 'change', 'mission_id': 'mission', 'tasks': [contract],
                'inputs': {'bounds.py': {'role': 'production', 'sha256': SCOPE['base_sha256']}}}

    def test_named_models_carry_a_role_and_the_fallback_only_engineers(self):
        bound.validate_tasks(self.policy())
        bound.validate_tasks(self.policy(model=lite.FALLBACK_MODEL))
        bound.validate_tasks(self.policy(model='ornith-1.5:9b', stage='implementation'))
        bound.validate_tasks(self.policy(model='ornith-1.5:9b', model_role='engineer', stage='test_authorship'))
        for extra in ({'model': 'bad tag!'}, {'model_role': 'engineer'},
                      {'model': lite.FALLBACK_MODEL, 'stage': 'test_authorship'},
                      {'model': lite.FALLBACK_MODEL, 'model_role': 'reviewer'}):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, 'invalid_model_identity'):
                bound.validate_tasks(self.policy(**extra))


if __name__ == '__main__':
    unittest.main()
