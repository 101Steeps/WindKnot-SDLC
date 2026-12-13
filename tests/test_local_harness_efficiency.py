"""Local-model harness efficiency: trailing-newline normalisation, actionable static-repair feedback,
schema-constrained proposals and the Ollama schema transport. Synthetic inputs and mock transports only."""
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


SOURCE = b'def limit(value):\n    return value or None\n\n\ndef untouched():\n    return 7\n'
EXPECTED = SOURCE.replace(b'return value or None', b'return value')
SCOPE = {'role': 'production', 'operation': 'modify', 'symbols': ['limit'], 'base_sha256': bound.digest(SOURCE)}


def artifact(task_id, *edits):
    return json.dumps({'task_id': task_id, 'status': 'proposal', 'edits': list(edits)})


class Client:
    identity = {'digest': '1' * 64}

    def __init__(self, content, accepts_schema=True):
        self.content, self.schemas = content, []
        self.accepts_proposal_schema = accepts_schema

    def response(self):
        return {'model': lite.MODEL, 'done': True, 'done_reason': 'stop', 'eval_count': 3,
                'message': {'content': self.content}}

    def generate(self, prompt, timeout):
        self.prompt = prompt
        return self.response()

    def generate_structured(self, prompt, timeout, schema=None):
        self.prompt = prompt
        self.schemas.append(schema)
        return self.response()


class TrailingNewlineTests(unittest.TestCase):
    task = {'id': 'anchor', 'allowed_imports': []}

    def apply(self, old, new):
        edit = {'path': 'bounds.py', 'operation': 'replace', 'old': old, 'new': new}
        files, _ = bound.proposal(artifact('anchor', edit), self.task, {'bounds.py': SOURCE}, {'bounds.py': SCOPE})
        return files['bounds.py']

    def test_extra_terminal_newlines_keep_the_anchor_terminator(self):
        function = 'def limit(value):\n    return value or None'
        replacement = 'def limit(value):\n    return value'
        for old_end in ('', '\n'):
            for new_end in ('', '\n', '\n\n', '\n\n\n'):
                self.assertEqual(self.apply(function + old_end, replacement + new_end), EXPECTED)

    def test_inner_anchor_does_not_gain_blank_lines(self):
        self.assertEqual(self.apply('return value or None', 'return value\n'), EXPECTED)

    def test_scope_checks_still_apply_after_normalisation(self):
        with self.assertRaisesRegex(ValueError, 'symbol_scope'):
            self.apply('return 7', 'return 6\n\n')


class StaticRepairFeedbackTests(unittest.TestCase):
    def test_known_codes_gain_one_actionable_sentence(self):
        for code, hint in bound.STATIC_REPAIR_HINTS.items():
            self.assertEqual(bound.repair_feedback(code), code + ': ' + hint)
        self.assertEqual(bound.repair_feedback('stale_base'), 'stale_base')

    def test_repair_prompt_carries_the_hint_and_the_call_keeps_the_code(self):
        task = {'id': 'single', 'stage': 'implementation', 'symbol_replacement': True, 'allowed_imports': [],
                'allowed_edits': {'bounds.py': SCOPE}}
        client = Client(artifact('single', {'path': 'bounds.py', 'operation': 'replace',
                                            'new': 'def limit(value):\n    return value\n'}))
        with tempfile.TemporaryDirectory() as directory:
            receipt = {'calls': []}
            with patch.object(bound.core, 'save'):
                call, _ = bound.dispatch(Path(directory), receipt, task, client, {'bounds.py': SOURCE},
                                         time.monotonic(), 0, 'symbol_scope')
        payload = json.loads(client.prompt.rsplit('\n', 1)[1])
        self.assertEqual(payload['feedback'], 'symbol_scope: ' + bound.STATIC_REPAIR_HINTS['symbol_scope'])
        self.assertEqual(call['stage'], 'static_repair')

    def test_first_attempt_prompt_is_unchanged(self):
        task = {'id': 'single', 'stage': 'implementation', 'allowed_imports': [], 'allowed_edits': {'bounds.py': SCOPE}}
        client = Client(artifact('single', {'path': 'bounds.py', 'operation': 'replace',
                                            'old': 'return value or None', 'new': 'return value'}))
        with tempfile.TemporaryDirectory() as directory, patch.object(bound.core, 'save'):
            bound.dispatch(Path(directory), {'calls': []}, task, client, {'bounds.py': SOURCE}, time.monotonic(), 0, '')
        self.assertEqual(client.prompt, bound.task_prompt(task, {'bounds.py': SOURCE}, ''))


class ProposalSchemaTests(unittest.TestCase):
    def test_symbol_replacement_schema_requires_only_the_function(self):
        schema = bound.proposal_schema({'id': 'single', 'symbol_replacement': True, 'allowed_edits': {'bounds.py': SCOPE}})
        self.assertEqual(schema['properties']['task_id'], {'type': 'string', 'enum': ['single']})
        self.assertEqual(schema['properties']['status'], {'type': 'string', 'enum': ['proposal']})
        self.assertFalse(schema['additionalProperties'])
        edits = schema['properties']['edits']
        self.assertEqual((edits['minItems'], edits['maxItems']), (1, 1))
        self.assertEqual(edits['items']['required'], ['path', 'operation', 'new'])
        self.assertEqual(edits['items']['properties']['path']['enum'], ['bounds.py'])

    def test_anchor_and_create_scopes_admit_each_accepted_shape(self):
        task = {'id': 't1', 'allowed_edits': {
            'bounds.py': SCOPE, 'tests/test_bounds.py': {'role': 'test', 'operation': 'create', 'base_sha256': None}}}
        items = bound.proposal_schema(task)['properties']['edits']
        self.assertEqual(items['maxItems'], 2)
        shapes = {tuple(item['required']) for item in items['items']['anyOf']}
        self.assertEqual(shapes, {('path', 'operation', 'content'), ('path', 'operation', 'old', 'new')})

    def test_dispatch_sends_the_schema_only_to_clients_that_accept_it(self):
        task = {'id': 'single', 'stage': 'implementation', 'symbol_replacement': True, 'allowed_imports': [],
                'allowed_edits': {'bounds.py': SCOPE}}
        content = artifact('single', {'path': 'bounds.py', 'operation': 'replace', 'new': 'def limit(value):\n    return value\n'})
        for accepts in (True, False):
            client = Client(content, accepts_schema=accepts)
            with tempfile.TemporaryDirectory() as directory, patch.object(bound.core, 'save'):
                call, _ = bound.dispatch(Path(directory), {'calls': []}, task, client, {'bounds.py': SOURCE},
                                         time.monotonic(), 0, '')
            if accepts:
                self.assertEqual(client.schemas, [bound.proposal_schema(task)])
                self.assertEqual(call['format_sha256'],
                                 bound.digest(json.dumps(bound.proposal_schema(task), sort_keys=True).encode()))
            else:
                self.assertEqual(client.schemas, [None])
                self.assertNotIn('format_sha256', call)


class OllamaSchemaTransportTests(unittest.TestCase):
    def requests(self, client, *args, **kwargs):
        sent = []

        def request(method, path, body=None, timeout=120):
            sent.append(body)
            if path == '/api/version':
                return {'version': 'test'}
            if path == '/api/tags':
                return {'models': [{'name': lite.MODEL, 'digest': '1' * 64}]}
            return {'done': True}
        with patch.object(client, 'request', side_effect=request):
            client.generate_structured('prompt', 5, *args, **kwargs)
        return sent[-1]

    def test_schema_overrides_the_json_default(self):
        self.assertTrue(lite.Ollama.accepts_proposal_schema)
        self.assertEqual(self.requests(lite.Ollama())['format'], 'json')
        self.assertEqual(self.requests(lite.Ollama(), schema={'type': 'object'})['format'], {'type': 'object'})
        reviewer = lite.Ollama(structured_schema={'type': 'array'})
        self.assertEqual(self.requests(reviewer)['format'], {'type': 'array'})


if __name__ == '__main__':
    unittest.main()
