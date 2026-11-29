import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))

import lite_mission as lite
import lite_opencode as mcp
import lite_opencode_consumer as consumer


def call(tool, **arguments):
    result = mcp.reply('tools/call', {'name': tool, 'arguments': arguments})
    return json.loads(result['content'][0]['text'])


class ConsumerRouting(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        admissions, roots = {}, {}
        for repository, value in [('one', 10), ('two', 20)]:
            root = self.directory / repository
            (root / 'tests').mkdir(parents=True)
            source = f'def value():\n    return {value}\n'.encode()
            (root / 'module.py').write_bytes(source)
            roots[repository] = str(root)
            admissions[repository] = {'fix': {
                'requirement': f'Change value to {value + 1}',
                'test_requirement': 'Assert that value returns the new result.',
                'inputs': {
                    'module.py': {'role': 'production', 'sha256': lite.sha(source)},
                    'tests/test_value.py': {'role': 'test', 'sha256': None, 'synthetic_vetted': True},
                },
                'source': 'module.py', 'symbol': 'value', 'test': 'tests/test_value.py',
                'import_root': '.', 'module': 'module',
                'regression': {'args': [], 'baseline': value, 'expected': value + 1},
                'compatibility': [],
            }}
        for name, value in [('ADMISSIONS', admissions), ('ROOTS', roots)]:
            path = self.directory / (name + '.json')
            path.write_text(json.dumps(value), encoding='utf-8')
            self.enterContext(patch.object(consumer, name, path))
        self.enterContext(patch.object(consumer, 'WORK', self.directory / 'work'))
        self.enterContext(patch.object(lite, 'STORE', self.directory / 'receipts'))

    def test_discovery_preview_and_inspection_isolated_by_repository(self):
        self.assertEqual(call('requirements', mission='consumers')['repositories'], ['one', 'two'])
        for repository, target in [('one', 11), ('two', 21)]:
            self.assertEqual(call('requirements', mission=repository)['tasks'][0]['id'], 'fix')
            preview = call('propose', repository=repository, task='fix')
            self.assertEqual(preview['id'], repository + '--fix')
            self.assertEqual(preview['requirement'], f'Change value to {target}')
            self.assertEqual(call('status', mission=preview['id'])['status'], 'not_started')
            self.assertFalse(call('prepare_escalation', mission=preview['id'])['dispatch'])
            self.assertIsNone(call('telemetry', mission=preview['id'])['opencode_planning'])
        self.assertFalse(consumer.WORK.exists())
        self.assertFalse(lite.STORE.exists())

    def test_denies_unregistered_scope_and_stale_inputs(self):
        with self.assertRaisesRegex(ValueError, 'unknown_admitted_task'):
            call('progress', proposal='unknown--fix')
        with self.assertRaisesRegex(ValueError, 'invalid_tool_arguments'):
            call('propose', repository='one', task='fix', command='python')
        with self.assertRaisesRegex(ValueError, 'repository_and_task_required'):
            call('propose', repository='one')
        (self.directory / 'one/module.py').write_text('changed\n', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'stale_base'):
            call('propose', repository='one', task='fix')
        self.assertEqual(call('propose', repository='two', task='fix')['id'], 'two--fix')

    def test_completed_progress_does_not_dispatch(self):
        task = consumer.ConsumerTask('one--fix')
        receipt = {'status': 'static_candidate', 'execution': 'executable_pass',
                   'calls': [], 'consumed_calls': 2, 'provenance': [], 'todo_complete': False}
        with patch.object(task, 'current', return_value=('tests', receipt)), patch.object(task, 'verify_acceptance'):
            with patch.object(task, 'start') as start, patch.object(task, 'evaluate') as evaluate:
                state = task.progress()
                self.assertEqual(state['next_action'], 'complete')
                self.assertEqual(state['attempts_total'], 2)
                self.assertFalse(state['integration_ready'])
        start.assert_not_called()
        evaluate.assert_not_called()

    def test_offline_test_vetting_rejects_wrong_assertion_or_extra_code(self):
        selector = consumer.ConsumerTask('one--fix').selector
        test = (b'import unittest\nfrom module import value\n'
                b'class Regression(unittest.TestCase):\n'
                b'    def test_value(self):\n'
                b'        self.assertEqual(value(), 11)\n')
        consumer.vet_regression(test, selector)
        for invalid in [test.replace(b', 11', b', 10'), test + b'print("extra")\n']:
            with self.assertRaisesRegex(ValueError, 'regression_not_admitted'):
                consumer.vet_regression(invalid, selector)
