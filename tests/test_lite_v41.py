"""Independent qualification assertions using synthetic inputs and a mock transport."""
from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import lite_codex_usage as codex
import lite_mission as lite
import lite_profiles as bound
import lite_usage as usage
from lite_usage_primitives import forecast, interval_delta, normalize_tokens, summarize_tokens


OLD = b'def limit(value):\n    return value or None\n\n\ndef untouched():\n    return 7\n'
GOOD = {'path': 'bounds.py', 'operation': 'replace', 'old': 'return value or None', 'new': 'return value'}
TEST = {'path': 'tests/test_bounds.py', 'operation': 'create',
        'content': 'from bounds import limit\n\ndef test_zero():\n    assert limit(0) == 0\n'}


class MockGemma:
    identity = {'digest': '1' * 64}

    def __init__(self, *steps):
        self.steps = iter(steps)

    def generate(self, prompt, timeout):
        step = next(self.steps)
        if isinstance(step, Exception):
            raise step
        return {'model': lite.MODEL, 'done': True, 'done_reason': 'stop',
                'prompt_eval_count': 14, 'eval_count': 9, 'eval_duration': 2_000_000,
                'message': {'content': json.dumps(step)}, **step.pop('_provider', {})}


class CandidateTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.consumer = self.root / 'consumer'
        (self.consumer / 'tests').mkdir(parents=True)
        (self.consumer / 'bounds.py').write_bytes(OLD)
        self.store = self.root / 'runs'
        self.addCleanup(patch.stopall)
        patch.object(lite, 'STORE', self.store).start()
        self.task = {'id': 't1', 'route': 'local_model', 'stage': 'implementation',
                     'profile': 'bounded_multi_file', 'requirement': 'Keep zero',
                     'required_checks': ['offline_focus'], 'allowed_imports': ['bounds'],
                     'allowed_edits': {'bounds.py': {'role': 'production', 'operation': 'modify',
                                       'base_sha256': lite.sha(OLD), 'symbols': ['limit']},
                                       'tests/test_bounds.py': {'role': 'test', 'operation': 'create',
                                       'base_sha256': None}}}
        self.policy = {'schema_version': 2, 'mission_id': 'mission', 'change_id': 'change',
                       'consumer_root': str(self.consumer), 'local_inference': True,
                       'inputs': {'bounds.py': {'role': 'production', 'sha256': lite.sha(OLD)},
                                  'tests/test_bounds.py': {'role': 'test', 'sha256': None,
                                      'synthetic_vetted': True}}, 'tasks': [self.task]}

    def build(self, *steps, run='run1'):
        contract = self.root / f'{run}.json'
        contract.write_text(json.dumps(self.policy))
        return lite.run(contract, run, MockGemma(*steps))

    def artifact(self, *edits):
        return {'task_id': self.task['id'], 'status': 'proposal', 'edits': list(edits)}

    def test_multiple_scoped_files_and_resumption(self):
        result = self.build(self.artifact(GOOD, TEST))
        self.assertEqual(result['status'], 'static_candidate')
        self.assertEqual(result, lite.resume('run1'))
        self.assertEqual(result['execution'], 'pending')
        self.assertFalse(result['todo_complete'])
        self.assertEqual((self.consumer / 'bounds.py').read_bytes(), OLD)
        self.assertFalse((self.consumer / 'tests/test_bounds.py').exists())
        self.assertEqual({e['role'] for e in result['provenance'][0]['edits'].values()},
                         {'production', 'test'})

    def test_interrupted_receipt_without_candidate_hash_blocks_without_replay_or_mutation(self):
        self.build(self.artifact(GOOD, TEST))
        receipt_path = self.store / 'run1/results.json'
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        receipt.pop('candidate_sha256')
        receipt_path.write_text(json.dumps(receipt), encoding='utf-8')
        before = {path.relative_to(self.store).as_posix(): path.read_bytes()
                  for path in self.store.rglob('*') if path.is_file()}

        with patch.object(lite, 'run', side_effect=AssertionError('interrupted mission replayed')) as run:
            with self.assertRaisesRegex(
                    ValueError, '^interrupted_requires_reconciliation_no_automatic_replay$'):
                lite.resume('run1')
        run.assert_not_called()
        after = {path.relative_to(self.store).as_posix(): path.read_bytes()
                 for path in self.store.rglob('*') if path.is_file()}
        self.assertEqual(after, before)

    def test_tampered_candidate_hash_blocks_resume_without_replay_or_mutation(self):
        self.build(self.artifact(GOOD, TEST))
        receipt_path = self.store / 'run1/results.json'
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        receipt['candidate_sha256'] = '0' * 64
        receipt_path.write_text(json.dumps(receipt), encoding='utf-8')
        before = {path.relative_to(self.store).as_posix(): path.read_bytes()
                  for path in self.store.rglob('*') if path.is_file()}

        with patch.object(lite, 'run', side_effect=AssertionError('stale candidate replayed')) as run:
            with self.assertRaisesRegex(ValueError, '^unattributed_edit$'):
                lite.resume('run1')
        run.assert_not_called()
        after = {path.relative_to(self.store).as_posix(): path.read_bytes()
                 for path in self.store.rglob('*') if path.is_file()}
        self.assertEqual(after, before)

    def test_dispatch_budgets_complete_prompt_and_uses_exact_excerpts(self):
        receipt = {'calls': []}
        source = OLD + b'# Unrelated filler\n' * 500
        client = MockGemma(self.artifact(GOOD, TEST))
        reserve = lite.OPTIONS['num_predict'] + bound.CHAT_TEMPLATE_RESERVE
        with patch.object(client, 'generate', wraps=client.generate) as generate:
            bound.dispatch(self.root, receipt, self.task, client,
                           {'bounds.py': source}, time.monotonic(), 0, '')
            prompt = generate.call_args.args[0]
            self.assertLessEqual(len(prompt.encode()) + reserve, lite.OPTIONS['num_ctx'])
            self.assertIn('return value or None', prompt)
            self.assertNotIn('Unrelated filler', prompt)

        source = b'def limit(value):\n    return "' + b'x' * lite.OPTIONS['num_ctx'] + b'"\n'
        with patch.object(client, 'generate') as generate:
            with self.assertRaisesRegex(ValueError, 'context_too_large'):
                bound.dispatch(self.root, receipt, self.task, client,
                               {'bounds.py': source}, time.monotonic(), 0, '')
            generate.assert_not_called()
        self.assertEqual(len(receipt['calls']), 1)

    def test_outside_symbol_and_signature_rejected(self):
        for n, edit in enumerate((
                {**GOOD, 'old': 'return 7', 'new': 'return 6'},
                {**GOOD, 'old': 'def limit(value)', 'new': 'def limit(value, extra=0)'})):
            result = self.build(self.artifact(edit), self.artifact(edit), run=f'bad-{n}')
            self.assertEqual(result['status'], 'partial')
            self.assertEqual(result['provenance'], [])
            self.assertEqual([c['status'] for c in result['calls']], ['symbol_scope'] * 2)

    def test_single_symbol_replacement_preserves_exact_boundaries(self):
        task = {'id': 'single', 'symbol_replacement': True, 'allowed_imports': []}
        for ending in (b'\n', b'\r\n'):
            before = b'# before\n\n\ndef limit(value):\n    return value or None\n\n\n\ndef untouched():\n    return 7\n'.replace(b'\n', ending)
            scope = {'role': 'production', 'operation': 'modify', 'symbols': ['limit'],
                     'base_sha256': bound.digest(before)}
            for suffix in ('', '\n', '\n\n', '\n\n\n'):
                edit = {'path': 'bounds.py', 'operation': 'replace',
                        'new': 'def limit(value):\n    return value' + suffix}
                data = json.dumps({'task_id': 'single', 'status': 'proposal', 'edits': [edit]})
                files, _ = bound.proposal(data, task, {'bounds.py': before}, {'bounds.py': scope})
                expected = before.replace(b'return value or None', b'return value')
                self.assertEqual(files['bounds.py'], expected)

    def test_single_symbol_replacement_rejects_ambiguous_and_out_of_scope_edits(self):
        task = {'id': 'single', 'symbol_replacement': True, 'allowed_imports': []}
        scope = {'role': 'production', 'operation': 'modify', 'symbols': ['limit'],
                 'base_sha256': bound.digest(OLD)}
        replacements = [
            'def other(value):\n    return value',
            'def limit(value):\n    return value\n\ndef untouched():\n    return 6',
            'def limit(value, extra=0):\n    return value',
            'def limit(value):\n    return value\n# outside',
        ]
        for replacement in replacements:
            with self.subTest(replacement=replacement), self.assertRaisesRegex(ValueError, 'symbol_scope'):
                edit = {'path': 'bounds.py', 'operation': 'replace', 'new': replacement}
                bound.proposal(json.dumps({'task_id': 'single', 'status': 'proposal', 'edits': [edit]}),
                               task, {'bounds.py': OLD}, {'bounds.py': scope})
        edit = {'path': 'bounds.py', 'operation': 'replace', 'old': 'return 7',
                'new': 'def limit(value):\n    return value'}
        with self.assertRaisesRegex(ValueError, 'ambiguous_anchor'):
            bound.proposal(json.dumps({'task_id': 'single', 'status': 'proposal', 'edits': [edit]}),
                           task, {'bounds.py': OLD}, {'bounds.py': scope})
        duplicate = OLD + b'\ndef limit(value):\n    return value\n'
        scope['base_sha256'] = bound.digest(duplicate)
        edit.pop('old')
        with self.assertRaisesRegex(ValueError, 'symbol_scope'):
            bound.proposal(json.dumps({'task_id': 'single', 'status': 'proposal', 'edits': [edit]}),
                           task, {'bounds.py': duplicate}, {'bounds.py': scope})
        scope['base_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'stale_base'):
            bound.proposal(json.dumps({'task_id': 'single', 'status': 'proposal', 'edits': [edit]}),
                           task, {'bounds.py': OLD}, {'bounds.py': scope})

    def test_single_symbol_replacement_accepts_only_unchanged_module_context(self):
        task = {'id': 'single', 'symbol_replacement': True, 'allowed_imports': []}
        source = (b'"""Bounds."""\nimport os\n\n\ndef limit(value):\n    return value or None\n\n\n'
                  b'def untouched():\n    return 7\n')
        scope = {'role': 'production', 'operation': 'modify', 'symbols': ['limit'],
                 'base_sha256': bound.digest(source)}
        expected = source.replace(b'return value or None', b'return value')

        def run(new, before=source):
            edit = {'path': 'bounds.py', 'operation': 'replace', 'new': new}
            data = json.dumps({'task_id': 'single', 'status': 'proposal', 'edits': [edit]})
            return bound.proposal(data, task, {'bounds.py': before},
                                  {'bounds.py': {**scope, 'base_sha256': bound.digest(before)}})[0]

        module = expected.decode()
        for suffix in ('', '\n\n'):
            with self.subTest(suffix=suffix):
                self.assertEqual(run(module.rstrip('\n') + suffix)['bounds.py'], expected)
        crlf = source.replace(b'\n', b'\r\n')
        self.assertEqual(run(module, crlf)['bounds.py'], expected.replace(b'\n', b'\r\n'))
        rejected = [
            module.replace('"""Bounds."""', '"""Changed."""'),
            module.replace('import os\n', 'import os\nimport sys\n'),
            module.replace('import os\n', ''),
            module.replace('return 7', 'return 6'),
            module + '\n\ndef extra():\n    return 1\n',
            module + '\n\ndef limit(value):\n    return value\n',
            module.replace('def limit', '@staticmethod\ndef limit'),
            module.replace('def limit', 'async def limit'),
            module.replace('def limit(value)', 'def limit(value, extra=0)'),
            module.split('def untouched')[0],
            module[module.index('def limit'):],
        ]
        for new in rejected:
            with self.subTest(new=new), self.assertRaisesRegex(ValueError, 'symbol_scope'):
                run(new)
        # Context that differs only in layout (comments, blank lines) is accepted, and only the
        # function is taken from the response: the approved bytes outside it are kept.
        for new in (module.replace('\n\n\ndef limit', '\n\n# note\ndef limit'), module + '# outside\n'):
            with self.subTest(layout=new):
                self.assertEqual(run(new)['bounds.py'], expected)

        header = b'# header\n\n\ndef limit(value):\n    return 1\n# tail\n'
        for suffix in ('', '\n'):
            with self.subTest(header_suffix=suffix):
                new = header.decode().replace('return 1', 'return 2').rstrip('\n') + suffix
                self.assertEqual(run(new, header)['bounds.py'], header.replace(b'return 1', b'return 2'))
        for new in ('# changed\n\n\ndef limit(value):\n    return 2\n# tail\n',
                    '# header\n\n\ndef limit(value):\n    return 2\n# tail\n# extra\n',
                    '\n# header\n\n\ndef limit(value):\n    return 2\n# tail\n',
                    '\ndef limit(value):\n    return 2'):
            with self.subTest(layout=new):
                self.assertEqual(run(new, header)['bounds.py'], header.replace(b'return 1', b'return 2'))
        for new in ('X = 1\n\n\ndef limit(value):\n    return 2\n# tail\n',
                    '# header\nimport os\n\n\ndef limit(value):\n    return 2\n# tail\n',
                    '# header\n\n\ndef limit(value):\n    return 2\n\n\ndef extra():\n    return 1\n'):
            with self.subTest(statement=new), self.assertRaisesRegex(ValueError, 'symbol_scope'):
                run(new, header)
        # Python counts lines only at \n: other splitlines() boundaries must fail closed.
        for char in '  \x0b\x0c\x1c\x1d\x1e\x85':
            before = f"import os\ndef limit(value):\n    return 'a{char}b'\n"
            for new, base in ((before.replace("'a", "'x"), before.encode()),
                              (module.replace('return value\n', f"return '{char}'\n"), source)):
                with self.subTest(char=repr(char)), self.assertRaisesRegex(ValueError, 'symbol_scope'):
                    run(new, base)
        with self.assertRaisesRegex(ValueError, 'symbol_scope'):
            run(module.replace('return value\n', 'return value\\\n'))

        tail = b'def limit(value):\n    return 1\n\n# tail\n'
        new = 'def limit(value):\n    return 2\n\n# tail\n'
        self.assertEqual(run(new, tail)['bounds.py'], tail.replace(b'return 1', b'return 2'))
        for new in ('def limit(value):\n    return 2\n\n# other\n',
                    'def limit(value):\n    return 2\n\n# tail\n# extra\n',
                    'def limit(value):\n    return 2\n# tail\n'):
            with self.subTest(layout=new):
                self.assertEqual(run(new, tail)['bounds.py'], tail.replace(b'return 1', b'return 2'))
        for new in ('def limit(value):\n    return ' + '-' * 10000 + '1',
                    'def limit(value):\n    return ' + '-' * 10000 + '1\n\n# tail\n',
                    'def limit(value):\n    return value' + '.x' * 50000):
            with self.subTest(new=new[:60]), self.assertRaisesRegex(ValueError, 'symbol_scope'):
                run(new, tail)
        for char in '\u2028\u2029\x0b\x0c\x1c\x1d\x1e\x85':
            for base in (f"X = 'a{char}b'\ndef limit(value):\n    return 1\n",
                         f"import os\ndef limit(value):\n    return 'a{char}b'\n",
                         f"def limit(value):\n    return 1  # a{char}b\n"):
                with self.subTest(char=repr(char), base=base[:12]), \
                        self.assertRaisesRegex(ValueError, 'symbol_scope'):
                    run('def limit(value):\n    return 2', base.encode())
            after = f"def limit(value):\n    return 1\n\n\ndef other():\n    return 'a{char}b'\n".encode()
            self.assertEqual(run('def limit(value):\n    return 2', after)['bounds.py'],
                             after.replace(b'return 1', b'return 2'))

    def test_test_only_scope_cannot_include_production(self):
        self.task['profile'] = 'test_only'
        with self.assertRaises(ValueError):
            self.build(self.artifact(TEST))
        del self.task['allowed_edits']['bounds.py']
        self.policy['attempts_per_task'] = 1
        result = self.build(self.artifact(TEST, GOOD))
        self.assertEqual(result['status'], 'partial')
        self.assertFalse((self.store / 'run1/scratch/tests/test_bounds.py').exists())

    def test_test_only_new_module(self):
        self.task['profile'] = 'test_only'
        self.task['stage'] = 'test_authorship'
        del self.task['allowed_edits']['bounds.py']
        result = self.build(self.artifact(TEST))
        self.assertEqual(result['status'], 'static_candidate')
        self.assertEqual((self.store / 'run1/scratch/bounds.py').read_bytes(), OLD)

    def test_bad_anchor_and_context_request(self):
        self.policy['attempts_per_task'] = 1
        result = self.build(self.artifact({**GOOD, 'old': 'return'}))
        self.assertEqual(result['calls'][0]['status'], 'ambiguous_anchor')
        reply = {**self.artifact(GOOD), 'requested_context': ['example.py']}
        result = self.build(reply, run='context')
        self.assertEqual(result['provenance'], [])

    def test_duplicate_create_is_atomic(self):
        self.policy['attempts_per_task'] = 1
        result = self.build(self.artifact(GOOD, TEST, TEST))
        self.assertEqual(result['calls'][0]['status'], 'conflicting_edits')
        self.assertEqual((self.store / 'run1/scratch/bounds.py').read_bytes(), OLD)
        self.assertFalse((self.store / 'run1/scratch/tests/test_bounds.py').exists())

    def test_vetted_and_absent_test_admission(self):
        self.policy['inputs']['tests/test_bounds.py']['synthetic_vetted'] = False
        with self.assertRaises(ValueError):
            self.build(self.artifact(TEST))
        self.policy['inputs']['tests/test_bounds.py']['synthetic_vetted'] = True
        (self.consumer / 'tests/Test_Bounds.py').write_text('')
        with self.assertRaisesRegex(ValueError, 'stale_base'):
            self.build(self.artifact(TEST))

    def test_path_denial(self):
        for name in ('../out.py', '/out.py', 'C:/out.py', '//server/share.py',
                     'bounds.py:stream', 'Tests/test_bounds.py', 'src/tests/out.py',
                     'fixtures/capture.py', 'nul.py', 'Bounds.py'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                bound.scoped_path(self.consumer, name)

    def test_rejected_attempt_usage_and_bounded_repair(self):
        bad = {**self.artifact(GOOD), '_provider': {'done_reason': 'length'}}
        result = self.build(bad, self.artifact(GOOD))
        self.assertEqual(result['status'], 'static_candidate')
        self.assertEqual([c['status'] for c in result['calls']], ['generation_limit', 'static_candidate'])
        events = usage.load_run_records([result])
        self.assertEqual([e['tokens']['output'] for e in events], [9, 9])
        self.assertEqual(events[1]['stage'], 'static_repair')

    def test_timeout_consumed_without_retry(self):
        result = self.build(TimeoutError(), self.artifact(GOOD))
        events = usage.load_run_records([result])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['coverage'], 'unknown')
        self.assertEqual(events[0]['attempt_outcome'], 'failed_completion_unknown')
        self.assertEqual(lite.resume('run1'), result)

    def test_unavailable_model_leaves_independent_registered_reuse_eligible(self):
        blocked_task = self.task
        self.task = {**self.task, 'id': 'independent-reuse', 'profile': 'test_only',
                     'stage': 'test_authorship',
                     'allowed_edits': {TEST['path']: blocked_task['allowed_edits'][TEST['path']]}}
        self.register_proposal(self.artifact(TEST), origin='reused_artifact', original_origin='human',
                               original_artifact_sha256=lite.sha(TEST['content'].encode()))
        self.policy['tasks'] = [blocked_task, self.task]
        result = self.build(ValueError('local_model_unavailable'))
        self.assertEqual([task['static'] for task in result['tasks']], ['blocked', 'pass'])
        self.assertEqual(result['tasks'][0]['reason'], 'local_model_unavailable')
        self.assertEqual(result['cloud_calls'], 0)
        self.assertIsNone(usage.load_run_records([result])[0]['tokens']['gross_total'])
        self.assertEqual([p['origin'] for p in result['provenance']], ['reused_artifact'])

    def test_unregistered_edits_and_checkout_drift(self):
        self.build(self.artifact(GOOD))
        scratch = self.store / 'run1/scratch'
        unregistered = scratch / 'extra.py'
        unregistered.write_text('answer = 42')
        with self.assertRaisesRegex(ValueError, 'unattributed_edit'):
            lite.resume('run1')
        unregistered.unlink()
        (self.consumer / 'bounds.py').write_bytes(OLD + b'\n')
        with self.assertRaisesRegex(ValueError, 'stale_base'):
            lite.resume('run1')

    def test_response_digest_detects_replacement(self):
        self.build(self.artifact(GOOD))
        (self.store / 'run1/a1.response.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'unattributed_edit'):
            lite.resume('run1')

    def test_test_repair_cannot_remove_assertion(self):
        original = TEST['content'].encode()
        path = 'tests/test_bounds.py'
        self.task['stage'] = 'executable_repair'
        scope = {'role': 'test', 'operation': 'modify'}
        change = self.artifact({'path': path, 'operation': 'replace',
                                'old': 'assert limit(0) == 0', 'new': 'pass'})
        with self.assertRaisesRegex(ValueError, 'test_mutation_denied'):
            bound.proposal(json.dumps(change), self.task, {path: original}, {path: scope})

    def test_review_repair_requires_registered_candidate_bound_evidence(self):
        result = self.build(self.artifact(GOOD))
        evidence = {'review_id': 'synthetic', 'finding_id': 'F1',
                    'candidate_sha256': result['candidate_sha256'], 'synthetic': True}
        witness = self.root / 'finding.json'
        witness.write_text(json.dumps(evidence))
        self.policy['parent'] = {'run_id': 'run1', 'candidate_sha256': result['candidate_sha256']}
        scope = self.task['allowed_edits']['bounds.py']
        scope['base_sha256'] = result['candidate_inventory']['bounds.py']
        self.task.update(id='t2', parent_task_id='t1', stage='review_repair',
                         evidence={**evidence, 'sha256': lite.sha(witness.read_bytes())},
                         failure='Synthetic finding about returning zero')
        edit = {**GOOD, 'old': 'return value', 'new': 'return int(value)'}
        with self.assertRaises(FileNotFoundError):
            self.build(self.artifact(edit), run='not-registered')
        bound.register_evidence(witness)
        repaired = self.build(self.artifact(edit), run='repair')
        self.assertEqual(repaired['status'], 'static_candidate')
        self.assertEqual(repaired['consumed_calls'], 2)
        self.assertEqual(repaired['calls'][0]['stage'], 'review_repair')

    def test_execution_receipt_binds_all_bytes(self):
        result = self.build(self.artifact(GOOD))
        execution = self.root / 'check.json'
        evidence = {'run_id': 'run1', 'candidate_sha256': result['candidate_sha256'],
                    'exit_code': 0, 'selector_id': 'offline', 'driver_sha256': 'a' * 64,
                    'stderr_sha256': 'b' * 64, 'image': 'sha256:' + 'c' * 64,
                    'candidate_inventory': {}}
        execution.write_text(json.dumps(evidence))
        with self.assertRaisesRegex(ValueError, 'stale_execution_evidence'):
            bound.record_execution('run1', execution)
        evidence['candidate_inventory'] = result['candidate_inventory']
        execution.write_text(json.dumps(evidence))
        bound.record_execution('run1', execution)
        result = lite.resume('run1')
        self.assertEqual(result['execution'], 'executable_pass')
        self.assertEqual(result['review'], 'pending')
        self.assertFalse(result['todo_complete'])

    def test_declared_dependency_and_config_drift_invalidates_exact_execution_receipt(self):
        result = self.build(self.artifact(GOOD))
        inputs = {'requirements.lock': b'synthetic-dependency==1\n', 'settings.toml': b'feature=false\n'}
        for name, data in inputs.items():
            (self.consumer / name).write_bytes(data)
        evidence = {'run_id': 'run1', 'candidate_sha256': result['candidate_sha256'],
                    'exit_code': 0, 'selector_id': 'offline', 'driver_sha256': 'a' * 64,
                    'stderr_sha256': 'b' * 64, 'image': 'sha256:' + 'c' * 64,
                    'candidate_inventory': result['candidate_inventory'],
                    'execution_inputs': {name: lite.sha(data) for name, data in inputs.items()}}
        path = self.root / 'execution.json'
        path.write_text(json.dumps({**evidence, 'execution_inputs': {'../outside.lock': 'b' * 64}}))
        with self.assertRaisesRegex(ValueError, 'stale_execution_evidence'):
            bound.record_execution('run1', path)
        path.write_text(json.dumps(evidence))
        bound.record_execution('run1', path)
        self.assertEqual(lite.resume('run1')['execution'], 'executable_pass')
        for name, data in inputs.items():
            with self.subTest(name=name):
                target = self.consumer / name
                target.write_bytes(data + b'# drift\n')
                with self.assertRaisesRegex(ValueError, 'stale_execution_evidence'):
                    lite.resume('run1')
                target.write_bytes(data)
        self.assertEqual(lite.resume('run1')['execution'], 'executable_pass')

    def register_proposal(self, proposal, **provenance):
        payload = json.dumps(proposal).encode()
        key = lite.sha(payload)
        self.task['route'] = 'registered_proposal'
        self.task['registration'] = {'origin': 'cloud_model', 'proposal_sha256': key,
            'reason': 'approved synthetic exception', 'approval_ref': 'owner-test',
            'budget_ref': 'budget-test', 'model': 'review-model',
            'exception': 'approved_architectural_exception', **provenance}
        registered = self.store / '_registered'
        registered.mkdir(parents=True, exist_ok=True)
        (registered / f'{key}.json').write_bytes(payload)

    def test_registered_cloud_is_not_local_credit(self):
        self.task['cloud_implementation_authorised'] = True
        self.register_proposal(self.artifact(TEST))
        result = self.build()
        self.assertEqual(result['provenance'][0]['origin'], 'cloud_model')
        self.assertEqual(result['provenance'][0]['application'], 'validated_exact_edit')
        self.assertEqual(result['calls'], [])

    def test_unauthorised_cloud_proposal_is_never_applied_or_dispatched(self):
        self.register_proposal(self.artifact(TEST))
        with patch.object(lite.Ollama, 'generate', side_effect=AssertionError('unexpected dispatch')):
            with self.assertRaisesRegex(ValueError, 'scope_denied'):
                self.build(run='unauthorised')
            self.task['cloud_implementation_authorised'] = True
            del self.task['registration']['exception']
            blocked = self.build(run='no-basis')
        self.assertFalse((self.store / 'unauthorised').exists())
        self.assertEqual(blocked['status'], 'partial')
        self.assertEqual(blocked['tasks'][0]['reason'], 'registration_not_admitted')
        self.assertEqual((blocked['cloud_calls'], blocked['calls'], blocked['provenance']), (0, [], []))
        totals = usage.report(usage.load_run_records([blocked]), [blocked])
        self.assertEqual(totals['delegation_task_counts']['registered_cloud'], 0)
        self.assertIsNone(totals['mission_observed']['cloud']['gross_total']['known_sum'])

    def test_mixed_origins_preserve_source_and_test_roles_through_resume(self):
        parent = self.build(self.artifact(GOOD))
        self.policy['parent'] = {'run_id': 'run1', 'candidate_sha256': parent['candidate_sha256']}
        self.task.update(id='cloud-test', profile='test_only',
                         stage='test_authorship', cloud_implementation_authorised=True)
        del self.task['allowed_edits']['bounds.py']
        self.register_proposal(self.artifact(TEST))
        child = self.build(run='mixed')
        self.assertEqual(child, lite.resume('mixed'))
        report = usage.report(usage.load_run_records([parent, child]), [parent, child])
        self.assertEqual(report['changes']['change']['origins'],
                         {'production': ['local_model'], 'test': ['cloud_model']})
        self.assertEqual(report['delegation_task_counts']['registered_cloud'], 1)
        self.assertEqual(len(child['calls']), 0)

    def test_overlapping_source_edits_reconstruct_in_order_with_both_origins(self):
        parent = self.build(self.artifact(GOOD))
        self.policy['parent'] = {'run_id': 'run1', 'candidate_sha256': parent['candidate_sha256']}
        self.task.update(id='cloud-overlap', cloud_implementation_authorised=True)
        self.task['allowed_edits']['bounds.py']['base_sha256'] = parent['candidate_inventory']['bounds.py']
        edit = {**GOOD, 'old': 'return value', 'new': 'return int(value)'}
        self.register_proposal(self.artifact(edit))
        child = self.build(run='overlap')
        self.assertEqual(child, lite.resume('overlap'))
        self.assertIn(b'return int(value)', (self.store / 'overlap/scratch/bounds.py').read_bytes())
        before = child['provenance'][0]['edits']['bounds.py']['before_sha256']
        self.assertEqual(before, parent['candidate_inventory']['bounds.py'])
        report = usage.report(usage.load_run_records([parent, child]), [parent, child])
        self.assertEqual(report['changes']['change']['origins']['production'], ['cloud_model', 'local_model'])

    def test_exact_reuse_retains_declared_original_origin_without_inference(self):
        original = self.root / 'previous_probe.py'
        original.write_bytes(TEST['content'].encode())
        original_hash = lite.sha(original.read_bytes())
        self.register_proposal(self.artifact(TEST), origin='reused_artifact',
                               original_origin='local_model', original_artifact_sha256=original_hash)
        result = self.build()
        self.assertEqual(result, lite.resume('run1'))
        self.assertEqual(lite.sha((self.store / 'run1/scratch' / TEST['path']).read_bytes()), original_hash)
        provenance = result['provenance'][0]
        self.assertEqual(provenance['origin'], 'reused_artifact')
        self.assertEqual(provenance['registration']['original_origin'], 'local_model')
        self.assertEqual(usage.load_run_records([result]), [])

    def test_reuse_rejects_mismatched_original_digest(self):
        self.register_proposal(self.artifact(TEST), origin='reused_artifact',
                               original_origin='local_model', original_artifact_sha256='1' * 64)
        result = self.build()
        self.assertEqual(result['status'], 'partial')
        self.assertEqual((result['provenance'], result['calls']), ([], []))
        self.assertFalse((self.store / 'run1/scratch' / TEST['path']).exists())

    def test_out_of_band_formatting_is_detected_without_changing_origin(self):
        result = self.build(self.artifact(GOOD))
        scratch = self.store / 'run1/scratch/bounds.py'
        original = scratch.read_bytes()
        scratch.write_bytes(original.replace(b'\n    return value\n', b'\n    return (value)\n'))
        with self.assertRaisesRegex(ValueError, 'unattributed_edit'):
            lite.resume('run1')
        scratch.write_bytes(original)
        self.assertEqual(lite.resume('run1')['provenance'], result['provenance'])

    def test_usage_source_unavailable_does_not_block_local_candidate(self):
        with patch.object(usage, 'observe', side_effect=ValueError('unbound_thread')):
            interval, warning = usage.refresh(self.root / 'usage.json', 'mission')
            self.assertIsNone(interval)
            self.assertEqual(warning, 'usage_source_unavailable')
            result = self.build(self.artifact(GOOD))
        self.assertEqual(result['status'], 'static_candidate')
        self.assertEqual(usage.load_run_records([result])[0]['tokens']['output'], 9)


class UsageTests(unittest.TestCase):
    def test_numeric_subsets(self):
        actual = normalize_tokens(100, 95, 7, 3)
        self.assertEqual((actual['gross_total'], actual['uncached_input']), (107, 5))
        for invalid in (True, -1, 1.0, '9'):
            self.assertIsNone(normalize_tokens(invalid, output=1)['gross_total'])
        invalid_subset = normalize_tokens(2, 4, 1, 2)
        self.assertIsNone(invalid_subset['cached_input'])
        self.assertIsNone(invalid_subset['reasoning_output'])

    def test_generator_zero_and_missing(self):
        total = summarize_tokens(r for r in (normalize_tokens(1), normalize_tokens(output=0)))
        self.assertEqual(total['output'], {'known_sum': 0, 'known_records': 1, 'missing_records': 1})
        self.assertIsNone(total['gross_total']['known_sum'])
        self.assertIsNone(summarize_tokens([])['output']['known_sum'])

    def test_forecasts(self):
        self.assertIsNone(forecast([1, 2, True, None])['median'])
        self.assertEqual(forecast(range(6))['median'], 2.5)

    def test_forecast_nearest_rank_p90(self):
        # Nearest-rank p90 for range(1, 21)
        values = list(range(1, 21))
        # p90 of 1..20 is 18
        res = forecast(values, missing=0)
        self.assertEqual(res["p90"], 18)

    def test_cumulative_delta_and_invalid_intervals(self):
        start = {'source_id': 'source', 'epoch': 0, 'sequence': 1,
                 'tokens': {'input': 100, 'cached_input': 90, 'output': 10}}
        end = {**start, 'sequence': 3, 'tokens': {'input': 130, 'cached_input': 118, 'output': 13}}
        result = interval_delta(start, end)
        self.assertEqual((result['gross_total'], result['uncached_input']), (33, 2))
        for bad in ({**end, 'epoch': 1}, {**end, 'source_id': 'different'},
                    {**end, 'sequence': 1}, {**end, 'sequence': True},
                    {**end, 'tokens': {'input': 0}}, {**end, 'tokens': {'input': True}}):
            self.assertIsNone(interval_delta(start, bad))

    def test_log_uses_bound_turn_and_ignores_nonusage(self):
        thread = '00000000-0000-0000-0000-000000000001'
        turn = '00000000-0000-0000-0000-000000000002'
        def line(kind, payload, timestamp='2026-01-01T00:00:01+00:00'):
            return json.dumps(dict(type=kind, payload=payload, timestamp=timestamp)).encode() + b'\n'
        def counter(count, timestamp='2026-01-01T00:00:01+00:00'):
            return line('event_msg', {'type': 'token_count', 'info': {'total_token_usage': {
                'input_tokens': count, 'cached_input_tokens': 2, 'output_tokens': count},
                'last_token_usage': {'input_tokens': 4000}}}, timestamp)
        stream = line('session_meta', {'id': thread}) + line('event_msg', {
            'type': 'task_started', 'turn_id': turn}) + line('response_item', {'secret': 'private-marker'})
        stream += counter(100) + counter(120) + counter(120) + counter(1, '2026-01-01T00:00:00+00:00')
        stream += counter(130)[:-1]
        pending = codex.parse_stream(BytesIO(stream), thread, (1, 2))
        self.assertTrue(pending['pending_final_usage'])
        self.assertEqual(pending['observed_events'], 2)
        self.assertEqual(usage.coordinator_event(pending, 'synthetic')['tokens']['input'], 20)
        self.assertNotIn('private-marker', json.dumps(pending))
        final = codex.parse_stream(BytesIO(stream + b'\n' + line('event_msg',
            {'type': 'task_complete', 'turn_id': turn})), thread, (1, 2), pending['turn_id'])
        self.assertFalse(final['pending_final_usage'])
        self.assertEqual(usage.coordinator_event(final, 'synthetic')['tokens']['input'], 30)
        with self.assertRaisesRegex(ValueError, 'unbound_thread'):
            codex.parse_stream(BytesIO(stream), turn, (1, 2))

    def test_reviewer_overlap_and_deduplication(self):
        def reviewer(relation, dispatch):
            return usage.reviewer_event(mission_id='m', change_id='a', dispatch_id=dispatch,
                model='synthetic-reviewer', candidate_sha256='b' * 64,
                usage={'input_tokens': 10, 'output_tokens': 1}, relation=relation)
        independent = reviewer('independent_stream', 'one')
        included = reviewer('included_in_parent', 'two')
        unresolved = reviewer('unresolved', 'three')
        result = usage.report([independent, independent, included, unresolved], [])
        self.assertEqual(result['mission_observed']['cloud']['gross_total']['known_sum'], 11)
        self.assertEqual(set(result['excluded'].values()), {'included_in_parent', 'unresolved'})
        self.assertIsNone(result['observed_cloud_gross_per_independent_change'])

    def test_shared_cost_not_copied_per_change(self):
        local = {'run_id': 'run', 'mission_id': 'm', 'change_id': 'a'}
        attempt = {'id': 'a1', 'usage': {'prompt_eval_count': 10, 'eval_count': 2},
                   'status': 'generation_limit'}
        shared = {**usage.ollama_event(local, attempt), 'change_id': None, 'location': 'cloud',
                  'usage_id': 'shared', 'attribution': 'shared_mission'}
        result = usage.report([usage.ollama_event(local, attempt), shared], [local])
        self.assertEqual(result['mission_observed']['cloud']['gross_total']['known_sum'], 12)
        self.assertIsNone(result['changes']['a']['direct_usage']['cloud']['gross_total']['known_sum'])
        self.assertEqual(result['attempt_outcomes']['generation_limit'], 2)

    def test_overlapping_intervals_are_excluded(self):
        common = {'mission_id': 'm', 'attribution': 'shared_mission'}
        first = {**common, 'usage_id': 'one',
            'source': {'accounting': 'cumulative_delta', 'id': 'log', 'epoch': 1, 'start': 5, 'end': 15}}
        second = {**first, 'usage_id': 'two', 'source': {**first['source'], 'start': 10, 'end': 20}}
        valid, excluded = usage.partition([first, second])
        self.assertEqual(valid, [])
        self.assertEqual(set(excluded.values()), {'overlapping_intervals'})

    def test_stale_independent_verdict_and_failed_change_preserve_mission_cost(self):
        accepted = {'run_id': 'good', 'change_id': 'a', 'candidate_sha256': 'a' * 64,
                    'review': 'independent_pass', 'review_candidate_sha256': 'a' * 64}
        failed = {'run_id': 'bad', 'change_id': 'b', 'candidate_sha256': 'b' * 64,
                  'review': 'pending', 'execution': 'executable_fail'}
        coordinator = usage.reviewer_event(mission_id='m', change_id='b', dispatch_id='synthetic-shared',
            model='synthetic', candidate_sha256='c' * 64, relation='independent_stream',
            usage={'input_tokens': 6, 'output_tokens': 4})
        coordinator.update(change_id=None, attribution='shared_mission', role='coordinator')
        failure = usage.reviewer_event(mission_id='m', change_id='b', dispatch_id='synthetic-failed',
            model='synthetic', candidate_sha256='b' * 64, relation='independent_stream',
            usage={'input_tokens': 3, 'output_tokens': 2})
        report = usage.report([coordinator, failure], [accepted, failed])
        self.assertEqual(report['observed_cloud_gross_per_independent_change'], 15)
        self.assertIsNone(report['changes']['a']['direct_usage']['cloud']['gross_total']['known_sum'])
        self.assertEqual(report['changes']['b']['direct_usage']['cloud']['gross_total']['known_sum'], 5)
        accepted['candidate_sha256'] = 'd' * 64
        stale = usage.report([coordinator, failure], [accepted, failed])
        self.assertEqual(stale['independently_accepted_changes'], 0)
        self.assertIsNone(stale['observed_cloud_gross_per_independent_change'])
        self.assertEqual(stale['mission_observed']['cloud']['gross_total']['known_sum'], 15)

    def test_historical_partial_usage_is_excluded_without_mutating_record(self):
        attempt = {'id': 'past', 'usage': {'eval_count': 7}, 'status': 'returned'}
        receipt = {'run_id': 'old', 'change_id': 'old'}
        event = usage.ollama_event(receipt, attempt)
        event['attribution'] = 'historical_partial'
        original = json.dumps(event, sort_keys=True)
        result = usage.report([event], [receipt])
        self.assertEqual(result['excluded'][event['usage_id']], 'historical_partial')
        self.assertIsNone(result['mission_observed']['local']['gross_total']['known_sum'])
        self.assertEqual(json.dumps(event, sort_keys=True), original)

    def test_forecast_keeps_partial_and_failed_cohorts_visible(self):
        base = {'effort': 'C1', 'risk': 'low', 'state': 'independent_pass',
                'local_gross': 100, 'local_coverage': 'complete',
                'cloud_gross': 500, 'cloud_coverage': 'observed_interval'}
        rows = [{**base, 'change_id': str(n)} for n in range(20)]
        rows.append({**base, 'change_id': 'failed', 'state': 'failed', 'local_gross': 20})
        rows.append({**base, 'change_id': 'pending', 'state': 'pending'})
        summary = usage.forecast_cohort(rows + rows, {'effort': 'C1', 'risk': 'low'})
        self.assertEqual(summary['failed_changes'], 1)
        self.assertEqual(summary['pending_changes'], 1)
        self.assertEqual(summary['gross_tokens']['local']['p90'], 100)
        self.assertIsNone(summary['gross_tokens']['cloud']['p90'])
        self.assertEqual(summary['gross_tokens']['cloud']['missing'], 21)
