"""Synthetic protocol, generation and lock checks. No inference providers."""
import contextlib
import http.client
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import lite_mission as lite
import lite_opencode as mcp
import lite_opencode_consumer as consumer
from windknot_store import Blocked


class ReliabilityTests(unittest.TestCase):
    def test_integration_environment_uses_exact_pinned_tools(self):
        import os
        import shutil
        import windknot_verification as verification
        from windknot_store import digest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docker_dir, scanner_dir = root / 'docker-dir', root / 'scanner-dir'
            docker_dir.mkdir()
            scanner_dir.mkdir()
            suffix = '.cmd' if os.name == 'nt' else ''
            docker, scanner = docker_dir / ('docker' + suffix), scanner_dir / ('gitleaks' + suffix)
            for path in (docker, scanner):
                path.write_text('#!/bin/sh\nexit 0\n')
                path.chmod(0o700)
            value = {'tools': {name: {'path': str(path), 'sha256': digest(path.read_bytes())}
                               for name, path in (('docker', docker), ('gitleaks', scanner))}}
            inherited = {'PATH': os.defpath, 'EXAMPLE': 'retained'}
            environment = verification.integration_environment(value, inherited)
            self.assertEqual(Path(shutil.which('docker', path=environment['PATH'])), docker)
            self.assertEqual(Path(shutil.which('gitleaks', path=environment['PATH'])), scanner)
            self.assertEqual(environment['EXAMPLE'], 'retained')
            self.assertEqual(inherited['PATH'], os.defpath)
            scanner.write_text('changed')
            with self.assertRaisesRegex(ValueError, 'trusted_tool_missing_or_changed'):
                verification.integration_environment(value, inherited)
            scanner.write_text('#!/bin/sh\nexit 0\n')
            collision = docker_dir / ('gitleaks' + suffix)
            collision.write_text('#!/bin/sh\nexit 0\n')
            collision.chmod(0o700)
            with self.assertRaisesRegex(ValueError, 'trusted_tool_resolution_changed'):
                verification.integration_environment(value, inherited)

    def test_reviewer_qualification_records_only_observed_success(self):
        import qualify_headless_reviewer as qualification
        from windknot_store import read_json
        model_digest = 'a' * 64
        for correct in (False, True):
            with self.subTest(correct=correct), tempfile.TemporaryDirectory() as tmp:
                clients = []
                expected = iter(value[1] for value in qualification.CASES.values())
                class ScriptedClient:
                    identity = {'digest': model_digest}
                    def generate_structured(self, prompt, timeout):
                        requested = json.loads(prompt)
                        verdict = next(expected) if correct else 'accept'
                        findings = [] if verdict == 'accept' else [{
                            'id': 'seeded-defect', 'path': 'example.py', 'symbol': 'select',
                            'detail': 'Synthetic fixture finding',
                            'counterexample': {'args': [[0, None]], 'expected': [0]}}]
                        return {'model': lite.MODEL, 'done': True, 'done_reason': 'stop',
                                'message': {'content': json.dumps({
                                    'candidate_sha256': requested['candidate_sha256'],
                                    'verdict': verdict, 'findings': findings})}}
                def factory():
                    client = ScriptedClient()
                    clients.append(client)
                    return client
                output = Path(tmp) / 'scripted-only'
                with patch.object(lite.Ollama, 'request', side_effect=AssertionError('inference')):
                    self.assertEqual(qualification.qualify(output, model_digest, factory), correct)
                self.assertEqual(len(clients), len(qualification.CASES))
                self.assertEqual(len({id(client) for client in clients}), len(clients))
                self.assertEqual((output / 'review-qualified.json').exists(), correct)
                self.assertEqual(read_json(output / 'summary.json')['passed'], correct)
                with self.assertRaises(FileExistsError):
                    qualification.qualify(output, model_digest, factory)

    def test_frames_recover_and_notifications_do_not_dispatch(self):
        frames = (b'bad\n[]\n' + b'x' * 70000 + b'\n' +
                  b'{"jsonrpc":"2.0","id":true,"method":"ping"}\n' +
                  b'{"jsonrpc":"2.0","method":"tools/call","params":{}}\n' +
                  b'{"jsonrpc":"2.0","id":2,"method":"ping","params":[]}\n' +
                  b'{"jsonrpc":"2.0","id":null,"method":"ping"}\n')
        out = io.StringIO()
        with patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO(frames))), contextlib.redirect_stdout(out):
            with patch.object(mcp, 'reply', return_value={}) as dispatch:
                mcp.serve()
        results = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([r['error']['code'] for r in results[:-1]],
                         [-32700, -32600, -32700, -32600, -32602])
        self.assertEqual(results[-1], {'jsonrpc': '2.0', 'id': None, 'result': {}})
        dispatch.assert_called_once_with('ping', {})

    def test_strict_json_boundaries(self):
        for value in ('[' * 65 + '0' + ']' * 65, b'\xff', '\ud800'):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                lite.strict_json(value)
        self.assertIsInstance(lite.strict_json('[' * 64 + '0' + ']' * 64), list)
        with self.assertRaises(ValueError):
            lite.strict_json('"' + '\u00e9' * 2097152 + '"')

    def test_truncated_transport_is_typed(self):
        with patch.object(http.client.HTTPConnection, 'request'), patch.object(
                http.client.HTTPConnection, 'getresponse', side_effect=http.client.IncompleteRead(b'')):
            with self.assertRaisesRegex(ValueError, '^transport_completion_unknown$'):
                lite.Ollama().request('GET', '/api/tags')

    def test_crashed_lock_releases_without_deleting_sentinel(self):
        script = ("import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
                  "import lite_opencode as m;m.WORK=Path(sys.argv[2]);"
                  "held=m.progress_lock();held.__enter__();"
                  "(m.WORK/'ready').touch();sys.stdin.read(1)")
        with tempfile.TemporaryDirectory() as directory, patch.object(mcp, 'WORK', Path(directory)):
            with subprocess.Popen([sys.executable, '-I', '-B', '-c', script,
                                   str(Path(mcp.__file__).parent), directory],
                                  stdin=subprocess.PIPE) as child:
                try:
                    deadline = time.monotonic() + 5
                    while not (mcp.WORK / 'ready').exists() and time.monotonic() < deadline:
                        self.assertIsNone(child.poll())
                        time.sleep(0.02)
                    self.assertTrue((mcp.WORK / 'ready').is_file())
                    with self.assertRaisesRegex(ValueError, '^progress_busy_or_interrupted$'):
                        with mcp.progress_lock():
                            self.fail('concurrent lock admitted')
                finally:
                    child.kill()
                    child.wait(timeout=5)
            with mcp.progress_lock():
                self.assertTrue((mcp.WORK / 'progress.lock').exists())
            with self.assertRaisesRegex(Blocked, '^caller$'):
                with mcp.progress_lock():
                    raise Blocked('caller')

    def test_literal_regression_is_ordinary_and_deterministic(self):
        selector = {'module': 'example', 'symbol': 'select', 'regression': {
            'args': [[0, None, 1]], 'expected': [0, 1]}, 'compatibility': []}
        data = consumer.literal_regression(selector)
        self.assertEqual(data, consumer.literal_regression(selector))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'test_example.py').write_bytes(data)
            for implementation, success in (
                    ('return [v for v in values if v is not None]', True),
                    ('return [v for v in values if v]', False)):
                (root / 'example.py').write_text('def select(values):\n    ' + implementation + '\n')
                result = subprocess.run([sys.executable, '-B', '-m', 'unittest', 'discover',
                                         '-s', str(root)], cwd=root, capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, success)

    def test_literal_regression_renders_structured_keyword_arguments(self):
        selector = {'module': 'example', 'symbol': 'select', 'regression': {
            'args': [], 'kwargs': {'values': [0, None, 1]}, 'expected': [0, 1]}, 'compatibility': []}
        data = consumer.literal_regression(selector)
        self.assertIn(b'select(values=[0, None, 1])', data)
        consumer.vet_regression(data, selector)
        for bad_kwargs in ({'class': 1}, {'bad-key': 1}, {1: 1}):
            malformed = {**selector, 'regression': {**selector['regression'], 'kwargs': bad_kwargs}}
            with self.subTest(kwargs=bad_kwargs), self.assertRaisesRegex(ValueError, 'invalid_literal_case'):
                consumer.literal_regression(malformed)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'test_example.py').write_bytes(data)
            (root / 'example.py').write_text(
                'def select(*, values):\n    return [v for v in values if v is not None]\n')
            result = subprocess.run([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', str(root)],
                                    cwd=root, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_pinned_model_drift_never_posts(self):
        client = lite.Ollama(expected_digest='a' * 64)
        replies = [{'version': 'synthetic'}, {'models': [
            {'name': lite.MODEL, 'digest': 'b' * 64}]}]
        with patch.object(client, 'request', side_effect=replies) as request:
            with self.assertRaisesRegex(ValueError, '^model_identity_mismatch$'):
                client.generate('synthetic', 5)
        self.assertEqual([call.args[0] for call in request.call_args_list], ['GET', 'GET'])

    def test_type_sensitive_oracle_rejects_bool_int_confusion(self):
        from lite_literal_acceptance import literal_equal
        self.assertFalse(literal_equal(False, 0))
        self.assertFalse(literal_equal({'a': [True]}, {'a': [1]}))
        self.assertTrue(literal_equal({'a': [0, False, None]}, {'a': [0, False, None]}))


class ManagedConsumerCliTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux', 'Linux controlling terminal')
    def test_owner_confirmation_on_real_controlling_terminal(self):
        import os
        import pty
        import select
        import windknot_verification as verification
        for answer, expected in (('y', True), ('no', False), ('APPROVE ' + 'a' * 64, False)):
            with self.subTest(expected=expected):
                pid, master = pty.fork()
                if pid == 0:
                    try:
                        result = verification.interactive_confirmation('a' * 64)
                        os._exit(0 if result == expected else 1)
                    except BaseException:
                        os._exit(2)
                try:
                    ready, _, _ = select.select([master], [], [], 5)
                    self.assertTrue(ready, 'approval prompt timed out')
                    self.assertIn(b'Approve this decision?', os.read(master, 4096))
                    os.write(master, (answer + '\n').encode())
                    _, status = os.waitpid(pid, 0)
                    self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                finally:
                    os.close(master)

    def test_local_requirement_uses_exact_bytes_and_rejects_links_or_invalid_data(self):
        import windknot_verification as verification
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'requirement.json'
            path.write_text('{"title":"Synthetic", "body":"Preserve zero."}\n')
            first = verification.local_requirement(path)
            self.assertEqual(first['kind'], 'local')
            self.assertEqual(first['sha256'], lite.sha(path.read_bytes()))
            identity, number = verification.github.issue_identity(first['url'])
            self.assertEqual(verification.github.canonical_issue_url(identity, number), first['url'])
            with patch.object(verification.github, 'build_opener', side_effect=AssertionError('network')):
                with self.assertRaisesRegex(ValueError, 'local_requirement_not_bound'):
                    verification.github.fetch_issue(first['url'])
            path.write_text('{"title": "Synthetic", "body": "Preserve zero."}\n')
            self.assertNotEqual(first['sha256'], verification.local_requirement(path)['sha256'])
            alias = Path(tmp) / 'linked.json'
            alias.symlink_to(path)
            with self.assertRaisesRegex(ValueError, 'linked_configuration'):
                verification.local_requirement(alias)
            path.write_text('{"title":"Synthetic", "body":"", "extra":true}')
            with self.assertRaisesRegex(ValueError, 'invalid_local_requirement'):
                verification.local_requirement(path)

    def test_approval_requires_terminal_and_scope_arguments_are_bounded(self):
        import argparse
        import windknot_verification as verification
        with patch.object(sys, 'stdin', io.StringIO()), patch.object(sys, 'stdout', io.StringIO()):
            with self.assertRaisesRegex(ValueError, 'interactive_owner_terminal_required'):
                verification.interactive_confirmation('a' * 64)
        args = argparse.Namespace(scope_file=None, scope_source='example.py', scope_symbol='f',
            scope_test='tests/test_new.py', requirement='Return two.', test_requirement='Check result.',
            regression_args='[]', regression_baseline='1', regression_expected='2', compatibility='[]')
        scope = verification.proposed_scope(args)
        self.assertEqual(scope['regression'], {'args': [], 'baseline': 1, 'expected': 2})
        args.scope_file = Path('/some/other/scope.json')
        with self.assertRaisesRegex(ValueError, 'conflicting_scope_inputs'):
            verification.proposed_scope(args)

    def test_enrollment_proposal_is_read_only_and_rejects_stale_identity(self):
        import windknot_verification as verification
        from windknot_store import git
        if sys.platform == 'win32':
            from types import SimpleNamespace
            self.enterContext(patch.dict(sys.modules, {'pwd': SimpleNamespace(
                getpwuid=lambda uid: SimpleNamespace(pw_name='synthetic-owner'))}))
            self.enterContext(patch.object(verification.os, 'getuid', return_value=1234, create=True))
            self.enterContext(patch.object(verification.os, 'geteuid', return_value=1234, create=True))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'consumer'
            root.mkdir()
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            git(root, 'config', 'core.autocrlf', 'false')
            (root / 'example.py').write_bytes(b'def f():\n    return 1\n')
            (root / 'scripts').mkdir()
            (root / 'scripts/other.py').write_bytes(b'def f():\n    return 1\n')
            (root / 'tests').mkdir()
            (root / 'tests/test_existing.py').write_text('import unittest\n')
            git(root, 'add', 'example.py', 'scripts/other.py', 'tests/test_existing.py')
            git(root, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
                '-c', 'commit.gpgSign=false', '-c', 'core.hooksPath=/dev/null',
                'commit', '-qm', 'fixture')
            git(root, 'remote', 'add', 'origin', 'https://github.com/example/fixture.git')
            url = 'https://github.com/example/fixture/issues/7'
            tags = {'models': [{'name': lite.MODEL, 'digest': 'a' * 64},
                               {'name': 'ornith-1.5:9b', 'digest': 'b' * 64},
                               {'name': lite.FALLBACK_MODEL, 'digest': 'c' * 64},
                               {'name': 'remote:cloud', 'digest': 'd' * 64, 'remote_host': 'https://x'}]}
            with patch.object(verification.github, 'fetch_issue', return_value={'title': 'T', 'body': 'B'}), \
                    patch.object(lite.Ollama, 'request', return_value=tags):
                result = verification.enrollment_proposal(root, url, 'runtime')
                self.assertEqual(result['authority'], 'none')
                self.assertEqual(result['inventory']['example.py'], lite.sha((root / 'example.py').read_bytes()))
                self.assertEqual([(item['source'], item['symbol']) for item in result['scope_options']],
                                 [('example.py', 'f')])
                self.assertEqual(result['scope_options'][0]['status'], 'requires_owner_scope_and_cases')
                self.assertIsNone(result['verification']['expected_tests'])
                scope = {'source': 'example.py', 'symbol': 'f', 'test': 'tests/test_new.py',
                         'context': [], 'selector': 'literal_unittest', 'requirement': 'Return two.',
                         'test_requirement': 'Check the result.', 'attempts_per_task': 1,
                         'import_root': '.', 'module': 'example',
                         'regression': {'args': [], 'baseline': 1, 'expected': 2}, 'compatibility': []}
                draft = verification.enrollment_proposal(root, url, 'runtime', scope)
                self.assertEqual(draft['proposed_scope']['status'], 'validated_proposal_not_approved')
                self.assertEqual(draft['proposed_scope']['spec'], scope)
                nested = verification.enrollment_proposal(root, url, 'runtime',
                    {**scope, 'source': 'scripts/other.py', 'module': 'other', 'import_root': 'scripts'})
                self.assertEqual(nested['verification']['kind'], 'python311-unittest-nested')
                self.assertEqual(nested['verification']['driver_sha256'],
                                 verification.digest(verification.NESTED_REPOSITORY_DRIVER))
                inventory = {'baseline': nested['baseline'], 'test_ids': ['test_existing.Contract.test_existing']}
                py314 = verification.enrollment_proposal(root, url, 'runtime',
                    {**scope, 'source': 'scripts/other.py', 'module': 'other', 'import_root': 'scripts'},
                    python314_inventory=inventory)
                self.assertEqual(py314['verification']['kind'], 'python314-unittest-nested')
                self.assertEqual(py314['verification']['image'], consumer.PY314_REPOSITORY_IMAGE)
                with self.assertRaisesRegex(ValueError, 'test_exclusions_not_approved'):
                    verification.enrollment_proposal(root, url, 'runtime',
                        {**scope, 'source': 'scripts/other.py', 'module': 'other', 'import_root': 'scripts'},
                        python314_inventory=inventory, allow_linux_windows_skips=True)
                with self.assertRaisesRegex(ValueError, 'test_inventory_not_approved'):
                    verification.enrollment_proposal(root, url, 'runtime',
                        {**scope, 'source': 'scripts/other.py', 'module': 'other', 'import_root': 'scripts'},
                        python314_inventory={**inventory, 'baseline': 'stale'})
                nested_scope = {**scope, 'source': 'scripts/other.py', 'module': 'other',
                                'import_root': 'scripts', 'runtime_dependencies': ['example.py']}
                with_deps = verification.enrollment_proposal(root, url, 'runtime', nested_scope)
                self.assertEqual(with_deps['proposed_scope']['spec']['runtime_dependencies'], ['example.py'])
                with self.assertRaises(ValueError):
                    verification.enrollment_proposal(root, url, 'runtime',
                        {**nested_scope, 'runtime_dependencies': ['../escape.py']})
                with self.assertRaisesRegex(ValueError, 'invalid_scope_policy'):
                    verification.enrollment_proposal(root, url, 'runtime',
                        {**nested_scope, 'runtime_dependencies': ['scripts/other.py']})
                from windknot_store import atomic_json, digest, encode
                private = Path(tmp) / 'private'
                private.mkdir()
                qualification = private / 'review.json'
                atomic_json(qualification, {'digest': 'a' * 64, 'role': 'independent-review',
                                            'seeded_defects': 'pass', 'false_positives': 'pass'})
                docker = private / 'docker'
                scanner = private / 'gitleaks'
                docker.write_bytes(b'synthetic docker')
                scanner.write_bytes(b'synthetic scanner')
                proposal = verification.capability_proposal(draft, private, 2, qualification,
                    docker, scanner, 'Synthetic Owner', 'owner@example.test')
                cloud = verification.capability_proposal(draft, private, 2, None,
                    docker, scanner, 'Synthetic Owner', 'owner@example.test', cloud_review=True)
                self.assertEqual(cloud['capability']['review'], {'kind': 'cloud', 'provider': 'codex',
                    'fresh_context': True, 'disclosure': 'approved_issue_scope_candidate_and_verification'})
                with self.assertRaisesRegex(ValueError, 'conflicting_review_profiles'):
                    verification.capability_proposal(draft, private, 2, qualification,
                        docker, scanner, 'Synthetic Owner', 'owner@example.test', cloud_review=True)
                # Owner model choices: each role resolves to a local digest; the tag is only its address.
                claude = verification.capability_proposal(draft, private, 2, None,
                    docker, scanner, 'Synthetic Owner', 'owner@example.test', cloud_review='claude')
                self.assertEqual(claude['capability']['review']['provider'], 'claude')
                self.assertNotEqual(claude['proposal_id'], cloud['proposal_id'])
                with self.assertRaisesRegex(ValueError, 'independent_reviewer_not_approved'):
                    verification.capability_proposal(draft, private, 2, None, docker, scanner,
                        'Synthetic Owner', 'owner@example.test', cloud_review='gemini')
                self.assertNotIn('engineer_model', proposal['capability'])
                self.assertNotIn('fallback_digest', proposal['capability'])
                chosen_draft = verification.enrollment_proposal(root, url, 'runtime', scope,
                                                                engineer_model='ornith-1.5:9b')
                self.assertEqual((chosen_draft['model'], chosen_draft['model_digest']), ('ornith-1.5:9b', 'b' * 64))
                chosen = verification.capability_proposal(chosen_draft, private, 2, None, docker, scanner,
                    'Synthetic Owner', 'owner@example.test', cloud_review='claude',
                    models={'fallback': lite.FALLBACK_MODEL})
                self.assertEqual({key: chosen['capability'].get(key) for key in
                                  ('engineer_digest', 'engineer_model', 'fallback_digest', 'fallback_model')},
                                 {'engineer_digest': 'b' * 64, 'engineer_model': 'ornith-1.5:9b',
                                  'fallback_digest': 'c' * 64, 'fallback_model': None})
                other_fallback = verification.capability_proposal(draft, private, 2, None, docker, scanner,
                    'Synthetic Owner', 'owner@example.test', cloud_review=True, models={'fallback': 'ornith-1.5:9b'})
                self.assertEqual((other_fallback['capability']['fallback_digest'],
                                  other_fallback['capability']['fallback_model']), ('b' * 64, 'ornith-1.5:9b'))
                reviewer_qualification = private / 'review-c.json'
                atomic_json(reviewer_qualification, {'digest': 'c' * 64, 'role': 'independent-review',
                                                     'seeded_defects': 'pass', 'false_positives': 'pass'})
                separate = verification.capability_proposal(draft, private, 2, reviewer_qualification, docker,
                    scanner, 'Synthetic Owner', 'owner@example.test', models={'reviewer': lite.FALLBACK_MODEL})
                self.assertEqual((separate['capability']['engineer_digest'], separate['capability']['review']['digest'],
                                  separate['capability']['review']['model']), ('a' * 64, 'c' * 64, lite.FALLBACK_MODEL))
                for kwargs, error in (({'models': {'reviewer': lite.FALLBACK_MODEL}}, 'reviewer_not_qualified'),
                                      ({'models': {'fallback': 'remote:cloud'}}, 'local_model_unavailable'),
                                      ({'models': {'fallback': 'absent:1b'}}, 'local_model_unavailable'),
                                      ({'models': {'planner': lite.MODEL}}, 'invalid_model_identity')):
                    with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, error):
                        verification.capability_proposal(draft, private, 2, qualification, docker, scanner,
                                                         'Synthetic Owner', 'owner@example.test', **kwargs)
                with self.assertRaisesRegex(ValueError, 'conflicting_review_profiles'):
                    verification.capability_proposal(draft, private, 2, None, docker, scanner, 'Synthetic Owner',
                        'owner@example.test', cloud_review='claude', models={'reviewer': lite.MODEL})
                self.assertEqual(proposal['authority'], 'none')
                self.assertEqual(proposal['capability_sha256'], digest(encode(proposal['capability']) + b'\n'))
                for name, data in proposal['documents'].items():
                    self.assertEqual(proposal['capability']['registries'][name]['sha256'],
                                     digest(encode(data) + b'\n'))
                self.assertFalse((private / 'state').exists())
                atomic_json(private / 'consumer.json', {})
                atomic_json(private / 'policy.json', {'schema': 1, 'required_checks': ['linux-scripted'],
                    'consumer_sha256': digest((private / 'consumer.json').read_bytes())})
                with patch.object(verification.Store, 'load', return_value=({'source_sha256': 'runtime'}, None)), \
                        contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(ValueError, 'owner_approval_denied'):
                        verification.approve_enrollment(private, 'candidate', draft, proposal,
                            lambda: (draft, proposal), lambda _: False)
                    with self.assertRaisesRegex(ValueError, 'enrollment_proposal_changed'):
                        verification.approve_enrollment(private, 'candidate', draft, proposal,
                            lambda: ({**draft, 'baseline': 'stale'}, proposal), lambda _: True)
                    atomic_json(private / 'consumer.json', [])
                    with self.assertRaisesRegex(ValueError, 'existing_consumer_approval_preserved'):
                        verification.approve_enrollment(private, 'candidate', draft, proposal,
                            lambda: (draft, proposal), lambda _: True)
                # Two separately approved slices of the same issue retain distinct identities.
                import copy
                from windknot_store import lock
                sequence = Path(tmp) / 'sequence'
                sequence.mkdir()
                atomic_json(sequence / 'consumer.json', {})
                atomic_json(sequence / 'policy.json', {'schema': 1, 'required_checks': ['linux-scripted'],
                    'consumer_sha256': digest((sequence / 'consumer.json').read_bytes())})
                first = verification.capability_proposal(draft, sequence, 2, None, docker, scanner,
                    'Synthetic Owner', 'owner@example.test', cloud_review=True, mission_id='a' * 32)
                second_draft = copy.deepcopy(draft)
                second_draft['proposed_scope']['spec']['requirement'] = 'Return three.'
                second_draft['proposed_scope']['spec']['regression']['expected'] = 3
                second_draft['proposed_scope']['sha256'] = digest(consumer.encode(second_draft['proposed_scope']['spec']))
                second = verification.capability_proposal(second_draft, sequence, 2, None, docker, scanner,
                    'Synthetic Owner', 'owner@example.test', cloud_review=True, mission_id='b' * 32)
                with patch.object(verification.Store, 'load', return_value=({'source_sha256': 'runtime'}, None)), \
                        contextlib.redirect_stdout(io.StringIO()):
                    verification.approve_enrollment(sequence, 'candidate', draft, first,
                        lambda: (draft, first), lambda _: True)
                    first_run = verification.IssueRun(sequence, url, 'runtime', 'a' * 32)
                    first_run.directory.mkdir(parents=True)
                    atomic_json(first_run.directory / 'state.json', {'url': url, 'runtime': 'runtime',
                        'status': 'BLOCKED', 'reason': 'interrupted_effect_completion_unknown',
                        'capability_sha256': first['capability_sha256'],
                        'approval_sha256': digest((sequence / 'state/enrollments' /
                            first['proposal_id'] / 'approval.json').read_bytes())})
                    with self.assertRaisesRegex(ValueError, 'active_mission_unresolved'):
                        verification.approve_enrollment(sequence, 'candidate', second_draft, second,
                            lambda: (second_draft, second), lambda _: True)
                    with self.assertRaisesRegex(ValueError, 'mission_not_ready_for_acceptance'):
                        verification.resolve_mission(first_run, 'accepted', lambda _: True)
                    verification.resolve_mission(first_run, 'abandoned', lambda _: True)
                    original_state = (first_run.directory / 'state.json').read_bytes()
                    with lock(sequence / 'state/consumer.lock', 'test_lock'):
                        with self.assertRaisesRegex(Blocked, 'consumer_busy'):
                            verification.approve_enrollment(sequence, 'candidate', second_draft, second,
                                lambda: (second_draft, second), lambda _: True)
                    write = verification.atomic_json
                    def interrupted(path, value):
                        if path == sequence / 'policy.json':
                            raise OSError('interrupted activation')
                        return write(path, value)
                    with patch.object(verification, 'atomic_json', side_effect=interrupted):
                        with self.assertRaises(OSError):
                            verification.approve_enrollment(sequence, 'candidate', second_draft, second,
                                lambda: (second_draft, second), lambda _: True)
                    with self.assertRaisesRegex(ValueError, 'consumer_capability_not_approved'):
                        verification.capability(sequence, 'runtime')
                    verification.approve_enrollment(sequence, 'candidate', second_draft, second,
                        lambda: (second_draft, second), lambda _: True)
                    self.assertEqual((first_run.directory / 'state.json').read_bytes(), original_state)
                    historic = verification.IssueRun(sequence, url, 'runtime', 'a' * 32, historical=True)
                    self.assertEqual(historic.status()['reason'], 'interrupted_effect_completion_unknown')
                    self.assertNotEqual(first_run.key, verification.IssueRun(sequence, url, 'runtime', 'b' * 32).key)
                    approval = sequence / 'state/enrollments' / first['proposal_id'] / 'approval.json'
                    saved = approval.read_bytes()
                    changed = json.loads(saved)
                    changed['capability']['baseline'] = '0' * 40
                    atomic_json(approval, changed)
                    with self.assertRaisesRegex(ValueError, 'historical_approval_changed'):
                        historic.status()
                    approval.write_bytes(saved)
                    changed = json.loads(saved)
                    changed['operator']['name'] = 'tampered'
                    atomic_json(approval, changed)
                    with self.assertRaisesRegex(ValueError, 'mission_approval_changed'):
                        historic.status()
                    approval.write_bytes(saved)
                    atomic_json(private / 'consumer.json', {})
                    atomic_json(private / 'policy.json', [])
                    with self.assertRaisesRegex(ValueError, 'existing_consumer_approval_preserved'):
                        verification.approve_enrollment(private, 'candidate', draft, proposal,
                            lambda: (draft, proposal), lambda _: True)
                    atomic_json(private / 'policy.json', {'schema': 1, 'required_checks': ['linux-scripted'],
                        'consumer_sha256': digest((private / 'consumer.json').read_bytes())})
                    receipt = verification.approve_enrollment(private, 'candidate', draft, proposal,
                        lambda: (draft, proposal), lambda _: True)
                    self.assertEqual(receipt['capability_sha256'], proposal['capability_sha256'])
                    approved, fingerprint = verification.capability(private, 'runtime')
                    self.assertEqual(fingerprint, proposal['capability_sha256'])
                    legacy = verification.IssueRun(private, url, 'runtime', historical=True)
                    legacy.directory.mkdir(parents=True)
                    atomic_json(legacy.directory / 'state.json', {'url': url, 'runtime': 'runtime',
                                'status': 'BLOCKED', 'capability_sha256': fingerprint})
                    legacy_approval = private / 'state/enrollments' / proposal['proposal_id'] / 'approval.json'
                    saved_legacy = legacy_approval.read_bytes()
                    self.assertEqual(legacy.status()['approval_integrity'], 'legacy_receipt_unverified')
                    changed = json.loads(saved_legacy)
                    changed['operator']['name'] = 'tampered'
                    atomic_json(legacy_approval, changed)
                    self.assertEqual(legacy.status()['approval_integrity'], 'legacy_receipt_unverified')
                    changed['capability']['baseline'] = '0' * 40
                    atomic_json(legacy_approval, changed)
                    with self.assertRaisesRegex(ValueError, 'historical_approval_changed'):
                        legacy.status()
                    legacy_approval.write_bytes(saved_legacy)
                    with verification.configuration(private, approved):
                        self.assertEqual(verification.admitted(url, approved)['baseline'], draft['baseline'])
                        with patch.object(verification.github, 'fetch_issue', return_value={'title': 'changed', 'body': 'B'}):
                            with self.assertRaisesRegex(ValueError, 'github_issue_requirements_changed'):
                                verification.admitted(url, approved)
                    with self.assertRaisesRegex(ValueError, 'existing_consumer_approval_preserved'):
                        verification.approve_enrollment(private, 'candidate', draft, proposal,
                            lambda: (draft, proposal), lambda _: True)
                with self.assertRaisesRegex(ValueError, 'commit_author_not_approved'):
                    verification.capability_proposal(draft, private, 2, qualification,
                        docker, scanner, 'Synthetic Owner', 'invalid@example.com')
                with self.assertRaisesRegex(ValueError, 'repository_verifier_unavailable_or_unapproved'):
                    verification.capability_proposal(draft, private, 0, qualification,
                        docker, scanner, 'Synthetic Owner', 'owner@example.test')
                with self.assertRaisesRegex(ValueError, 'proposed_scope_changed'):
                    verification.capability_proposal({**draft, 'proposed_scope': {
                        **draft['proposed_scope'], 'sha256': '0' * 64}}, private, 2, qualification,
                        docker, scanner, 'Synthetic Owner', 'owner@example.test')
                local_path = Path(tmp) / 'local.json'
                atomic_json(local_path, {'title': 'Synthetic', 'body': 'Return two.'})
                local_draft = verification.enrollment_proposal(root, None, 'runtime', scope, local_path)
                local_home = Path(tmp) / 'local-home'
                local_home.mkdir()
                local_proposal = verification.capability_proposal(local_draft, local_home, 2,
                    qualification, docker, scanner, 'Synthetic Owner', 'owner@example.test')
                atomic_json(local_home / 'consumer.json', {})
                atomic_json(local_home / 'policy.json', {'schema': 1, 'required_checks': ['linux-scripted'],
                    'consumer_sha256': digest((local_home / 'consumer.json').read_bytes())})
                with patch.object(verification.Store, 'load', return_value=({'source_sha256': 'runtime'}, None)), \
                        contextlib.redirect_stdout(io.StringIO()):
                    verification.approve_enrollment(local_home, 'candidate', local_draft, local_proposal,
                        lambda: (local_draft, local_proposal), lambda _: True)
                approved, _ = verification.capability(local_home, 'runtime')
                with verification.configuration(local_home, approved):
                    self.assertEqual(verification.admitted(local_draft['issue_url'], approved)['baseline'],
                                     local_draft['baseline'])
                    local_path.write_bytes(local_path.read_bytes() + b' ')
                    with self.assertRaisesRegex(ValueError, 'local_requirement_changed'):
                        verification.admitted(local_draft['issue_url'], approved)
                with self.assertRaisesRegex(ValueError, 'approved_symbol_missing'):
                    verification.enrollment_proposal(root, url, 'runtime', {**scope, 'symbol': 'absent'})
                with self.assertRaises(ValueError):
                    verification.enrollment_proposal(root, url, 'runtime', {**scope, 'test': '../escape.py'})
                with self.assertRaisesRegex(ValueError, 'repository_remote_issue_mismatch'):
                    verification.enrollment_proposal(root, 'https://github.com/other/fixture/issues/7', 'runtime')
                (root / 'untracked').write_text('untracked')
                with self.assertRaisesRegex(ValueError, 'consumer_baseline_dirty'):
                    verification.enrollment_proposal(root, url, 'runtime')

    @unittest.skipUnless(sys.platform == 'linux', 'Linux headless installation')
    def test_private_install_is_inert_and_never_overwrites(self):
        from install_headless import install, QUALIFICATION_MODULES
        from windknot_store import read_json
        import windknot_runtime as runtime
        from hashlib import sha256
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'integrations'))
        try:
            from qualification import TRUSTED_MODULE_SHA256
        finally:
            sys.path.pop(0)
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = install(source, Path(tmp) / 'managed')
            self.assertEqual(home.stat().st_mode & 0o777, 0o700)
            self.assertEqual(read_json(home / 'consumer.json'), {})
            qualification_bundle = home / 'bin' / 'qualification-runtime'
            self.assertEqual({path.name for path in qualification_bundle.iterdir()},
                             set(QUALIFICATION_MODULES))
            for name in QUALIFICATION_MODULES:
                self.assertEqual((qualification_bundle / name).read_bytes(),
                                 (source / 'scripts' / name).read_bytes())
                self.assertEqual(sha256((qualification_bundle / name).read_bytes()).hexdigest(),
                                 TRUSTED_MODULE_SHA256[name])
            runtime.load_policy(home, headless=True)
            self.assertFalse((home / 'stable.json').exists())
            result = subprocess.run([sys.executable, '-B', '-E', '-s',
                                     str(home / 'bin/windknot_runtime.py'), '--help'],
                                    cwd=tmp, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            launcher = home / 'bin/windknot'
            result = subprocess.run([str(launcher), 'status'], cwd=tmp,
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Headless engineering model:', result.stdout)
            command = [sys.executable, '-B', '-E', '-s',
                       str(home / 'bin/windknot_runtime.py'), 'status', '--headless']
            result = subprocess.run(command, cwd=tmp, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Headless engineering model:', result.stdout)
            self.assertNotIn('owner_policy_invalid', result.stdout)
            self.assertNotIn('startup_adapter_missing', result.stdout)
            (home / 'policy.json').write_text('{"schema":1,"required_checks":["linux-scripted"]}')
            result = subprocess.run(command, cwd=tmp, capture_output=True, text=True, timeout=5)
            self.assertIn('owner_policy_invalid', result.stdout)
            with self.assertRaisesRegex(ValueError, 'Fresh unlinked'):
                install(source, home)
            with self.assertRaisesRegex(ValueError, 'outside Git'):
                install(source, source / 'forbidden-install')

    def test_headless_diagnostics_reject_unapproved_or_changed_identity(self):
        import windknot_verification as verification
        value = {'engineer_digest': 'a' * 64, 'review': {'digest': 'a' * 64}}
        tags = {'models': [{'name': lite.MODEL, 'digest': 'b' * 64}]}
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(verification, 'capability', return_value=(value, 'hash')), \
                patch.object(verification, 'check_profile'), \
                patch.object(verification, 'preflight'), \
                patch.object(lite.Ollama, 'request', return_value=tags), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(verification.diagnose(Path(tmp), 'runtime'), 1)
            self.assertIn('model_identity_mismatch', output.getvalue())
            tags['models'][0]['digest'] = 'a' * 64
            self.assertEqual(verification.diagnose(Path(tmp), 'runtime'), 0)
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(lite.Ollama, 'request', side_effect=OSError()), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(verification.diagnose(Path(tmp), 'runtime'), 1)
            self.assertIn('capability: BLOCKED', output.getvalue())
            self.assertIn('Ollama and model identity: BLOCKED', output.getvalue())
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(verification, 'capability', return_value=(value, 'hash')), \
                patch.object(verification, 'check_profile'), \
                patch.object(verification, 'preflight', side_effect=ValueError('offline_image_unavailable_or_changed')), \
                patch.object(lite.Ollama, 'request', return_value=tags), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(verification.diagnose(Path(tmp), 'runtime'), 1)
            self.assertIn('offline_image_unavailable_or_changed', output.getvalue())

    def test_headless_policy_needs_no_opencode_pin_but_cannot_launch_ui(self):
        import windknot_runtime as runtime
        from windknot_store import atomic_json
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            policy = {'schema': 1, 'required_checks': ['linux-scripted'],
                      'consumer_sha256': 'a' * 64}
            atomic_json(home / 'policy.json', policy)
            self.assertEqual(runtime.load_policy(home, headless=True)[0], policy)
            with self.assertRaisesRegex(Blocked, 'owner_policy_invalid'):
                runtime.load_policy(home)
            del policy['consumer_sha256']
            atomic_json(home / 'policy.json', policy)
            with self.assertRaisesRegex(Blocked, 'owner_policy_invalid'):
                runtime.load_policy(home, headless=True)

    def test_candidate_command_routes_to_verified_headless_entry(self):
        import windknot_runtime as runtime
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            source = home / 'snapshot'
            (source / 'scripts').mkdir(parents=True)
            (source / 'scripts/windknot_verification.py').write_text('# synthetic pinned entry')
            (home / 'install.json').write_text(json.dumps({'schema': 1, 'source': str(source)}))
            policy = {'consumer_sha256': 'a' * 64}
            argv = ['windknot', 'run', 'https://github.com/example/fixture/issues/7',
                    '--candidate', 'b' * 40, '--install-root', str(home)]
            with patch.object(sys, 'argv', argv), \
                    patch.object(runtime, 'Runtime') as managed, \
                    patch.object(runtime, 'load_policy', return_value=(policy, 'policy')), \
                    patch.object(runtime.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as execute:
                managed.return_value.select.return_value = (
                    {'source_sha256': 'c' * 64}, source, policy)
                self.assertEqual(runtime.main(), 0)
                managed.return_value.select.assert_called_once_with(
                    'candidate', 'b' * 40, headless=True)
                managed.return_value.open_session.assert_not_called()
                arguments = execute.call_args.args[0]
                self.assertIn('-I', arguments)
                self.assertIn('run', arguments)
                self.assertIn(str(source / 'scripts/windknot_verification.py'), arguments)
                self.assertEqual(execute.call_args.kwargs['timeout'], 3600)

    def test_actual_helper_status_is_read_only(self):
        helper = Path(mcp.__file__).parent / 'windknot_verification.py'
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([sys.executable, '-I', '-B', str(helper), 'run-status',
                                     'https://github.com/example/fixture/issues/7',
                                     '--home', tmp, '--runtime', 'synthetic'],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)['status'], 'pending')
            self.assertEqual(list(Path(tmp).iterdir()), [])
