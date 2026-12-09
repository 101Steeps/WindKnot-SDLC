"""Synthetic release lifecycle tests. These do not qualify live OpenCode or Ollama."""
from contextlib import contextmanager, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import windknot_runtime as wk
from windknot_store import BACKEND, CONFIG, Blocked, atomic_json, digest, git, read_json


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / 'source'
        self.home = self.base / 'managed'
        self.root.mkdir()
        self.home.mkdir()
        self.repo('init', '--quiet')
        self.repo('config', 'user.name', 'Synthetic Maintainer')
        self.repo('config', 'user.email', 'maintainer@example.test')
        (self.root / '.gitattributes').write_text('* -text\n', encoding='ascii')
        for path in (BACKEND, CONFIG):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SCRIPTS.parent / CONFIG, self.root / CONFIG)
        self.first = self.commit(b'# synthetic one\r\n')
        self.repo('branch', 'first', self.first)
        self.second = self.commit(b'# synthetic two\n')
        self.runtime = wk.Runtime(self.home, self.root)
        self.policy = {'schema': 1, 'required_checks': ['regression'],
                       'opencode_sha256': 'a' * 64}
        atomic_json(self.home / 'policy.json', self.policy)
        self.observations = []
        self.check_outcome = 'pass'
        self.stale = False
        self.self_review = False
        self.bad_startup = False
        self.interactive = lambda: 0
        self.launch_servers = []

    def repo(self, *args):
        return git(self.root, *args)

    def commit(self, content):
        (self.root / BACKEND).write_bytes(content)
        self.repo('add', '.')
        self.repo('commit', '--quiet', '-m', 'Synthetic release')
        return self.repo('rev-parse', 'HEAD').decode('ascii').strip()

    def receipt(self, request):
        checks = {name: {'outcome': self.check_outcome, 'evidence_sha256': 'b' * 64}
                  for name in request['required_checks']}
        checks['independent_review'].update(
            reviewer='Synthetic author' if self.self_review else 'Synthetic reviewer',
            implementer='Synthetic author')
        return {'schema': 1, 'identity': {} if self.stale else request['identity'],
                'policy_sha256': request['policy_sha256'], 'checks': checks}

    @contextmanager
    def startup(self, request):
        identity = request['identity']
        actual_bytes = Path(request['backend_path']).read_bytes()
        self.assertEqual(digest(actual_bytes), identity['backend_sha256'])
        observation = wk.expected_startup(identity, Path(request['source']),
                                          request.get('profile_mode', 'production'))
        if self.bad_startup:
            observation['tools'] = []
        self.observations.append((request['mode'], request['channel'], identity['commit'],
                                  Path(request['workspace'])))
        workspace = Path(request['workspace'])
        temp = workspace / 'tmp'
        receipts = workspace / 'mcp-retry-test'
        temp.mkdir(exist_ok=True)
        receipts.mkdir(exist_ok=True)
        challenge = 'a' * 32
        atomic_json(receipts / 'invalid-call-ledger.state', {
            'schema': 1, 'challenge_sha256': digest(bytes.fromhex(challenge)),
            'failed_total': 0, 'uncertain': False, 'uncertain_reason': None,
            'terminal_reason': None, 'entries': [], 'pending': [], 'completed': [],
        })

        class SyntheticServer:
            env = {'LITE_STARTUP_CHALLENGE': challenge,
                   'LITE_STARTUP_RECEIPTS': str(receipts),
                   'TEMP': str(temp), 'TMP': str(temp)}

            def run(inner_self):
                return self.interactive()

        server = SyntheticServer()
        self.launch_servers.append(server)
        try:
            yield observation, server.run
        finally:
            shutil.rmtree(receipts)
            shutil.rmtree(temp)

    @contextmanager
    def synthetic_integrations(self):
        with (patch.object(wk, 'load_integration',
                           side_effect=lambda home, policy, name:
                           self.startup if name == 'startup' else self.receipt),
              patch.object(wk, 'compatible_cli', return_value=Path('synthetic-opencode')),
              patch.object(wk, 'check_ollama'),
              redirect_stdout(StringIO()) as output):
            yield output

    def selected(self):
        approval = self.runtime.store.selected()['selected']
        return approval['identity']['commit'] if approval else None

    def test_develop_qualify_promote_launch_and_rollback(self):
        with self.synthetic_integrations() as output:
            self.runtime.qualify(self.first, promote=True)
            self.runtime.qualify(self.second, promote=False)
            self.runtime.status()
            self.assertIn(self.second + ' qualified | owner promotion pending', output.getvalue())
            self.assertEqual(self.selected(), self.first)

            self.runtime.launch('development', self.second)
            self.runtime.launch('candidate', self.second)
            self.assertEqual(self.selected(), self.first)

            def promote_with_old_session_running():
                self.runtime.qualify(self.second, promote=True)
                self.assertEqual(self.selected(), self.second)
                self.runtime.status()
                self.assertIn('Running stable: ' + self.first, output.getvalue())
                with self.assertRaisesRegex(Blocked, 'channel_session_already_running'):
                    self.runtime.launch('stable', None)
                return 0

            self.interactive = promote_with_old_session_running
            self.runtime.launch('stable', None)
            self.interactive = lambda: 0
            self.runtime.launch('stable', None)
            self.runtime.rollback()
            self.assertEqual(self.selected(), self.first)
            self.runtime.launch('stable', None)
            self.runtime.status()
            self.assertIn('Running: none', output.getvalue().split('Selected stable:')[-1])
        launches = [(channel, commit) for mode, channel, commit, _ in self.observations
                    if mode == 'launch']
        self.assertEqual(launches, [('development', self.second), ('candidate', self.second),
                                    ('stable', self.first), ('stable', self.second),
                                    ('stable', self.first)])
        launch_paths = [path for mode, _, _, path in self.observations if mode == 'launch']
        self.assertEqual(len(set(launch_paths)), 4)
        self.assertEqual(launch_paths[2], launch_paths[4])
        backend = self.home / 'releases' / 'stable' / self.first / 'source' / BACKEND
        self.assertEqual(backend.read_bytes(), b'# synthetic one\r\n')

    def test_candidate_read_only_doctor_records_bounded_private_permission_evidence(self):
        with self.synthetic_integrations() as output:
            self.runtime.doctor('candidate', self.second, 'candidate_read_only')
        self.assertIn('read-only candidate profile verified ' + wk.READ_ONLY_PROFILE_SHA256[:12],
                      output.getvalue())
        paths = [path for path in (self.home / 'events').glob('*.json')
                 if read_json(path).get('event') == 'candidate_read_only_profile_verified']
        self.assertEqual(len(paths), 1)
        record = read_json(paths[0])
        self.assertEqual(record['runtime_sha256'],
                         self.runtime.store.load('candidate', self.second)[0]['source_sha256'])
        self.assertEqual(record['permissions_sha256'], wk.READ_ONLY_PROFILE_SHA256)
        self.assertEqual(record['allowed_tools'], list(wk.READ_ONLY_TOOLS))
        self.assertEqual(record['denied_tools'], list(wk.READ_ONLY_DENIED_TOOLS))
        self.assertLessEqual(paths[0].stat().st_size, 1024)
        self.assertEqual(set(record), {'time', 'event', 'commit', 'runtime_sha256', 'permissions_sha256',
                                      'allowed_tools', 'denied_tools'})

    def test_read_only_profile_is_candidate_only(self):
        with self.assertRaisesRegex(Blocked, '^opencode_candidate_read_only_profile_unavailable$'):
            self.runtime.probe('development', {'commit': self.second}, self.root,
                               self.policy, 'candidate_read_only')

    def test_stale_session_marker_is_reported_preserved_and_blocks_relaunch(self):
        marker = self.runtime.running_path('candidate')
        marker.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(marker, {'commit': self.first})
        original = marker.read_bytes()

        output = StringIO()
        with redirect_stdout(output):
            self.runtime.status()
        self.assertIn('Stale candidate session marker: ' + self.first, output.getvalue())
        self.assertNotIn('Running candidate:', output.getvalue())

        with patch.object(self.runtime, 'select') as select:
            with self.assertRaisesRegex(Blocked, '^stale_session_requires_reconciliation$'):
                self.runtime.launch('candidate', self.second)
        select.assert_not_called()
        self.assertEqual(marker.read_bytes(), original)

        marker.unlink()
        target = marker.parent / 'private-target'
        target.write_bytes(b'{"commit":"' + self.first.encode('ascii') + b'"}')
        marker.symlink_to(target)
        with redirect_stdout(StringIO()):
            self.runtime.status()
        with patch.object(self.runtime, 'select') as select:
            with self.assertRaisesRegex(Blocked, '^stale_session_requires_reconciliation$'):
                self.runtime.launch('candidate', self.second)
        select.assert_not_called()
        self.assertTrue(marker.is_symlink())
        self.assertEqual(target.read_bytes(), b'{"commit":"' + self.first.encode('ascii') + b'"}')
        with self.runtime.session_lock('candidate'):
            pass

    def test_malformed_stale_session_marker_is_safe_and_preserved(self):
        marker = self.runtime.running_path('development')
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_bytes(b'{"commit":"not-a-commit","private":"do-not-report"}')
        original = marker.read_bytes()

        output = StringIO()
        with redirect_stdout(output):
            self.runtime.status()
        self.assertIn('Stale development session marker: unknown | reconciliation required',
                      output.getvalue())
        self.assertNotIn('not-a-commit', output.getvalue())
        self.assertNotIn('do-not-report', output.getvalue())

        with patch.object(self.runtime, 'select') as select:
            with self.assertRaisesRegex(Blocked, '^stale_session_requires_reconciliation$'):
                self.runtime.launch('development', self.second)
        select.assert_not_called()
        self.assertEqual(marker.read_bytes(), original)

    def test_stale_marker_filesystem_errors_are_fixed_and_fail_closed(self):
        marker = self.runtime.running_path('candidate')
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_bytes(b'{"commit":"' + self.first.encode('ascii') + b'"}')
        with patch.object(Path, 'lstat', autospec=True, side_effect=PermissionError):
            status = self.runtime.stale_session_marker('candidate')
            self.assertEqual(status, {'state': 'stale',
                                      'reason': 'stale_session_requires_reconciliation'})
            with patch.object(self.runtime, 'select') as select:
                with self.assertRaisesRegex(Blocked, '^stale_session_requires_reconciliation$'):
                    self.runtime.launch('candidate', self.second)
            select.assert_not_called()
        self.assertEqual(marker.read_bytes(), b'{"commit":"' + self.first.encode('ascii') + b'"}')

    def test_oversized_stale_marker_is_not_read_or_reported(self):
        marker = self.runtime.running_path('candidate')
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_bytes(b'x' * 4097)
        with patch.object(Path, 'open', autospec=True) as open_marker:
            status = self.runtime.stale_session_marker('candidate')
            open_marker.assert_not_called()
        self.assertEqual(status, {'state': 'stale',
                                  'reason': 'stale_session_requires_reconciliation'})
        with patch.object(self.runtime, 'select') as select:
            with self.assertRaisesRegex(Blocked, '^stale_session_requires_reconciliation$'):
                self.runtime.launch('candidate', self.second)
        select.assert_not_called()
        self.assertEqual(marker.stat().st_size, 4097)

    def test_running_marker_is_active_only_while_channel_lock_is_held(self):
        marker = self.runtime.running_path('candidate')
        marker.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(marker, {'commit': self.first})
        command = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
                   "from windknot_store import lock; "
                   "with_lock = lock(Path(sys.argv[2]), 'busy'); with_lock.__enter__(); "
                   "print('locked', flush=True); sys.stdin.readline()")
        with subprocess.Popen([sys.executable, '-B', '-c', command, str(SCRIPTS),
                               str(self.home / 'sessions/candidate.lock')],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            try:
                self.assertEqual(child.stdout.readline().strip(), b'locked')
                active = StringIO()
                with redirect_stdout(active):
                    self.runtime.status()
                self.assertIn('Running candidate: ' + self.first + ' | MCP verified',
                              active.getvalue())
            finally:
                child.kill()
                child.wait(timeout=10)
        stale = StringIO()
        with redirect_stdout(stale):
            self.runtime.status()
        self.assertIn('Stale candidate session marker: ' + self.first, stale.getvalue())
        self.assertTrue(marker.exists())

    def test_dirty_candidate_and_missing_integrations_fail_closed(self):
        with self.assertRaisesRegex(Blocked, 'qualification_adapter_missing'):
            self.runtime.qualify(self.second, promote=True)
        (self.root / 'untracked.txt').write_text('synthetic dirty state')
        with self.synthetic_integrations() as output:
            with self.assertRaisesRegex(Blocked, 'candidate_worktree_dirty'):
                self.runtime.qualify(self.second, promote=True)
            self.runtime.status()
            self.assertIn(self.second + ' uncommitted', output.getvalue())
        self.assertIsNone(self.selected())
        self.assertTrue((self.root / 'untracked.txt').exists())

    def test_stale_failed_self_approved_and_incompatible_candidates_stay_inactive(self):
        with self.synthetic_integrations():
            self.runtime.qualify(self.first, promote=True)
            for flag, value, blocker in (
                ('stale', True, 'evidence_missing_or_stale'),
                ('check_outcome', 'fail', 'qualification_gate_failed'),
                ('self_review', True, 'independent_review_required'),
                ('bad_startup', True, 'effective_session_mismatch'),
            ):
                with self.subTest(flag=flag), patch.object(self, flag, value):
                    with self.assertRaisesRegex(Blocked, blocker):
                        self.runtime.qualify(self.second, promote=True)
                    self.assertEqual(self.selected(), self.first)
            self.repo('reset', '--soft', self.first)
            with self.assertRaisesRegex(Blocked, 'candidate_no_longer_a_local_tip'):
                self.runtime.qualify(self.second, promote=True)

    def test_interrupted_pointer_write_keeps_old_runtime_and_allows_retry(self):
        def interrupt(source, destination):
            if destination == self.runtime.store.pointer:
                raise OSError('synthetic failure before atomic replace')
            return replace(source, destination)

        replace = os.replace
        with self.synthetic_integrations():
            self.runtime.qualify(self.first, promote=True)
            with patch('windknot_store.os.replace', side_effect=interrupt):
                with self.assertRaises(OSError):
                    self.runtime.qualify(self.second, promote=True)
            self.assertEqual(self.selected(), self.first)
            self.runtime.qualify(self.second, promote=True)
            self.assertEqual(self.selected(), self.second)

    def test_child_process_exit_releases_lock_without_removing_lockfile(self):
        command = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
                   "from windknot_store import lock; "
                   "with_lock = lock(Path(sys.argv[2]), 'busy'); with_lock.__enter__(); "
                   "print('locked', flush=True); sys.stdin.readline()")
        path = self.home / 'state.lock'
        with subprocess.Popen([sys.executable, '-B', '-c', command, str(SCRIPTS), str(path)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            try:
                self.assertEqual(child.stdout.readline().strip(), b'locked')
                with self.assertRaisesRegex(Blocked, 'state_busy'):
                    with self.runtime.state_lock():
                        self.fail('The child owns this lock')
            finally:
                child.kill()
                child.wait(timeout=10)
        with self.runtime.state_lock():
            self.assertTrue(path.exists())

    def test_modified_runtime_and_changed_owner_policy_block_launch(self):
        with self.synthetic_integrations():
            self.runtime.qualify(self.first, promote=True)
            self.runtime.qualify(self.second, promote=True)
            backend = self.home / 'releases' / 'stable' / self.second / 'source' / BACKEND
            backend.write_text('# synthetic unexpected mutation')
            with self.assertRaisesRegex(Blocked, 'snapshot_bytes_changed'):
                self.runtime.launch('stable', None)
            self.runtime.rollback()
            self.assertEqual(self.selected(), self.first)
            atomic_json(self.home / 'policy.json', {**self.policy, 'required_checks': ['different']})
            with self.assertRaisesRegex(Blocked, 'approved_release_policy_changed'):
                self.runtime.launch('stable', None)

    def test_launch_retains_retry_summary_before_session_receipts_are_removed(self):
        with self.synthetic_integrations():
            self.runtime.qualify(self.first, promote=True)
            self.runtime.launch('stable', None)
        records = [read_json(path) for path in (self.home / 'events').glob('*.json')
                   if read_json(path).get('event') == 'invalid_call_retry_summary']
        self.assertEqual(len(records), 1)
        summary = records[0]['summary']
        self.assertEqual(summary['failed_total'], 0)
        self.assertFalse(summary['uncertain'])
        self.assertEqual(summary['pending_count'], 0)
        workspace = self.home / 'workspaces' / 'stable' / self.first
        self.assertFalse((workspace / 'mcp-retry-test').exists())
        self.assertFalse((workspace / 'tmp').exists())
        self.assertEqual(summary['launch_id'], digest(bytes.fromhex('a' * 32)))

    def test_clean_session_prints_and_persists_hash_bound_incomplete_report(self):
        import json

        with self.synthetic_integrations() as output:
            self.runtime.qualify(self.first, promote=True)
            self.runtime.launch('stable', None)
        events = [read_json(path) for path in (self.home / 'events').glob('*.json')]
        record = next(item for item in events if item.get('event') == 'managed_session_outcome')
        report = record['report']
        self.assertEqual(report['state'], 'INCOMPLETE')
        self.assertEqual(report['message'],
                         'INCOMPLETE: task completion unverified; termination unknown')
        self.assertEqual(report['termination_reason'], 'unknown')
        self.assertEqual(report['activity'], 'unknown')
        self.assertEqual(report['retrieval'], 'unknown')
        self.assertEqual(report['task_completion'], 'unverified')
        self.assertEqual(report['review'], 'pending')
        self.assertEqual(report['integration'], 'not_applied')
        self.assertEqual(report['process_exit_code'], 0)
        self.assertEqual(record['report_sha256'], digest(wk.encode(report)))
        lines = [line for line in output.getvalue().splitlines() if line.startswith('{')]
        printed = next(json.loads(line) for line in lines
                       if 'managed_session_outcome' in line)
        self.assertEqual(printed['managed_session_outcome'], report)
        self.assertEqual(printed['report_sha256'], record['report_sha256'])
        self.assertNotIn('accepted', report)
        self.assertNotIn('candidate_ready_for_review', report.values())

    def test_session_failure_prints_and_persists_fixed_blocked_report(self):
        import json

        with self.synthetic_integrations() as output:
            self.runtime.qualify(self.first, promote=True)
            self.interactive = lambda: 7
            with self.assertRaisesRegex(Blocked, '^managed_opencode_session_failed$'):
                self.runtime.launch('stable', None)
            def fail_with_private_detail():
                raise RuntimeError('private provider output must not be copied')

            self.interactive = fail_with_private_detail
            with self.assertRaisesRegex(Blocked, '^managed_opencode_session_failed$'):
                self.runtime.launch('stable', None)
            def interrupt_with_private_detail():
                raise KeyboardInterrupt('sensitive Ctrl-C detail')

            self.interactive = interrupt_with_private_detail
            with self.assertRaisesRegex(Blocked, '^managed_opencode_session_interrupted$'):
                self.runtime.launch('stable', None)
        records = [read_json(path) for path in (self.home / 'events').glob('*.json')
                   if read_json(path).get('event') == 'managed_session_outcome']
        self.assertEqual(len(records), 3)
        self.assertEqual({item['report']['process_exit_code'] for item in records}, {7, None})
        self.assertTrue(all(item['report']['state'] == 'BLOCKED'
                            and item['report']['termination_reason'] == 'unknown'
                            for item in records))
        self.assertCountEqual([item['report']['reason'] for item in records], [
            'managed_opencode_session_failed', 'managed_opencode_session_failed',
            'managed_opencode_session_interrupted'])
        printed = [json.loads(line) for line in output.getvalue().splitlines()
                   if 'managed_session_outcome' in line]
        self.assertEqual({item['report_sha256'] for item in printed},
                         {item['report_sha256'] for item in records})
        self.assertNotIn('private provider output', output.getvalue())
        self.assertNotIn('sensitive Ctrl-C detail', output.getvalue())
        reports = [item['report'] for item in records]
        self.assertCountEqual([(item['failure_stage'], item['failure_category']) for item in reports], [
            ('client_exit', 'nonzero_exit'), ('client_run', 'runtime_error'),
            ('client_run', 'interrupted')])
        self.assertNotIn('private provider output', repr(records))
        self.assertNotIn('sensitive Ctrl-C detail', repr(records))

    def test_cleanup_failure_is_classified_in_existing_blocked_event(self):
        from contextlib import contextmanager
        original_startup = self.startup

        @contextmanager
        def fail_cleanup(request):
            try:
                with original_startup(request) as session:
                    yield session
            finally:
                raise Blocked('managed_session_cleanup_failed')

        self.interactive = lambda: 7
        with self.synthetic_integrations():
            self.runtime.qualify(self.first, promote=True)
            with patch.object(self, 'startup', fail_cleanup):
                with self.assertRaisesRegex(Blocked, '^managed_session_cleanup_failed$'):
                    self.runtime.launch('stable', None)
        outcome = next(read_json(path)['report']
                       for path in (self.home / 'events').glob('*.json')
                       if read_json(path).get('event') == 'managed_session_outcome')
        self.assertEqual(outcome['failure_stage'], 'client_exit')
        self.assertEqual(outcome['failure_category'], 'nonzero_exit')
        records = [read_json(path) for path in (self.home / 'events').glob('*.json')
                   if read_json(path).get('event') == 'startup_or_session_blocked']
        record = records[-1]
        self.assertEqual(record['reason'], 'managed_session_cleanup_failed')
        self.assertEqual(record['failure_stage'], 'session_cleanup')
        self.assertEqual(record['failure_category'], 'blocked')

    def test_unrecognized_exception_diagnostic_is_fixed_and_bounded(self):
        report = wk.Runtime.session_outcome_report(
            self.first, None, 'managed_opencode_session_failed',
            {'failed_total': 0, 'uncertain': False, 'terminal_reason': None},
            'client_run', 'unrecognized-sensitive-class')
        self.assertIsNone(report['failure_category'])
        self.assertEqual(report['failure_stage'], 'client_run')
        self.assertNotIn('unrecognized-sensitive-class', repr(report))
        self.assertEqual(wk.exception_category(RuntimeError('private')), 'runtime_error')
        self.assertEqual(wk.exception_category(Exception('private')), 'other')

    def test_retry_terminal_or_uncertain_state_blocks_session_outcome(self):
        scenarios = (
            ('terminal', {'failed_total': 2,
                          'entries': [{'signature': 'a' * 64,
                                      'reason': 'invalid_tool_arguments', 'occurrences': 2}],
                          'terminal_reason': 'repeated_invalid_call_invalid_tool_arguments'},
             'repeated_invalid_call_invalid_tool_arguments'),
            ('uncertain', {'uncertain': True, 'uncertain_reason': 'tool_execution_interrupted',
                           'terminal_reason': 'tool_outcome_unknown'}, 'tool_outcome_unknown'),
        )
        for name, changes, reason in scenarios:
            with self.subTest(name=name), self.synthetic_integrations() as output:
                self.runtime.qualify(self.first, promote=True)

                def interrupted_or_terminal():
                    server = self.launch_servers[-1]
                    path = Path(server.env['LITE_STARTUP_RECEIPTS']) / 'invalid-call-ledger.state'
                    ledger = read_json(path)
                    ledger.update(changes)
                    atomic_json(path, ledger)
                    return 0

                self.interactive = interrupted_or_terminal
                with self.assertRaisesRegex(Blocked, '^' + reason + '$'):
                    self.runtime.launch('stable', None)
                record = next(read_json(path) for path in (self.home / 'events').glob('*.json')
                              if read_json(path).get('event') == 'managed_session_outcome'
                              and read_json(path)['report']['reason'] == reason)
                self.assertEqual(record['report']['state'], 'BLOCKED')
                self.assertEqual(record['report']['reason'], reason)
                self.assertEqual(record['report']['termination_reason'], 'unknown')
                self.assertIn('managed_session_outcome', output.getvalue())

    def test_six_step_count_is_never_used_as_termination_reason(self):
        report = wk.Runtime.session_outcome_report(
            self.first, 0, None, {'failed_total': 0, 'uncertain': False,
                                  'terminal_reason': None, 'step_count': 6})
        self.assertEqual(report['state'], 'INCOMPLETE')
        self.assertEqual(report['termination_reason'], 'unknown')
        self.assertEqual(report['reason'], 'task_completion_unverified')

    def test_outcome_event_failure_does_not_print_incomplete_success(self):
        with self.synthetic_integrations() as output:
            self.runtime.qualify(self.first, promote=True)
            event_required = self.runtime.event_required

            def fail_outcome_event(event, **fields):
                if event == 'managed_session_outcome':
                    raise Blocked('runtime_event_log_unavailable')
                return event_required(event, **fields)

            with patch.object(self.runtime, 'event_required', side_effect=fail_outcome_event):
                with self.assertRaisesRegex(Blocked, '^managed_session_outcome_persistence_failed$'):
                    self.runtime.launch('stable', None)
                self.interactive = lambda: 7
                with self.assertRaisesRegex(Blocked, '^managed_opencode_session_failed$') as raised:
                    self.runtime.launch('stable', None)
        self.assertIsInstance(raised.exception.__cause__, Blocked)
        self.assertEqual(str(raised.exception.__cause__), 'runtime_event_log_unavailable')
        self.assertNotIn('INCOMPLETE: task completion unverified', output.getvalue())
        self.assertFalse(any(read_json(path).get('event') == 'managed_session_outcome'
                             for path in (self.home / 'events').glob('*.json')))
        blocked = [read_json(path) for path in (self.home / 'events').glob('*.json')
                   if read_json(path).get('event') == 'startup_or_session_blocked']
        outcome_failure = next(item for item in blocked
                               if item['reason'] == 'managed_session_outcome_persistence_failed')
        self.assertEqual(outcome_failure['failure_stage'], 'outcome_persistence')
        self.assertEqual(outcome_failure['failure_category'], 'blocked')

    def test_completed_mutation_is_audited_without_marking_session_uncertain(self):
        def completed_mutation():
            server = self.launch_servers[-1]
            receipt = Path(server.env['LITE_STARTUP_RECEIPTS']) / 'invalid-call-ledger.state'
            ledger = read_json(receipt)
            ledger['completed'] = ['c' * 64]
            atomic_json(receipt, ledger)
            return 0

        self.interactive = completed_mutation
        with self.synthetic_integrations():
            self.runtime.qualify(self.first, promote=True)
            self.runtime.launch('stable', None)
        records = [read_json(path) for path in (self.home / 'events').glob('*.json')
                   if read_json(path).get('event') == 'invalid_call_retry_summary']
        summary = records[-1]['summary']
        self.assertFalse(summary['uncertain'])
        self.assertEqual(summary['completed_count'], 1)

    def test_launch_fails_closed_on_retry_summary_write_failure_and_preserves_session_error(self):
        with self.synthetic_integrations() as output:
            self.runtime.qualify(self.first, promote=True)
            with patch.object(self.runtime, 'event_required',
                              side_effect=Blocked('runtime_event_log_unavailable')):
                with self.assertRaisesRegex(Blocked, '^retry_summary_persistence_failed$'):
                    self.runtime.launch('stable', None)
        self.assertNotIn('INCOMPLETE: task completion unverified', output.getvalue())
        self.assertFalse(any(read_json(path).get('event') == 'managed_session_outcome'
                             for path in (self.home / 'events').glob('*.json')))
        blocked = [read_json(path) for path in (self.home / 'events').glob('*.json')
                   if read_json(path).get('event') == 'startup_or_session_blocked']
        summary_failure = next(item for item in blocked
                               if item['reason'] == 'retry_summary_persistence_failed')
        self.assertEqual(summary_failure['failure_stage'], 'retry_summary_persistence')
        self.assertEqual(summary_failure['failure_category'], 'blocked')

        with self.synthetic_integrations():
            self.runtime.qualify(self.first, promote=True)
            self.interactive = lambda: 1
            with patch.object(self.runtime, 'event_required',
                              side_effect=Blocked('runtime_event_log_unavailable')):
                with self.assertRaisesRegex(Blocked, '^managed_opencode_session_failed$') as raised:
                    self.runtime.launch('stable', None)
        self.assertIsInstance(raised.exception.__cause__, Blocked)

    def test_adapter_must_be_separately_installed_and_hash_pinned(self):
        adapter = self.home / 'integrations' / 'startup.py'
        adapter.parent.mkdir()
        adapter.write_text('def open_session(request):\n    raise AssertionError\n', encoding='ascii')
        with self.assertRaisesRegex(Blocked, 'startup_adapter_missing_or_unapproved'):
            wk.load_integration(self.home, self.policy, 'startup')
        approved = {**self.policy, 'startup_sha256': digest(adapter.read_bytes())}
        self.assertTrue(callable(wk.load_integration(self.home, approved, 'startup')))
        adapter.write_text('raise AssertionError("unexpected execution")', encoding='ascii')
        with self.assertRaisesRegex(Blocked, 'startup_adapter_missing_or_unapproved'):
            wk.load_integration(self.home, approved, 'startup')

    @unittest.skipUnless(os.name == 'nt', 'Windows installer')
    def test_install_and_run_from_unrelated_powershell_directory(self):
        launcher = shutil.which('py.exe')
        if not launcher or subprocess.run([launcher, '-3.14', '--version'], capture_output=True,
                                          timeout=10).returncode:
            self.skipTest('Python 3.14 is not registered with the Windows launcher')
        environment = {**os.environ, 'WK_TEST_INSTALLER': str(SCRIPTS / 'Install-WindKnot.ps1'),
                       'WK_TEST_REPO': str(self.root),
                       'WK_TEST_INSTALL': str(self.base / 'installer smoke'),
                       'WK_TEST_CWD': str(self.base)}
        from install_headless import QUALIFICATION_MODULES
        script = """
            $ErrorActionPreference = 'Stop'
            & $env:WK_TEST_INSTALLER -Source $env:WK_TEST_REPO -InstallRoot $env:WK_TEST_INSTALL -NoUserPath
            Set-Location -LiteralPath $env:WK_TEST_CWD
            windknot status
            if ($LASTEXITCODE -ne 0) { exit 2 }
            windknot doctor
            if ($LASTEXITCODE -ne 1) { exit 3 }
            exit 0
        """
        result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive',
                                 '-ExecutionPolicy', 'RemoteSigned', '-Command', script],
                                env=environment, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0)
        windows_bundle = Path(environment['WK_TEST_INSTALL']) / 'bin' / 'qualification-runtime'
        self.assertEqual({path.name for path in windows_bundle.iterdir()},
                         set(QUALIFICATION_MODULES))
        for name in QUALIFICATION_MODULES:
            self.assertEqual((windows_bundle / name).read_bytes(), (SCRIPTS / name).read_bytes())
        self.assertIn((self.second + ' committed | verification pending').encode('ascii'),
                      result.stdout)
        self.assertIn(b'no_promoted_runtime_use_test_and_update', result.stderr)

        default_install = self.base / 'default source smoke'
        result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive',
                                 '-ExecutionPolicy', 'RemoteSigned', '-File',
                                 environment['WK_TEST_INSTALLER'], '-InstallRoot', str(default_install),
                                 '-NoUserPath'],
                                cwd=self.base, env=environment, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(Path(read_json(default_install / 'install.json')['source']), SCRIPTS.parent)


if __name__ == '__main__':
    unittest.main()
