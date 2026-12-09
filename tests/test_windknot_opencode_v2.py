"""Startup regression tests and a separate opt-in live OpenCode qualification."""
from pathlib import Path
import json
import os
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import windknot_opencode_v2 as adapter
from windknot_runtime import check_ollama, compatible_cli, environment
from windknot_store import BACKEND, CONFIG, Blocked, atomic_json, digest, read_json


class OpenCodeStartupTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)
        self.template = self.workspace / 'template.json'
        self.template.write_bytes((ROOT / CONFIG).read_bytes())
        self.backend = ROOT / BACKEND
        self.identity = {'backend_sha256': digest(self.backend.read_bytes()),
                         'config_sha256': digest(self.template.read_bytes())}
        self.request = {'workspace': str(self.workspace), 'template': str(self.template),
                        'source': str(ROOT), 'backend_path': str(self.backend),
                        'python': sys.executable, 'identity': self.identity}

    def test_retains_local_only_policy_and_resolves_absolute_backend(self):
        config = adapter.profile(self.request)
        server = config['mcp']['servers']['lite']
        self.assertEqual(server['command'][-1], str(self.backend))
        self.assertIn('-E', server['command'])
        self.assertEqual(server['environment']['LITE_CONSUMER_ENABLED'], '0')

    def test_rejects_an_exactly_hashed_but_broader_profile(self):
        config = read_json(self.template)
        config['policies'][0]['effect'] = 'allow'
        atomic_json(self.template, config)
        self.identity['config_sha256'] = digest(self.template.read_bytes())
        with self.assertRaisesRegex(Blocked, 'profile_restrictions_mismatch'):
            adapter.profile(self.request)

    def test_candidate_read_only_profile_is_hash_pinned_and_preserves_template(self):
        original = self.template.read_bytes()
        request = {**self.request, 'channel': 'candidate'}
        config = adapter.session_profile(request, 'candidate_read_only')
        self.assertEqual(self.template.read_bytes(), original)
        self.assertEqual(adapter.verify_read_only_profile(config),
                         '091b7dcf829f56b2e5cd538989760fdd8c9a185a403cad5f8371f3e09933cb46')
        effective = [item for item in config['policies'] if item['action'] == 'tool.use']
        self.assertEqual(effective, adapter.read_only_permission_material()['policies'])
        self.assertEqual(config['agents']['lite']['permissions'],
                         adapter.read_only_permission_material()['agent_permissions'])
        for name in adapter.READ_ONLY_DENIED_TOOL_NAMES:
            self.assertIn({'action': 'tool.use', 'resource': name + ':*', 'effect': 'deny'}, effective)
        self.assertEqual(set(adapter.READ_ONLY_TOOL_NAMES) | set(adapter.READ_ONLY_DENIED_TOOL_NAMES),
                         set(adapter.TOOLS))
        with self.assertRaisesRegex(Blocked, '^opencode_candidate_read_only_profile_unavailable$'):
            adapter.session_profile({**self.request, 'channel': 'stable'}, 'candidate_read_only')
        changed = json.loads(json.dumps(config))
        changed['agents']['lite']['permissions'].append(
            {'action': 'lite_propose', 'resource': '*', 'effect': 'allow'})
        with self.assertRaisesRegex(Blocked, '^opencode_read_only_profile_hash_or_permissions_mismatch$'):
            adapter.verify_read_only_profile(changed)
        summary = {'mode': 'candidate_read_only', 'permissions_sha256': adapter.READ_ONLY_PERMISSION_SHA256,
                   'allowed_tools': list(adapter.READ_ONLY_TOOL_NAMES),
                   'denied_tools': list(adapter.READ_ONLY_DENIED_TOOL_NAMES)}
        self.assertLessEqual(len(json.dumps(summary, separators=(',', ':')).encode()), 512)

    def test_effective_read_only_agent_permissions_are_verified_exactly(self):
        config = adapter.session_profile({**self.request, 'channel': 'candidate'},
                                         'candidate_read_only')
        defaults = [{'action': '*', 'resource': '*', 'effect': 'allow'},
                    {'action': 'read', 'resource': '*.env', 'effect': 'ask'},
                    {'action': 'read', 'resource': '*.env.*', 'effect': 'ask'},
                    {'action': 'read', 'resource': '*.env.example', 'effect': 'allow'}]
        suffix = [{'action': 'browser', 'resource': '*', 'effect': 'deny'},
                  {'action': 'skill', 'resource': 'browser', 'effect': 'deny'}]

        class Server:
            def __init__(self, permissions):
                self.permissions = permissions

            def location_data(self, path):
                if path == '/api/agent':
                    return [{'id': 'lite', 'mode': 'primary', 'hidden': False,
                             'model': {'id': adapter.MODEL, 'providerID': 'ollama'},
                             'permissions': self.permissions}]
                if path == '/api/provider':
                    return [{'id': 'ollama', 'settings': {'baseURL': 'http://127.0.0.1:11434/v1'}}]
                if path == '/api/model/default':
                    return {'providerID': 'ollama', 'modelID': adapter.MODEL}
                raise AssertionError(path)

        effective = defaults + config['agents']['lite']['permissions'] + suffix
        adapter.verify_profile(Server(effective), config, read_only=True)
        broadened = effective + [{'action': 'lite_propose', 'resource': '*', 'effect': 'allow'}]
        with self.assertRaisesRegex(Blocked, '^opencode_effective_lite_agent_mismatch$'):
            adapter.verify_profile(Server(broadened), config, read_only=True)

    def test_candidate_read_only_profile_rejects_non_candidate_mode(self):
        with self.assertRaisesRegex(Blocked, '^opencode_candidate_read_only_profile_unavailable$'):
            adapter.session_profile({**self.request, 'channel': 'development'}, 'candidate_read_only')

    def test_rejects_wrong_backend_challenge_and_catalogue(self):
        challenge = 'a' * 32
        receipt = {'challenge': challenge, 'pid': 42, 'backend': str(self.backend),
                   'backend_sha256': self.identity['backend_sha256'],
                   'server': {'name': 'lite', 'version': '5.1.0'},
                   'tools': sorted(adapter.TOOL_NAMES)}
        proof = self.workspace / '42.json'
        for key, value in (('challenge', 'b' * 32), ('backend_sha256', 'c' * 64), ('tools', ['wrong'])):
            with self.subTest(key=key):
                atomic_json(proof, {**receipt, key: value})
                with self.assertRaisesRegex(Blocked, 'backend_or_catalogue_mismatch'):
                    adapter.verify_catalogue(self.workspace, challenge, self.request)

    def test_server_run_uses_verified_server_argv_job_and_exit_code(self):
        from unittest.mock import Mock, patch

        server = adapter.Server.__new__(adapter.Server)
        server.cli = 'pinned-opencode-cli'
        server.url = 'http://127.0.0.1:43123'
        server.workspace = self.workspace
        server.env = {'PATH': 'private-test-path'}
        server.password = 'not-printed-test-secret'
        server.job = Mock()
        child = Mock(pid=1234)
        child.wait.return_value = 7
        with patch.object(adapter.subprocess, 'Popen', return_value=child) as popen:
            self.assertEqual(server.run(), 7)
        args, kwargs = popen.call_args
        self.assertEqual(args[0], ['pinned-opencode-cli', '--server',
                                   'http://127.0.0.1:43123', str(self.workspace)])
        self.assertEqual(kwargs['cwd'], self.workspace)
        self.assertEqual(kwargs['env']['PATH'], 'private-test-path')
        self.assertEqual(kwargs['env']['OPENCODE_PASSWORD'], 'not-printed-test-secret')
        server.job.assign.assert_called_once_with(1234)
        child.wait.assert_called_once_with()

    def test_server_run_terminates_child_if_job_assignment_fails(self):
        from unittest.mock import Mock, patch

        server = adapter.Server.__new__(adapter.Server)
        server.cli = 'pinned-opencode-cli'
        server.url = 'http://127.0.0.1:43123'
        server.workspace = self.workspace
        server.env = {}
        server.password = 'not-printed-test-secret'
        server.job = Mock()
        server.job.assign.side_effect = Blocked('job_assignment_failed')
        child = Mock(pid=1234)
        with patch.object(adapter.subprocess, 'Popen', return_value=child) as popen:
            with self.assertRaisesRegex(Blocked, '^job_assignment_failed$'):
                server.run()
        popen.assert_called_once()
        child.terminate.assert_called_once_with()
        child.wait.assert_called_once_with(timeout=5)

    def test_retry_ledger_state_file_does_not_collide_with_json_catalogue(self):
        challenge = 'a' * 32
        receipts = self.workspace / 'receipts'
        receipts.mkdir()
        receipt = {'challenge': challenge, 'pid': 42, 'backend': str(self.backend),
                   'backend_sha256': self.identity['backend_sha256'],
                   'server': {'name': 'lite', 'version': '5.1.0'},
                   'tools': sorted(adapter.TOOL_NAMES)}
        atomic_json(receipts / '42.json', receipt)
        (receipts / 'invalid-call-ledger.state').write_text('{"schema":1}', encoding='ascii')
        self.assertEqual(adapter.verify_catalogue(receipts, challenge, self.request),
                         ['lite_' + name for name in sorted(adapter.TOOL_NAMES)])

    def test_budget_includes_actual_history_tools_template_and_generation(self):
        request = {'messages': [{'role': 'system', 'content': 'local policy'},
                                {'role': 'user', 'content': 'query'},
                                {'role': 'tool', 'content': 'retrieved material' * 20}],
                   'tools': [{'type': 'function', 'function': {'name': 'lite_discover',
                                                                'description': 'schema' * 40}}]}
        bound = adapter.prompt_budget(request, 16384)
        self.assertGreater(bound['history_upper_bound'], len('retrieved material' * 20))
        self.assertGreater(bound['schemas_upper_bound'], len('schema' * 40))
        self.assertGreater(bound['template_reserve'], 1536)
        self.assertEqual(bound['generation_reserve'], 1024)
        limit = sum(value for key, value in bound.items() if key != 'context')
        adapter.prompt_budget(request, limit)
        with self.assertRaisesRegex(Blocked, 'planner_context_budget_exceeded'):
            adapter.prompt_budget(request, limit - 1)

    @unittest.skipUnless(os.name == 'nt' and os.environ.get('WINDKNOT_LIVE_OPENCODE') == '1',
                         'enable explicitly with WINDKNOT_LIVE_OPENCODE=1')
    def test_live_opencode_connects_to_its_lite_backend(self):
        check_ollama()
        cli = Path(os.environ['LOCALAPPDATA']) / 'Programs/ai.opencode.desktop/resources/opencode-cli.exe'
        env = environment(self.workspace)
        cli_hash = digest(cli.read_bytes())
        compatible_cli({'opencode_sha256': cli_hash}, self.workspace, env)
        request = {**self.request, 'opencode': str(cli), 'opencode_sha256': cli_hash,
                   'environment': env, 'channel': 'candidate', 'mode': 'doctor'}
        with adapter.open_session(request) as (result, _):
            self.assertTrue(result['mcp_connected'])
            self.assertTrue(result['local_only'])
            self.assertEqual(result['opencode_version'], '2.4.2')
            self.assertEqual(result['tools'], adapter.TOOLS)
