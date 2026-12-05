"""Startup regression tests and a separate opt-in live OpenCode qualification."""
from pathlib import Path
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
