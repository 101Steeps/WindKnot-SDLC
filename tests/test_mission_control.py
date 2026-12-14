"""Mission Control read projections and loopback server. Synthetic state only."""
from contextlib import redirect_stdout
import http.client
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import windknot_projection as projection_module
from windknot_projection import Projection
from windknot_mission_control import MissionControl

ISSUE = 'a' * 64
BLOCKED = 'b' * 64
CAPABILITY = 'c' * 64
ENGINEER = 'e' * 64
MISSION = 'f' * 32


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding='utf-8')


def synthetic_home(root):
    home = Path(root) / 'install'
    write(home / 'install.json', {'schema': 1, 'source': str(home / 'private-source')})
    write(home / 'consumer.json', {'engineer_digest': ENGINEER, 'review': {'kind': 'cloud', 'provider': 'codex'}})
    write(home / 'policy.json', {'schema': 1, 'required_checks': ['linux-scripted'], 'consumer_sha256': 'd' * 64})
    write(home / 'state/enrollments' / ('1' * 64) / 'approval.json', {
        'capability_sha256': CAPABILITY, 'time': '2026-12-06T13:42:33+00:00',
        'capability': {'mission_id': MISSION, 'engineer_digest': ENGINEER, 'review': {'kind': 'cloud', 'provider': 'codex'},
                       'verification': {'source': 'pkg/mod.py', 'module': 'mod', 'expected_tests': 12}}})
    write(home / 'state/enrollments' / ('1' * 64) / 'proposal.json', {'issue_url': 'https://github.com/o/r/issues/7'})
    ready = home / 'state/issues' / ISSUE
    write(ready / 'state.json', {
        'url': 'https://github.com/o/r/issues/7', 'status': 'READY_FOR_INTEGRATION', 'stage': 'integration_qualified',
        'capability_sha256': CAPABILITY, 'proposal': 'local-1', 'engineering_calls': 1, 'review_calls': 1,
        'review': {'verdict': 'accept'}, 'branch': 'windknot/issue-a', 'commit': '9' * 40,
        'worktree': str(home / 'worktrees' / 'secret')})
    lite = home / 'state/missions' / MISSION / 'lite' / 'local-1-impl'
    write(lite / 'results.json', {'status': 'static_candidate', 'execution': 'executable_pass', 'calls': [{
        'stage': 'implementation', 'model': 'gemma4:12b-it-qat', 'status': 'static_candidate', 'elapsed_ms': 1200,
        'started_at_utc': '2026-12-06T13:40:00+00:00', 'usage': {'prompt_eval_count': 700, 'eval_count': 300}}]})
    write(lite / 'candidate.patch', '--- a/pkg/mod.py\n+++ b/pkg/mod.py\n@@ -1 +1 @@\n-old\n+new\n')
    write(home / 'state/issues' / BLOCKED / 'state.json', {
        'url': 'https://github.com/o/r/issues/8', 'status': 'BLOCKED', 'stage': 'focused',
        'reason': 'focused_execution_blocked'})
    return home


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.home = synthetic_home(self.temporary.name)
        self.ollama = patch.object(projection_module, 'ollama', return_value=None)
        self.ollama.start()

    def tearDown(self):
        self.ollama.stop()
        self.temporary.cleanup()

    def test_missions_link_enrollment_runs_and_usage(self):
        missions = {item['id']: item for item in Projection(self.home).missions()['missions']}
        ready = missions[ISSUE]
        self.assertEqual(ready['scope']['source'], 'pkg/mod.py')
        self.assertEqual(ready['models'], ['gemma4:12b-it-qat'])
        self.assertEqual(ready['tokens'], {'prompt': 700, 'output': 300})
        self.assertEqual(missions[BLOCKED]['explanation'],
                         'The candidate failed its focused tests and repair did not recover it.')

    def test_mission_detail_includes_patch_and_redacts_private_paths(self):
        detail = Projection(self.home).mission(ISSUE)
        self.assertIn('+new', detail['patch'])
        self.assertEqual(detail['runs'][0]['calls'][0]['output_tokens'], 300)
        self.assertNotIn(str(self.home), json.dumps(Projection(self.home).runtime()))
        self.assertNotIn('worktree', detail)

    def test_mission_detail_rejects_unknown_or_malformed_ids(self):
        projection = Projection(self.home)
        for value in ('0' * 64, '../' + ISSUE, ISSUE.upper(), ''):
            with self.subTest(value=value):
                self.assertIsNone(projection.mission(value))

    def test_decisions_follow_recorded_state_only(self):
        projection = Projection(self.home)
        self.assertEqual([item['kind'] for item in projection.decisions()['decisions']], ['resolve'])
        write(self.home / 'state/issues' / ISSUE / 'resolution.json', {'resolution': 'accepted'})
        self.assertEqual(projection.decisions()['decisions'], [])

    def test_runtime_reports_blockers_with_explanations(self):
        runtime = Projection(self.home).runtime()
        codes = {item['code']: item['explanation'] for item in runtime['blockers']}
        self.assertIn('no_promoted_runtime_use_test_and_update', codes)
        self.assertTrue(all(codes.values()))
        self.assertEqual(runtime['install']['source_name'], 'private-source')

    def test_empty_installer_capability_is_not_reported_as_approved(self):
        write(self.home / 'consumer.json', {})
        runtime = Projection(self.home).runtime()
        self.assertFalse(runtime['policy']['consumer_approved'])
        self.assertIn('consumer_capability_not_approved', [item['code'] for item in runtime['blockers']])

    def test_models_without_ollama_fall_back_to_configured_names(self):
        roles = {item['role']: item for item in Projection(self.home).models()['roles']}
        self.assertEqual(roles['engineer']['model'], 'gemma4:12b-it-qat')
        self.assertFalse(roles['fallback engineer']['enabled'])
        self.assertTrue(roles['reviewer']['cloud'])

    def test_projections_do_not_write(self):
        before = sorted((str(p), p.stat().st_mtime_ns) for p in self.home.rglob('*'))
        projection = Projection(self.home)
        for name in ('runtime', 'models', 'missions', 'decisions', 'events'):
            getattr(projection, name)()
        projection.mission(ISSUE)
        self.assertEqual(sorted((str(p), p.stat().st_mtime_ns) for p in self.home.rglob('*')), before)


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.home = synthetic_home(self.temporary.name)
        self.ollama = patch.object(projection_module, 'ollama', return_value=None)
        self.ollama.start()
        self.server = MissionControl(self.home)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.ollama.stop()
        self.temporary.cleanup()

    def request(self, path, method='GET', headers=None, body=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        connection.request(method, path, body=body, headers={'Host': f'127.0.0.1:{self.port}', **(headers or {})})
        response = connection.getresponse()
        data = response.read()
        connection.close()
        return response, data

    def session(self, target=''):
        url = self.server.bootstrap_url('read', target)
        response, _ = self.request(url[url.index('/bootstrap'):])
        self.assertEqual(response.status, 303)
        cookie = response.getheader('Set-Cookie')
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Strict', cookie)
        return {'Cookie': cookie.split(';')[0]}, response.getheader('Location')

    def test_binds_loopback_only(self):
        self.assertEqual(self.server.server_address[0], '127.0.0.1')

    def test_api_requires_a_session(self):
        response, _ = self.request('/api/missions')
        self.assertEqual(response.status, 401)

    def test_bootstrap_code_is_single_use(self):
        url = self.server.bootstrap_url('read')
        path = url[url.index('/bootstrap'):]
        self.assertEqual(self.request(path)[0].status, 303)
        self.assertEqual(self.request(path)[0].status, 403)
        self.assertEqual(self.request('/bootstrap?code=guess')[0].status, 403)

    def test_bootstrap_target_is_validated(self):
        _, location = self.session('#/missions/' + ISSUE)
        self.assertEqual(location, '/#/missions/' + ISSUE)
        url = self.server.bootstrap_url('read', 'https://evil.example/')
        self.assertEqual(self.request(url[url.index('/bootstrap'):])[0].status, 400)

    def test_rejects_foreign_host_and_origin(self):
        headers, _ = self.session()
        self.assertEqual(self.request('/api/missions', headers={**headers, 'Host': 'evil.example'})[0].status, 421)
        self.assertEqual(self.request('/api/missions', headers={**headers, 'Origin': 'https://evil.example'})[0].status, 403)

    def test_session_reads_projections_with_security_headers(self):
        headers, _ = self.session()
        response, data = self.request('/api/missions', headers=headers)
        self.assertEqual(response.status, 200)
        self.assertEqual(len(json.loads(data)['missions']), 2)
        self.assertIn("frame-ancestors 'none'", response.getheader('Content-Security-Policy'))
        self.assertEqual(response.getheader('Cache-Control'), 'no-store')
        self.assertIsNone(response.getheader('Access-Control-Allow-Origin'))
        response, data = self.request('/api/missions/' + ISSUE, headers=headers)
        self.assertIn('+new', json.loads(data)['patch'])

    def test_read_session_cannot_post(self):
        headers, _ = self.session()
        response, _ = self.request('/api/missions', method='POST', headers=headers, body=b'{}')
        self.assertIn(response.status, (403, 405))
        self.assertEqual(self.request('/api/missions', method='POST', body=b'{}')[0].status, 403)

    def test_static_paths_cannot_escape(self):
        headers, _ = self.session()
        for path in ('/../windknot_projection.py', '/%2e%2e/windknot_projection.py', '/mission_control/../x.py'):
            with self.subTest(path=path):
                self.assertEqual(self.request(path, headers=headers)[0].status, 404)

    def test_whoami_reports_read_only_role(self):
        headers, _ = self.session()
        value = json.loads(self.request('/api/whoami', headers=headers)[1])
        self.assertEqual(value['role'], 'read')
        self.assertTrue(value['read_only'])
        self.assertNotIn(str(self.home), json.dumps(value))


class CommandTests(unittest.TestCase):
    def test_api_command_prints_projection(self):
        import windknot_runtime as wk
        with TemporaryDirectory() as temporary, patch.object(projection_module, 'ollama', return_value=None):
            home = synthetic_home(temporary)
            output = StringIO()
            with patch.object(sys, 'argv', ['windknot', 'api', 'missions', '--install-root', str(home)]), \
                    redirect_stdout(output):
                self.assertEqual(wk.main(), 0)
            self.assertEqual(len(json.loads(output.getvalue())['missions']), 2)
            with patch.object(sys, 'argv', ['windknot', 'api', 'mission', '0' * 64, '--install-root', str(home)]):
                self.assertEqual(wk.main(), 1)


if __name__ == '__main__':
    unittest.main()
