"""Offline slice tests. Live inference is never used."""
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import lite_mission as lite
import lite_opencode_consumer as consumer
import windknot_verification as delivery
from windknot_store import atomic_json, digest, git

ENGINEER = 'a' * 64
REVIEWER = 'b' * 64
FALLBACK = 'c' * 64


class StandingMissionAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.policy = {
            'schema': 1,
            'repositories': ['example/fixture'],
            'engineering_scope': [{'source': 'example.py', 'symbol': 'select'}],
            'model_roles': {'planner': 'none', 'engineer': ENGINEER, 'reviewer': REVIEWER},
            'execution_privileges': ['approved_verification', 'local_commit'],
            'review_disclosure': 'local_only',
            'resource_limits': {'max_expected_tests': 20, 'max_inference_calls': 12,
                'max_generated_tokens': 24000, 'max_elapsed_seconds': 780, 'max_prompt_bytes': 14000}}

    @staticmethod
    def legacy_verification(expected_tests=12):
        return {'kind': 'python311-unittest', 'image': delivery.consumer.IMAGE,
                'driver_sha256': digest(delivery.REPOSITORY_DRIVER), 'expected_tests': expected_tests}

    @staticmethod
    def local_review():
        return {'digest': REVIEWER, 'fresh_context': True,
                'qualification': '/qualified/reviewer.json', 'qualification_sha256': 'c' * 64}

    @unittest.skipIf(os.name == 'nt', 'owner terminal enrollment is Linux-only')
    def test_standing_policy_requires_explicit_owner_confirmation_and_is_pinned(self):
        atomic_json(self.home / 'consumer.json', {})
        atomic_json(self.home / 'policy.json', {'consumer_sha256': digest((self.home / 'consumer.json').read_bytes())})
        with patch.object(delivery.Store, 'load', return_value=({'source_sha256': 'runtime'}, None)), \
                patch('builtins.print'):
            with self.assertRaisesRegex(ValueError, 'owner_approval_denied'):
                delivery.approve_standing_policy(self.home, 'candidate', 'runtime', self.policy, lambda _: False)
            self.assertFalse((self.home / 'standing-policy.json').exists())
            expected = digest(delivery.encode(self.policy) + b'\n')
            self.assertEqual(delivery.approve_standing_policy(
                self.home, 'candidate', 'runtime', self.policy,
                lambda fingerprint: fingerprint == expected), expected)
        approved, policy_hash, approval_hash = delivery.standing_policy(self.home)
        self.assertEqual((approved, policy_hash), (self.policy, expected))
        self.assertEqual(approval_hash, delivery.document(self.home / 'standing-policy-approval.json')[1])
        receipt, _ = delivery.document(self.home / 'standing-policy-approval.json')
        self.assertEqual(receipt['kind'], 'interactive_owner_approval')

    def test_standing_policy_binds_repository_scope_roles_and_limits(self):
        discovery = {'repository': 'example/fixture', 'proposed_scope': {'spec': {
            'source': 'example.py', 'symbol': 'select'}}}
        proposal = {'capability': {'engineer_digest': ENGINEER,
            'review': self.local_review(), 'allow_local_commit': True,
            'verification': self.legacy_verification()}}
        self.assertTrue(delivery.standing_mission_fits(self.policy, discovery, proposal))
        mutations = [
            ('repository', lambda d, p: d.update(repository='other/repo')),
            ('scope', lambda d, p: d['proposed_scope']['spec'].update(symbol='other')),
            ('engineer', lambda d, p: p['capability'].update(engineer_digest='c' * 64)),
            ('reviewer', lambda d, p: p['capability']['review'].update(digest='c' * 64)),
            ('cloud', lambda d, p: p['capability'].update(review={'kind': 'cloud'})),
            ('tests', lambda d, p: p['capability']['verification'].update(expected_tests=21)),
            ('integration', lambda d, p: p['capability']['verification'].update(
                kind='python314-unittest-scoped', integration_authority='trusted-local-operator-host-docker')),
        ]
        for name, mutate in mutations:
            with self.subTest(name=name):
                candidate_discovery = json.loads(json.dumps(discovery))
                candidate_proposal = json.loads(json.dumps(proposal))
                mutate(candidate_discovery, candidate_proposal)
                self.assertFalse(delivery.standing_mission_fits(
                    self.policy, candidate_discovery, candidate_proposal))

    @unittest.skipIf(os.name == 'nt', 'owner terminal enrollment is Linux-only')
    def test_approved_linux_self_development_profile_enrolls_without_prompt(self):
        regression = 'test_issue6_discovery.ApprovedRegression.test_approved_behavior'
        registry_fixtures = {'version': 1, 'repositories': {'fixture-wk01': {
            'repository': '101steeps/windknot-sdlc', 'scope': 'fixture-wk01'}}}
        test_root = Path(__file__).resolve().parent
        suite = unittest.defaultTestLoader.discover(str(test_root))
        def flatten(node):
            for item in node:
                if isinstance(item, unittest.TestSuite):
                    yield from flatten(item)
                else:
                    yield item
        test_ids = sorted([*(test.id() for test in flatten(suite)), regression])
        self.assertTrue(set(delivery.LINUX_WINDOWS_SKIPS) <= set(test_ids))
        verification = {
            'kind': 'python314-unittest-scoped',
            'image': delivery.consumer.PY314_REPOSITORY_IMAGE,
            'driver_sha256': digest(delivery.PY314_REPOSITORY_DRIVER),
            'expected_tests': len(test_ids), 'import_root': 'scripts',
            'module': 'lite_opencode_discovery', 'source': 'scripts/lite_opencode_discovery.py',
            'inventory_driver_sha256': digest(delivery.PY314_INVENTORY_DRIVER),
            'test_ids': test_ids, 'regression_test_id': regression,
            'allowed_skips': dict(delivery.LINUX_WINDOWS_SKIPS),
            'integration_authority': 'trusted-local-operator-host-docker',
            'symbol_replacement': True, 'review_on_reject': 'stop',
            'registry_fixtures': registry_fixtures}
        review = {'kind': 'cloud', 'provider': 'codex', 'fresh_context': True,
                  'disclosure': 'approved_issue_scope_candidate_and_verification'}
        privileges = ['approved_verification', 'independent_cloud_review', 'local_commit',
                      'trusted_host_docker_integration']
        policy_value = {**self.policy,
            'repositories': ['101steeps/windknot-sdlc'],
            'engineering_scope': [{'source': 'scripts/lite_opencode_discovery.py',
                                   'symbol': 'read'}],
            'execution_privileges': privileges,
            'review_disclosure': review['disclosure'],
            'verification_profiles': [verification], 'review_profiles': [review]}
        policy_value['resource_limits'] = {**policy_value['resource_limits'],
                                           'max_expected_tests': len(test_ids)}
        discovery = {'repository': '101steeps/windknot-sdlc', 'proposed_scope': {'spec': {
            'source': 'scripts/lite_opencode_discovery.py', 'symbol': 'read',
            'registry_fixtures': registry_fixtures}}}
        capability = {'engineer_digest': ENGINEER, 'allow_local_commit': True,
                      'verification': verification, 'review': review}
        proposal = {'capability': capability}
        self.assertTrue(delivery.standing_mission_fits(policy_value, discovery, proposal))
        for mutate in (
            lambda p: p['capability']['verification'].pop('registry_fixtures'),
            lambda p: p['capability']['verification']['allowed_skips'].update(
                {'extra.Test.test_skip': 'new skip'}),
            lambda p: p['capability']['verification'].update(integration_authority='untrusted'),
            lambda p: p['capability']['verification'].update(expected_tests=float(len(test_ids))),
            lambda p: p['capability']['verification']['test_ids'].append('test.extra.Test.test_added'),
            lambda p: p['capability']['verification']['registry_fixtures']['repositories'][
                'fixture-wk01'].update(scope='fixture-expanded'),
            lambda p: p['capability']['review'].update(disclosure='unapproved disclosure'),
        ):
            changed = json.loads(json.dumps(proposal))
            mutate(changed)
            self.assertFalse(delivery.standing_mission_fits(policy_value, discovery, changed))

        atomic_json(self.home / 'consumer.json', {})
        atomic_json(self.home / 'policy.json', {
            'consumer_sha256': digest((self.home / 'consumer.json').read_bytes())})
        with patch.object(delivery.Store, 'load', return_value=({'source_sha256': 'runtime'}, None)), \
                patch('builtins.print'):
            delivery.approve_standing_policy(
                self.home, 'candidate', 'runtime', policy_value, lambda _: True)
        proposal_id = 'e' * 64
        enrollment_dir = self.home / 'state/enrollments' / proposal_id
        documents, registries = {}, {}
        for name in ('github', 'roots', 'policies'):
            data = {'fixture': name}
            documents[name] = data
            registries[name] = {'path': str(enrollment_dir / (name + '.json')),
                                'sha256': digest(delivery.encode(data) + b'\n')}
        capability.update(version=1, runtime='runtime', mission_id='2' * 32,
                          registries=registries)
        proposal = {'proposal_id': proposal_id, 'capability': capability, 'documents': documents,
                    'capability_sha256': digest(delivery.encode(capability) + b'\n')}
        with patch.object(delivery.Store, 'load', return_value=({'source_sha256': 'runtime'}, None)), \
                patch('builtins.print'):
            receipt = delivery.approve_enrollment(
                self.home, 'candidate', discovery, proposal,
                lambda: (discovery, proposal), lambda _: self.fail('standing authority prompted owner'))
        self.assertEqual(receipt['approval_provenance']['kind'], 'standing_policy')
        self.assertNotIn('operator', receipt)

    @unittest.skipIf(os.name == 'nt', 'owner terminal enrollment is Linux-only')
    def test_compliant_enrollment_records_standing_provenance_without_owner_prompt(self):
        consumer_path = self.home / 'consumer.json'
        atomic_json(consumer_path, {})
        atomic_json(self.home / 'policy.json', {'consumer_sha256': digest(consumer_path.read_bytes())})
        with patch.object(delivery.Store, 'load', return_value=({'source_sha256': 'runtime'}, None)), \
                patch('builtins.print'):
            delivery.approve_standing_policy(self.home, 'candidate', 'runtime', self.policy, lambda _: True)
        discovery = {'repository': 'example/fixture', 'proposed_scope': {'spec': {
            'source': 'example.py', 'symbol': 'select'}}}
        proposal_id = 'f' * 64
        enrollment_dir = self.home / 'state/enrollments' / proposal_id
        documents = {}
        registries = {}
        for name in ('github', 'roots', 'policies'):
            data = {'fixture': name}
            raw = delivery.encode(data) + b'\n'
            documents[name] = data
            registries[name] = {'path': str(enrollment_dir / (name + '.json')),
                                'sha256': digest(raw)}
        capability = {'version': 1, 'runtime': 'runtime', 'mission_id': '1' * 32,
            'engineer_digest': ENGINEER, 'registries': registries, 'allow_local_commit': True,
            'review': self.local_review(), 'verification': self.legacy_verification()}
        proposal = {'proposal_id': proposal_id, 'capability': capability, 'documents': documents,
                    'capability_sha256': digest(delivery.encode(capability) + b'\n')}
        with patch.object(delivery.Store, 'load', return_value=({'source_sha256': 'runtime'}, None)), \
                patch('builtins.print'):
            receipt = delivery.approve_enrollment(self.home, 'candidate', discovery, proposal,
                lambda: (discovery, proposal), lambda _: self.fail('standing authority prompted owner'))
        expected = {'kind': 'standing_policy',
            'policy_sha256': delivery.document(self.home / 'standing-policy.json')[1],
            'policy_approval_sha256': delivery.document(self.home / 'standing-policy-approval.json')[1],
            'mission_capability_sha256': proposal['capability_sha256']}
        self.assertEqual(receipt['approval_provenance'], expected)
        self.assertNotIn('operator', receipt)
        self.assertEqual(receipt['enrollment_operator']['uid'], os.getuid())
        self.assertEqual(delivery.capability(self.home, 'runtime')[0]['mission_id'], '1' * 32)
        owner, _ = delivery.document(self.home / 'policy.json')
        original_policy = (self.home / 'standing-policy.json').read_bytes()
        revoked = {key: value for key, value in owner.items()
                   if key not in ('standing_policy_sha256', 'standing_policy_approval_sha256')}
        atomic_json(self.home / 'policy.json', revoked)
        with self.assertRaisesRegex(ValueError, 'standing_authority_revoked'):
            delivery.capability(self.home, 'runtime')
        atomic_json(self.home / 'policy.json', owner)
        altered = dict(self.policy)
        altered['engineering_scope'] = [{'source': 'example.py', 'symbol': 'other'}]
        atomic_json(self.home / 'standing-policy.json', altered)
        with self.assertRaisesRegex(ValueError, 'standing_authority_revoked'):
            delivery.capability(self.home, 'runtime')
        (self.home / 'standing-policy.json').write_bytes(original_policy)
        approval_path = self.home / 'standing-policy-approval.json'
        approval, _ = delivery.document(approval_path)
        atomic_json(approval_path, {**approval, 'time': 'altered'})
        with self.assertRaisesRegex(ValueError, 'standing_authority_revoked'):
            delivery.capability(self.home, 'runtime')
        updated_policy = dict(self.policy)
        updated_policy['engineering_scope'] = [{'source': 'example.py', 'symbol': 'other'}]
        with patch.object(delivery.Store, 'load', return_value=({'source_sha256': 'runtime'}, None)), \
                patch('builtins.print'):
            delivery.approve_standing_policy(self.home, 'candidate', 'runtime', updated_policy, lambda _: True)
        with self.assertRaisesRegex(ValueError, 'standing_authority_revoked'):
            delivery.capability(self.home, 'runtime')
        self.assertEqual(delivery.historical_capability(
            self.home, 'runtime', proposal['capability_sha256'])[2],
            delivery.document(enrollment_dir / 'approval.json')[1])

    def test_standing_policy_rejects_expanded_or_malformed_authority(self):
        for changed in (
            {**self.policy, 'execution_privileges': ['local_commit', 'publication']},
            {**self.policy, 'model_roles': {**self.policy['model_roles'], 'planner': ENGINEER}},
            {**self.policy, 'resource_limits': {**self.policy['resource_limits'], 'max_elapsed_seconds': 781}},
        ):
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(ValueError, 'invalid_standing_policy'):
                    delivery.validate_standing_policy(changed)


class ScriptedEngineer:
    identity = {'digest': ENGINEER}

    def __init__(self, replacements, path='example.py'):
        self.replacements = iter(replacements)
        self.calls = 0
        self.path = path
        self.prompts = []

    def generate(self, prompt, timeout):
        self.calls += 1
        self.prompts.append(prompt)
        task = json.loads(prompt.splitlines()[-1])['task']
        old, new = next(self.replacements)
        edit = {'path': self.path, 'operation': 'replace', 'old': old, 'new': new}
        if 'the harness resolves the function boundaries' in prompt:
            edit = {'path': self.path, 'operation': 'replace',
                    'new': 'def select(values):\n    return ' + new + '\n'}
        content = {'task_id': task['id'], 'status': 'proposal',
                   'edits': [edit]}
        return {'model': lite.MODEL, 'done': True, 'done_reason': 'stop',
                'message': {'content': json.dumps(content)},
                'prompt_eval_count': 10, 'eval_count': 10}

    generate_structured = generate


class FallbackEngineer(ScriptedEngineer):
    identity = {'digest': FALLBACK}
    model = lite.FALLBACK_MODEL

    def generate(self, prompt, timeout):
        response = ScriptedEngineer.generate(self, prompt, timeout)
        return {**response, 'model': lite.FALLBACK_MODEL}

    generate_structured = generate


class ScriptedReviewer:
    identity = {'digest': REVIEWER}

    def __init__(self, reject_first=False, path='example.py'):
        self.reject_first = reject_first
        self.path = path
        self.calls = 0

    def generate_structured(self, prompt, timeout):
        self.calls += 1
        candidate = json.loads(prompt)['candidate_sha256']
        findings = []
        if self.reject_first and self.calls == 1:
            findings = [{'id': 'truncated-output', 'path': self.path, 'symbol': 'select',
                         'detail': 'Remove the two-element output limit. Preserve all nonmissing values.',
                         'counterexample': {'args': [[1, 2, 3]], 'expected': [1, 2, 3]}}]
        verdict = {'candidate_sha256': candidate,
                   'verdict': 'reject' if findings else 'accept', 'findings': findings}
        return {'model': lite.MODEL, 'done': True, 'done_reason': 'stop',
                'message': {'content': json.dumps(verdict)},
                'prompt_eval_count': 10, 'eval_count': 10}


class ExternalReviewReportTests(unittest.TestCase):
    def setUp(self):
        self.expected = {
            'issue_url': 'https://github.com/example/fixture/issues/7', 'issue_number': 7,
            'requirements_sha256': '1' * 64, 'admission_sha256': '2' * 64,
            'scope_sha256': '3' * 64, 'candidate_sha256': '4' * 64,
            'verification_sha256': '5' * 64,
            'reviewer_contract_sha256': digest(delivery.EXTERNAL_REVIEW_CONTRACT),
        }
        self.report = {
            'schema_version': 1, **self.expected,
            'reviewer_claim': {'provider': 'codex', 'identity': '/root/reviewer',
                                'model_identifier': None, 'fresh_context': True},
            'verdict': 'accept', 'findings': [],
        }

    def test_structured_report_must_match_recorded_mission_and_reviewer_contract(self):
        allowed = ['example.py', 'tests/test_regression.py']
        self.assertEqual(delivery.validate_external_review_report(self.report, self.expected, allowed),
                         self.report)
        invalid = [
            {**self.report, 'unsupported_completion': 'delivered'},
            {**self.report, 'schema_version': True},
            {**self.report, 'candidate_sha256': '0' * 64},
            {**self.report, 'issue_number': 8},
            {**self.report, 'reviewer_claim': {**self.report['reviewer_claim'],
                                               'identity': '../../candidate.py'}},
            {**self.report, 'reviewer_claim': {**self.report['reviewer_claim'], 'fresh_context': 1}},
            {**self.report, 'findings': [{'id': 'scope', 'paths': ['unapproved.py'], 'detail': 'Out of scope.'}],
             'verdict': 'reject'},
            {**self.report, 'findings': [{'id': 'scope', 'paths': ['example.py'], 'detail': 'Finding.'}],
             'verdict': 'accept'},
            {**self.report, 'findings': [
                {'id': 'same', 'paths': ['example.py'], 'detail': 'First.'},
                {'id': 'same', 'paths': ['example.py'], 'detail': 'Duplicate.'}], 'verdict': 'reject'},
        ]
        for report in invalid:
            with self.subTest(report=report):
                with self.assertRaises(ValueError):
                    delivery.validate_external_review_report(report, self.expected, allowed)

    def test_external_report_parser_rejects_malformed_and_duplicate_json(self):
        encoded = json.dumps(self.report, separators=(',', ':')).encode()
        self.assertEqual(delivery.parse_external_review_report(encoded), self.report)
        for malformed in (b'{"schema_version":1', b'{"schema_version":1,"schema_version":1}',
                          b'Verdict: ACCEPT\nreviewer=/root/reviewer'):
            with self.subTest(report=malformed[:40]):
                reason = ('legacy_review_evidence_read_only'
                          if not malformed.lstrip().startswith((b'{', b'['))
                          else 'external_review_invalid')
                with self.assertRaisesRegex(ValueError, reason):
                    delivery.parse_external_review_report(malformed)

    def test_legacy_external_review_receipts_remain_readable_but_non_authorizing(self):
        with tempfile.TemporaryDirectory() as temporary:
            run = delivery.IssueRun(Path(temporary), self.expected['issue_url'], 'legacy-runtime')
            proposal = {'version': 1, 'candidate_sha256': self.expected['candidate_sha256'],
                        'review': {'path': '/retained/external-review.md', 'verdict': 'accept'}}
            original = delivery.encode(proposal) + b'\n'
            fingerprint = digest(original)
            continuation = run.directory / 'continuations' / fingerprint
            continuation.mkdir(parents=True)
            path = continuation / 'proposal.json'
            path.write_bytes(original)
            fingerprint = digest(original)
            result = delivery.external_resume(run, fingerprint)
            self.assertEqual(result, {'status': 'BLOCKED', 'reason': 'legacy_review_evidence_read_only',
                                      'proposal_sha256': digest(original)})
            self.assertEqual(path.read_bytes(), original)
            with self.assertRaisesRegex(ValueError, 'legacy_review_evidence_read_only'):
                delivery.external_approve(run, proposal, lambda _: self.fail('legacy approval prompt'))


class QualificationScopeBindingTests(unittest.TestCase):
    def test_scope_binding_uses_policy_scope_not_runtime_inputs_overlay(self):
        scope_spec = {
            'source': 'example.py', 'symbol': 'select', 'test': 'tests/test_regression.py',
            'context': [], 'selector': 'literal_unittest', 'requirement': 'Preserve values.',
            'test_requirement': 'Keep zeros.', 'attempts_per_task': 2,
            'import_root': '.', 'module': 'example',
            'regression': {'args': [[0]], 'baseline': [], 'expected': [0]},
            'compatibility': [],
        }
        record = {'inputs': {'example.py': {'role': 'production', 'sha256': 'a' * 64}}}
        # ConsumerTask.spec is the policy scope plus this runtime admission overlay.
        execution_spec = {**scope_spec, 'inputs': record['inputs']}
        policy_digest = digest(consumer.encode(scope_spec))
        initial_record = {'inputs': dict(record['inputs'])}
        refreshed_record = {'inputs': dict(record['inputs'])}
        admission = {'url': 'https://github.com/example/fixture/issues/7',
                     'repository': 'fixture', 'scope': 'select-values',
                     'baseline': 'b' * 40, 'requirements_sha256': 'c' * 64,
                     'admission_sha256': digest(consumer.encode(initial_record))}
        expected_admission = {'url': 'https://github.com/example/fixture/issues/7',
                              'repository': 'fixture', 'scope': 'select-values',
                              'baseline': 'b' * 40, 'requirements_sha256': 'c' * 64,
                              'admission_sha256': digest(consumer.encode(refreshed_record))}
        self.assertEqual(admission, expected_admission)
        self.assertNotEqual(digest(consumer.encode(execution_spec)), policy_digest)
        with patch.object(delivery.policy, 'context', return_value=(record, scope_spec)) as context:
            actual = delivery.qualification_scope_sha256('fixture', 'select-values')
        context.assert_called_once_with('fixture', 'select-values')
        self.assertEqual(actual, policy_digest)

    def test_historical_status_revalidates_policy_scope_without_reopening_live_admission(self):
        scope_spec = {'source': 'example.py', 'symbol': 'select'}
        admission = {'url': 'https://github.com/example/fixture/issues/7',
                     'repository': 'fixture', 'scope': 'select-values',
                     'baseline': 'b' * 40, 'requirements_sha256': 'c' * 64,
                     'admission_sha256': 'd' * 64}
        state = {'admission': admission}
        value = {'baseline': 'b' * 40}
        issue_approval = {'requirements_sha256': 'c' * 64}
        run = type('HistoricalRun', (), {
            'historical': True, 'url': 'https://github.com/example/fixture/issues/7'})()
        with patch.object(delivery.policy, 'repository_policy', return_value={'scopes': {}}), \
                patch.object(delivery.policy, 'scope_policy', return_value=scope_spec) as scope_policy, \
                patch.object(delivery.policy, 'context', side_effect=AssertionError('live root context')):
            expected, actual_scope = delivery.qualification_admission_scope(
                run, state, value, issue_approval, 'fixture', 'select-values')
        self.assertEqual(expected, admission)
        self.assertEqual(actual_scope, scope_spec)
        scope_policy.assert_called_once_with({'scopes': {}}, 'select-values')


@unittest.skipUnless(os.environ.get('WINDKNOT_DOCKER_SLICE') == '1',
                     'explicit trusted host real-Docker slice')
class DeliveryIntegrationTests(unittest.TestCase):
    def setUp(self):
        if os.environ.get('WINDKNOT_CI_PY314_FIXTURE') == '1':
            # The qualified Git-equipped image is local-only. CI exercises the
            # synthetic fixtures with the pinned public images. Classic and
            # containerd image stores report config or manifest IDs respectively.
            # Production profiles retain their original pinned identities.
            fixtures = {
                'IMAGE': ('WINDKNOT_CI_PY311_ID', {
                    'sha256:807598ca5fc229ee3c3df79960185d05138befcd43ebc337d0a0ac3d19612285',
                    'sha256:9d7e0f964ba1348eed5805424131844dd261277ec623f70cf9adbebcf3e08cac'}),
                'PY314_REPOSITORY_IMAGE': ('WINDKNOT_CI_PY314_ID', {
                    'sha256:080b4f1282edb604b21e61dfca35d1d215ed6cd1c17de27ccfc34e6fadc4ee49',
                    'sha256:4b74c6e5e78ddbfdaa81ef4dd02520c3c5b727309a2fbe2af73584ab933d0173'}),
            }
            for attribute, (key, allowed) in fixtures.items():
                identity = os.environ.get(key)
                self.assertIn(identity, allowed)
                self.enterContext(patch.object(consumer, attribute, identity))
        evidence = os.environ.get('WINDKNOT_SLICE_EVIDENCE')
        if evidence:
            import uuid
            parent = consumer.safe(Path(evidence))
            label = digest(self._testMethodName.encode())[:12] + '-' + uuid.uuid4().hex[:8]
            self.base = parent / label
            self.base.mkdir(parents=True)
            atomic_json(self.base / 'fixture.json', {'test': self._testMethodName,
                                                    'provenance': 'scripted synthetic fixture'})
        else:
            self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.home = self.base / 'managed'
        self.home.mkdir()
        self.root = self.base / 'consumer'
        (self.root / 'tests').mkdir(parents=True)
        self.old = '[value for value in values if value]'
        self.good = '[value for value in values if value is not None]'
        (self.root / 'example.py').write_text('def select(values):\n    return ' + self.old + '\n')
        (self.root / 'tests/test_existing.py').write_text(
            'import unittest\nfrom example import select\n'
            'class Contract(unittest.TestCase):\n'
            '    def test_existing(self):\n        self.assertEqual(select([3,3]), [3,3])\n')
        subprocess.run(['git', 'init', str(self.root)], capture_output=True, check=True)
        git(self.root, 'add', '--all')
        git(self.root, '-c', 'user.name=Synthetic Fixture', '-c', 'user.email=fixture@example.test',
            '-c', 'core.hooksPath=NUL', '-c', 'commit.gpgSign=false',
            'commit', '-qm', 'Synthetic baseline')
        baseline = git(self.root, 'rev-parse', 'HEAD').decode().strip()
        self.url = 'https://github.com/example/fixture/issues/7'
        self.requirement = {'title': 'Preserve every nonmissing value',
                            'body': 'Omit only None. Preserve zeros, order and duplicates.'}
        self.enterContext(patch.object(delivery.github, 'fetch_issue', return_value=self.requirement))
        spec = {'source': 'example.py', 'symbol': 'select', 'test': 'tests/test_regression.py',
                'context': [], 'selector': 'literal_unittest', 'requirement': self.requirement['body'],
                'test_requirement': 'Assert that zero is retained and None omitted.',
                'attempts_per_task': 2, 'import_root': '.', 'module': 'example',
                'regression': {'args': [[0, None, 1]], 'baseline': [1], 'expected': [0, 1]},
                'compatibility': [{'args': [[]], 'expected': []},
                                  {'args': [[3, 3]], 'expected': [3, 3]},
                                  {'args': [[0]], 'expected': [0]}]}
        documents = {
            'github': {'version': 1, 'repositories': {'example/fixture': {
                'repository': 'fixture', 'issues': {'7': {
                    'scopes': ['select-values'],
                    'requirements_sha256': digest(consumer.encode(self.requirement))}}}}},
            'roots': {'fixture': str(self.root)},
            'policies': {'version': 1, 'repositories': {'fixture': {
                'approval': 'synthetic-owner', 'scopes': {'select-values': spec}}}},
        }
        self.value = {'version': 1, 'runtime': 'synthetic-runtime',
                      'baseline': baseline, 'engineer_digest': ENGINEER, 'registries': {},
                      'allow_local_commit': True,
                      'author': {'name': 'Synthetic Delivery', 'email': 'delivery@example.test'},
                      'baseline_inventory_sha256': digest(consumer.encode(
                          {p: digest(b) for p, b in delivery.repository_files(self.root, baseline).items()})),
                      'verification': {'kind': 'python311-unittest', 'image': consumer.IMAGE,
                                       'driver_sha256': digest(delivery.REPOSITORY_DRIVER),
                                       'expected_tests': 2}}
        for key, data in documents.items():
            path = self.home / (key + '.json')
            atomic_json(path, data)
            self.value['registries'][key] = {'path': str(path), 'sha256': digest(path.read_bytes())}
        qualified = self.home / 'review-qualified.json'
        atomic_json(qualified, {'digest': REVIEWER, 'role': 'independent-review',
                                'seeded_defects': 'pass', 'false_positives': 'pass'})
        self.value['review'] = {'digest': REVIEWER, 'fresh_context': True,
                               'qualification': str(qualified),
                               'qualification_sha256': digest(qualified.read_bytes())}
        self.value['tools'] = {}
        for name in ('docker', 'gitleaks'):
            path = Path(shutil.which(name)).resolve()
            self.value['tools'][name] = {'path': str(path), 'sha256': digest(path.read_bytes())}
        self.value['tools']['docker']['endpoint'] = (
            'npipe:////./pipe/dockerDesktopLinuxEngine' if os.name == 'nt'
            else 'unix:///var/run/docker.sock')
        self.approve()

    def approve(self):
        path = self.home / 'consumer.json'
        atomic_json(path, self.value)
        atomic_json(self.home / 'policy.json', {'consumer_sha256': digest(path.read_bytes())})

    def execute(self, steps, reject_first=False):
        engineer = ScriptedEngineer(steps)
        reviewer = ScriptedReviewer(reject_first)
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        result = delivery.progress_issue(run, engineer, reviewer)
        return result, run, engineer, reviewer

    def assert_delivered(self, result, run):
        self.assertEqual(result['status'], 'READY_FOR_INTEGRATION', result.get('reason'))
        self.assertEqual(run.status(), result)
        self.assertEqual(git(Path(result['worktree']), 'rev-parse', 'HEAD').decode().strip(),
                         result['commit'])
        self.assertEqual(git(self.root, 'rev-parse', 'HEAD').decode().strip(), self.value['baseline'])

    def cloud_pending(self):
        self.value['review'] = {'kind': 'cloud', 'provider': 'codex', 'fresh_context': True,
                                'disclosure': 'approved_issue_scope_candidate_and_verification'}
        self.approve()
        engineer, reviewer = ScriptedEngineer([(self.old, self.good)]), ScriptedReviewer()
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        state = delivery.progress_issue(run, engineer, reviewer)
        self.assertEqual(state['status'], 'AWAITING_CLOUD_REVIEW', state.get('reason'))
        self.assertEqual((engineer.calls, reviewer.calls), (1, 0))
        request, request_hash = delivery.document(run.directory / 'cloud-review-request.json')
        report = {'schema': 1, 'request_sha256': request_hash,
                  'candidate_sha256': request['candidate_sha256'],
                  'capability_sha256': request['capability_sha256'],
                  'requirements_sha256': request['requirements_sha256'],
                  'verification_sha256': digest(delivery.encode(request['verification'])),
                  'reviewer': {'provider': 'codex', 'identity': '/root/independent_fixture',
                               'model_identifier': None, 'fresh_context': True},
                  'usage': {'input_tokens': None, 'output_tokens': None},
                  'verdict': 'accept', 'summary': 'Reviewed the exact candidate.', 'findings': []}
        return run, state, report, engineer, reviewer

    def test_cloud_first_requires_bound_independent_review_before_delivery(self):
        run, state, report, engineer, reviewer = self.cloud_pending()
        self.assertFalse((self.home / 'worktrees').exists())
        path = self.base / 'cloud-review.json'
        with self.assertRaises(FileNotFoundError):
            delivery.submit_cloud_review(run, path)
        for field in ('request_sha256', 'candidate_sha256', 'capability_sha256',
                      'requirements_sha256', 'verification_sha256'):
            with self.subTest(field=field):
                atomic_json(path, {**report, field: '0' * 64})
                with self.assertRaisesRegex(ValueError, 'cloud_review_binding_changed'):
                    delivery.submit_cloud_review(run, path)
        atomic_json(path, {**report, 'reviewer': {**report['reviewer'], 'fresh_context': False}})
        with self.assertRaisesRegex(ValueError, 'invalid_cloud_reviewer'):
            delivery.submit_cloud_review(run, path)
        atomic_json(path, {**report, 'reviewer': {**report['reviewer'], 'identity': 'unknown'}})
        with self.assertRaisesRegex(ValueError, 'invalid_cloud_reviewer'):
            delivery.submit_cloud_review(run, path)
        atomic_json(path, {**report, 'usage': {'input_tokens': -1, 'output_tokens': None}})
        with self.assertRaisesRegex(ValueError, 'invalid_cloud_review_usage'):
            delivery.submit_cloud_review(run, path)
        request_path = run.directory / 'cloud-review-request.json'
        original = request_path.read_bytes()
        request_path.write_bytes(original + b' ')
        atomic_json(path, report)
        with self.assertRaisesRegex(ValueError, 'cloud_review_binding_changed'):
            delivery.submit_cloud_review(run, path)
        request_path.write_bytes(original)
        source = self.root / 'example.py'
        source_bytes = source.read_bytes()
        source.write_bytes(source_bytes + b'\n# drift\n')
        with self.assertRaisesRegex(ValueError, 'consumer_baseline_dirty'):
            delivery.submit_cloud_review(run, path)
        source.write_bytes(source_bytes)
        candidate_path = (self.home / 'state/lite' / state['provenance_run'] / 'scratch/example.py')
        candidate_bytes = candidate_path.read_bytes()
        candidate_path.write_bytes(candidate_bytes + b'\n# tampered\n')
        with self.assertRaises((ValueError, delivery.Blocked)):
            delivery.submit_cloud_review(run, path)
        candidate_path.write_bytes(candidate_bytes)
        result = delivery.submit_cloud_review(run, path)
        self.assert_delivered(result, run)
        self.assertEqual((engineer.calls, reviewer.calls), (1, 0))
        response = run.directory / 'cloud-review-response.json'
        response.write_bytes(response.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'cloud_review_binding_changed'):
            run.status()

    def test_cloud_rejection_stops_without_repair(self):
        run, _, report, engineer, reviewer = self.cloud_pending()
        report.update(verdict='reject', findings=[{'id': 'defect', 'detail': 'A material issue.'}])
        path = self.base / 'cloud-reject.json'
        atomic_json(path, report)
        result = delivery.submit_cloud_review(run, path)
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['reason'], 'cloud_review_rejected')
        self.assertEqual((engineer.calls, reviewer.calls), (1, 0))
        self.assertFalse((self.home / 'worktrees').exists())

    def test_cloud_acceptance_recovers_after_interrupted_commit_preparation(self):
        run, _, report, engineer, reviewer = self.cloud_pending()
        path = self.base / 'cloud-accept.json'
        atomic_json(path, report)
        with patch.object(delivery, 'materialize_and_commit', side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):
                delivery.submit_cloud_review(run, path)
        self.assertEqual(run.status()['status'], 'cloud_review_accepted')
        result = delivery.progress_issue(run, engineer, reviewer)
        self.assert_delivered(result, run)
        self.assertEqual((engineer.calls, reviewer.calls), (1, 0))

    def test_real_docker_git_delivery_and_repeat_status(self):
        result, run, engineer, reviewer = self.execute([(self.old, self.good)])
        self.assert_delivered(result, run)
        again = delivery.progress_issue(run, engineer, reviewer)
        self.assertEqual(result, again)
        self.assertEqual((engineer.calls, reviewer.calls), (1, 1))

    def test_same_issue_missions_have_isolated_delivery_and_historical_status(self):
        spec = json.loads((self.home / 'policies.json').read_text())['repositories']['fixture']['scopes']['select-values']
        discovery = {'status': 'proposal_only', 'authority': 'none', 'repository': 'example/fixture',
            'root': str(self.root), 'issue_url': self.url, 'issue_number': 7,
            'requirements_sha256': digest(consumer.encode(self.requirement)),
            'baseline': self.value['baseline'], 'baseline_inventory_sha256': self.value['baseline_inventory_sha256'],
            'runtime': 'synthetic-runtime', 'model_digest': ENGINEER, 'verification': self.value['verification'],
            'proposed_scope': {'spec': spec, 'sha256': digest(consumer.encode(spec))}}
        qualification = self.home / 'sequential-review.json'
        atomic_json(qualification, {'digest': ENGINEER, 'role': 'independent-review',
                                    'seeded_defects': 'pass', 'false_positives': 'pass'})
        atomic_json(self.home / 'consumer.json', {})
        atomic_json(self.home / 'policy.json', {'consumer_sha256': digest((self.home / 'consumer.json').read_bytes())})
        def approve_mission(identifier):
            proposal = delivery.capability_proposal(discovery, self.home, 2, qualification,
                Path(self.value['tools']['docker']['path']), Path(self.value['tools']['gitleaks']['path']),
                'Synthetic Delivery', 'delivery@example.test', mission_id=identifier)
            with patch.object(delivery.Store, 'load', return_value=({'source_sha256': 'synthetic-runtime'}, None)):
                delivery.approve_enrollment(self.home, 'candidate', discovery, proposal,
                                           lambda: (discovery, proposal), lambda _: True)
            self.value = proposal['capability']
        approve_mission('a' * 32)
        first = delivery.IssueRun(self.home, self.url, 'synthetic-runtime', 'a' * 32)
        reviewer = ScriptedReviewer()
        reviewer.identity = {'digest': ENGINEER}
        result = delivery.progress_issue(first, ScriptedEngineer([(self.old, self.good)]), reviewer)
        self.assert_delivered(result, first)
        first_id = result['provenance_run']
        delivery.resolve_mission(first, 'accepted', lambda _: True)
        saved = (first.directory / 'state.json').read_bytes()
        approve_mission('b' * 32)
        second = delivery.IssueRun(self.home, self.url, 'synthetic-runtime', 'b' * 32)
        other = delivery.progress_issue(second, ScriptedEngineer([(self.old, self.good)]), reviewer)
        self.assert_delivered(other, second)
        self.assertEqual(first_id, other['provenance_run'])  # Same logical ID, different mission stores.
        self.assertNotEqual(first.key, second.key)
        self.assertNotEqual(result['worktree'], other['worktree'])
        self.assertEqual((first.directory / 'state.json').read_bytes(), saved)
        historic = delivery.IssueRun(self.home, self.url, 'synthetic-runtime', 'a' * 32, historical=True)
        self.assertEqual(historic.status()['commit'], result['commit'])
        # Integrating the first delivery advances the shared consumer checkout.
        git(self.root, 'merge', '--ff-only', result['commit'])
        self.assertEqual(historic.status()['commit'], result['commit'])
        with self.assertRaisesRegex(ValueError, 'historical_mission_read_only'):
            delivery.progress_issue(historic, ScriptedEngineer([]), ScriptedReviewer())

    def test_local_contract_uses_same_delivery_and_rejects_changed_bytes(self):
        contract = self.base / 'local-requirement.json'
        atomic_json(contract, self.requirement)
        binding = delivery.local_requirement(contract)
        identity, _ = delivery.github.issue_identity(binding['url'])
        registry_path = Path(self.value['registries']['github']['path'])
        registry = json.loads(registry_path.read_text())
        registry['repositories'][identity] = registry['repositories'].pop('example/fixture')
        issues = registry['repositories'][identity]['issues']
        issues['1'] = issues.pop('7')
        atomic_json(registry_path, registry)
        self.value['registries']['github']['sha256'] = digest(registry_path.read_bytes())
        self.value['local_requirement'] = {'path': str(contract), 'sha256': binding['sha256']}
        self.url = binding['url']
        self.approve()
        result, run, _, _ = self.execute([(self.old, self.good)])
        self.assert_delivered(result, run)
        contract.write_bytes(contract.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'local_requirement_changed'):
            delivery.progress_issue(run, ScriptedEngineer([]), ScriptedReviewer())

    def test_nested_import_root_delivery_uses_bound_verifier(self):
        self._nested_delivery(False)

    def test_python314_exact_inventory_delivery(self):
        self._nested_delivery(True)

    def test_python314_skip_blocks_before_inference(self):
        self._nested_delivery(True, 'skip')

    def test_python314_inventory_change_blocks_before_inference(self):
        self._nested_delivery(True, 'inventory')

    def test_python314_linux_windows_skips_delivery(self):
        self._nested_delivery(True, windows_skips=True)

    def test_python314_linux_windows_skips_do_not_allow_other_skips(self):
        self._nested_delivery(True, 'skip', windows_skips=True)

    def test_scoped_delivery_then_trusted_integration(self):
        self._nested_delivery(True, windows_skips=True, scoped=True)

    def test_scoped_review_rejection_stops_before_repair(self):
        self._nested_delivery(True, windows_skips=True, scoped=True, reject_review=True)

    def test_cloud_first_scoped_then_trusted_integration(self):
        self._nested_delivery(True, windows_skips=True, scoped=True, cloud=True)

    def test_interrupted_trusted_integration_is_not_replayed(self):
        self._nested_delivery(True, windows_skips=True, scoped=True, cloud=True, interrupted_integration=True)

    def test_completed_integration_recovers_without_execution(self):
        self._nested_delivery(True, windows_skips=True, scoped=True, cloud=True, finished_boundary=True)

    def _nested_delivery(self, py314, preflight_failure=None, windows_skips=False, scoped=False, reject_review=False, cloud=False,
                         interrupted_integration=False, finished_boundary=False):
        (self.root / 'scripts').mkdir()
        git(self.root, 'mv', 'example.py', 'scripts/example.py')
        if preflight_failure == 'skip':
            existing_test = self.root / 'tests/test_existing.py'
            existing_test.write_text(existing_test.read_text().replace(
                '    def test_existing', '    @unittest.skip("not approved")\n    def test_existing'))
            git(self.root, 'add', 'tests/test_existing.py')
        if windows_skips:
            (self.root / 'tests/test_windknot_runtime.py').write_text(
                'import unittest\nclass RuntimeTests(unittest.TestCase):\n'
                '    @unittest.skip("Windows installer")\n'
                '    def test_install_and_run_from_unrelated_powershell_directory(self):\n        pass\n')
            (self.root / 'tests/test_windknot_opencode_v2.py').write_text(
                'import unittest\nclass OpenCodeStartupTests(unittest.TestCase):\n'
                '    @unittest.skip("enable explicitly with WINDKNOT_LIVE_OPENCODE=1")\n'
                '    def test_live_opencode_connects_to_its_lite_backend(self):\n        pass\n')
            git(self.root, 'add', 'tests/test_windknot_runtime.py', 'tests/test_windknot_opencode_v2.py')
        if cloud and scoped:
            (self.root / 'tests/test_tool_path.py').write_text(
                'import shutil, unittest\nclass ToolPath(unittest.TestCase):\n'
                '    def test_pinned_scanner(self):\n'
                f'        self.assertEqual(shutil.which("gitleaks"), {self.value["tools"]["gitleaks"]["path"]!r})\n')
            git(self.root, 'add', 'tests/test_tool_path.py')
        source_path = self.root / 'scripts/example.py'
        source_path.write_text('import context\n' + source_path.read_text())
        dependency = self.root / 'scripts/context.py'
        dependency.write_text('CONTEXT_SENTINEL = 123\n' + '# filler\n' * 5000)
        git(self.root, 'add', 'scripts/context.py', 'scripts/example.py')
        git(self.root, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
            '-c', 'commit.gpgSign=false', '-c', 'core.hooksPath=/dev/null',
            'commit', '-qm', 'nested fixture')
        baseline = git(self.root, 'rev-parse', 'HEAD').decode().strip()
        self.value['baseline'] = baseline
        self.value['baseline_inventory_sha256'] = digest(consumer.encode({
            p: digest(b) for p, b in delivery.repository_files(self.root, baseline).items()}))
        policies_path = Path(self.value['registries']['policies']['path'])
        policies = json.loads(policies_path.read_text())
        scope = policies['repositories']['fixture']['scopes']['select-values']
        scope.update(source='scripts/example.py', import_root='scripts',
                     runtime_dependencies=['scripts/context.py'])
        atomic_json(policies_path, policies)
        self.value['registries']['policies']['sha256'] = digest(policies_path.read_bytes())
        self.value['verification'].update(kind='python311-unittest-nested', import_root='scripts',
            module='example', source='scripts/example.py',
            driver_sha256=digest(delivery.NESTED_REPOSITORY_DRIVER))
        if py314:
            regression_id = 'test_regression.ApprovedRegression.test_approved_behavior'
            self.value['verification'].update(kind='python314-unittest-nested',
                image=consumer.PY314_REPOSITORY_IMAGE, driver_sha256=digest(delivery.PY314_REPOSITORY_DRIVER),
                inventory_driver_sha256=digest(delivery.PY314_INVENTORY_DRIVER),
                test_ids=['test_existing.Contract.test_existing', regression_id],
                regression_test_id=regression_id)
            if windows_skips:
                self.value['verification'].update(kind='python314-unittest-nested-linux-windows-skips',
                    driver_sha256=digest(delivery.PY314_WINDOWS_REPOSITORY_DRIVER),
                    inventory_driver_sha256=digest(delivery.PY314_WINDOWS_INVENTORY_DRIVER),
                    expected_tests=4, allowed_skips=dict(delivery.LINUX_WINDOWS_SKIPS),
                    test_ids=sorted([*self.value['verification']['test_ids'], *delivery.LINUX_WINDOWS_SKIPS]))
            if scoped:
                self.value['verification'].update(kind='python314-unittest-scoped',
                    driver_sha256=digest(delivery.PY314_REPOSITORY_DRIVER),
                    inventory_driver_sha256=digest(delivery.PY314_INVENTORY_DRIVER),
                    integration_authority='trusted-local-operator-host-docker',
                    symbol_replacement=True, review_on_reject='stop')
                if cloud:
                    self.value['verification']['test_ids'] = sorted([
                        *self.value['verification']['test_ids'], 'test_tool_path.ToolPath.test_pinned_scanner'])
                    self.value['verification']['expected_tests'] += 1
            if preflight_failure == 'inventory':
                self.value['verification']['test_ids'][0] = 'test_existing.Contract.test_missing'
        self.value['verification']['import_root'] = 'other'
        self.approve()
        blocked = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        with self.assertRaisesRegex(ValueError, 'nested_verifier_not_approved'):
            delivery.progress_issue(blocked, ScriptedEngineer([]), ScriptedReviewer())
        self.value['verification']['import_root'] = 'scripts'
        if cloud:
            self.value['review'] = {'kind': 'cloud', 'provider': 'codex', 'fresh_context': True,
                                    'disclosure': 'approved_issue_scope_candidate_and_verification'}
        self.approve()
        with delivery.configuration(self.home, self.value):
            original = dependency.read_bytes()
            dependency.write_bytes(original + b'# modified\n')
            with self.assertRaisesRegex(ValueError, 'runtime_dependency_changed'):
                delivery.policy.context('fixture', 'select-values')
            dependency.write_bytes(original)
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        engineer = ScriptedEngineer([(self.old, self.good)], 'scripts/example.py')
        if preflight_failure:
            reason = ('required_tests_skipped_before_inference' if preflight_failure == 'skip'
                      else 'test_inventory_preflight_failed')
            with self.assertRaisesRegex(ValueError, reason):
                delivery.progress_issue(run, engineer, ScriptedReviewer())
            self.assertEqual(engineer.calls, 0)
            return
        reviewer = ScriptedReviewer(reject_first=reject_review, path='scripts/example.py')
        outcome = delivery.progress_issue(run, engineer, reviewer)
        if cloud:
            self.assertEqual(outcome['status'], 'AWAITING_CLOUD_REVIEW', outcome.get('reason'))
            self.assertEqual(reviewer.calls, 0)
            request, request_hash = delivery.document(run.directory / 'cloud-review-request.json')
            report = {'schema': 1, 'request_sha256': request_hash,
                      'candidate_sha256': request['candidate_sha256'],
                      'capability_sha256': request['capability_sha256'],
                      'requirements_sha256': request['requirements_sha256'],
                      'verification_sha256': digest(delivery.encode(request['verification'])),
                      'reviewer': {'provider': 'codex', 'identity': '/root/independent_fixture',
                                   'model_identifier': 'fixture-model', 'fresh_context': True},
                      'usage': {'input_tokens': 12, 'output_tokens': 5},
                      'verdict': 'accept', 'summary': 'Independent fixture review.', 'findings': []}
            report_path = self.base / 'cloud-scoped-review.json'
            atomic_json(report_path, report)
            outcome = delivery.submit_cloud_review(run, report_path)
        if reject_review:
            self.assertEqual(outcome['status'], 'BLOCKED')
            self.assertEqual(outcome['reason'], 'review_adjudication_required')
            self.assertEqual((engineer.calls, reviewer.calls), (1, 1))
            self.assertEqual(outcome['candidate_sha256'], outcome['verification']['candidate_sha256'])
            self.assertEqual(outcome['review']['candidate_sha256'], outcome['candidate_sha256'])
            self.assertFalse((run.directory / 'review-repair-contract.json').exists())
            self.assertFalse((self.home / 'worktrees').exists())
            original_state = (run.directory / 'state.json').read_bytes()
            original_review = (run.directory / 'review-0.json').read_bytes()
            state, _ = delivery.document(run.directory / 'state.json')
            value, _ = delivery.capability(self.home, run.runtime)
            with delivery.configuration(self.home, value):
                _, task = delivery.github.resolve(run.url)
                expected = delivery.external_review_expectations(run.url, state, task)
            report_value = {'schema_version': 1, **expected,
                            'reviewer_claim': {'provider': 'codex', 'identity': '/root/independent_review',
                                               'model_identifier': None, 'fresh_context': True},
                            'verdict': 'accept', 'findings': []}
            report = self.base / 'external-review.json'
            atomic_json(report, report_value)
            runtime_identity = {'commit': 'a' * 40, 'source_sha256': 'c' * 64}
            with patch.object(delivery.Store, 'load', return_value=(runtime_identity, lite.ROOT)):
                proposal = delivery.external_proposal(run, 'a' * 40, report)
                self.assertEqual(proposal['review']['report'], report_value)
                self.assertIs(proposal['review']['reviewer_identity_authenticated'], False)
                delivery.resolve_mission(run, 'abandoned', lambda _: True)
                with self.assertRaisesRegex(ValueError, 'mission_already_resolved'):
                    delivery.external_proposal(run, 'a' * 40, report)
                (run.primary_directory / 'resolution.json').unlink()  # Synthetic fixture reset.
                with self.assertRaisesRegex(ValueError, 'owner_approval_denied'):
                    delivery.external_approve(delivery.IssueRun(self.home, self.url, 'synthetic-runtime'),
                                              proposal, lambda _: False)
                changed = report.read_bytes()
                report.write_bytes(changed + b'changed')
                with self.assertRaisesRegex(ValueError, 'external_proposal_changed'):
                    delivery.external_approve(delivery.IssueRun(self.home, self.url, 'synthetic-runtime'),
                                              proposal, lambda _: True)
                report.write_bytes(changed)
                state_path = self.home / 'state/issues' / run.key / 'state.json'
                state_path.write_bytes(original_state + b' ')
                changed_state = delivery.external_proposal(run, 'a' * 40, report)
                self.assertNotEqual(changed_state['original_state_sha256'], proposal['original_state_sha256'])
                state_path.write_bytes(original_state)
                candidate_path = (self.home / 'state/lite' / outcome['provenance_run'] /
                                  'scratch/scripts/example.py')
                candidate_bytes = candidate_path.read_bytes()
                candidate_path.write_bytes(candidate_bytes + b'\n# changed\n')
                with self.assertRaises((ValueError, delivery.Blocked)):
                    delivery.external_proposal(run, 'a' * 40, report)
                candidate_path.write_bytes(candidate_bytes)
                fingerprint = delivery.external_approve(run, proposal, lambda _: True)
                primary = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
                delivery.resolve_mission(primary, 'abandoned', lambda _: True)
                with self.assertRaisesRegex(ValueError, 'mission_already_resolved'):
                    delivery.external_resume(delivery.IssueRun(self.home, self.url, 'synthetic-runtime'), fingerprint)
                (primary.directory / 'resolution.json').unlink()  # Synthetic fixture reset.
                continuation = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
                original_review_path = self.home / 'state/issues' / run.key / 'review-0.json'
                original_review_path.write_bytes(original_review + b' ')
                with self.assertRaisesRegex(ValueError, 'original_review_changed'):
                    delivery.external_resume(delivery.IssueRun(self.home, self.url, 'synthetic-runtime'), fingerprint)
                original_review_path.write_bytes(original_review)
                result = delivery.external_resume(continuation, fingerprint)
                self.assertEqual(result['status'], 'SCOPED_VERIFIED')
                self.assertEqual((engineer.calls, reviewer.calls), (1, 1))
                self.assertEqual((self.home / 'state/issues' / run.key / 'state.json').read_bytes(), original_state)
                self.assertEqual((self.home / 'state/issues' / run.key / 'review-0.json').read_bytes(), original_review)
                result = delivery.trusted_integration(continuation)
                self.assertEqual(result['status'], 'READY_FOR_INTEGRATION')
                # A delivered legacy continuation requires its own final decision.
                receipt_id = 'e' * 64
                receipt_dir = self.home / 'state/enrollments' / receipt_id
                receipt_dir.mkdir(parents=True)
                capability_hash = digest((self.home / 'consumer.json').read_bytes())
                retained = {'proposal_id': receipt_id, 'capability': self.value,
                            'capability_sha256': capability_hash}
                atomic_json(receipt_dir / 'proposal.json', retained)
                atomic_json(receipt_dir / 'approval.json', {'proposal_id': receipt_id,
                    'proposal_sha256': digest(delivery.encode(retained)), 'capability': self.value,
                    'capability_sha256': capability_hash})
                decision = delivery.resolve_mission(continuation, 'accepted', lambda _: True)
                self.assertEqual(decision['continuation'], fingerprint)
                self.assertTrue((continuation.primary_directory / 'resolution.json').exists())
                # A newer active mission must not hide the legacy continuation.
                import copy
                import contextlib
                import io
                newer = copy.deepcopy(self.value)
                newer['mission_id'] = 'a' * 32
                newer_hash = digest(delivery.encode(newer) + b'\n')
                newer_dir = self.home / 'state/enrollments' / ('f' * 64)
                newer_dir.mkdir()
                newer_proposal = {'proposal_id': 'f' * 64, 'capability': newer,
                                  'capability_sha256': newer_hash}
                atomic_json(newer_dir / 'proposal.json', newer_proposal)
                atomic_json(newer_dir / 'approval.json', {'proposal_id': 'f' * 64,
                    'proposal_sha256': digest(delivery.encode(newer_proposal)), 'capability': newer,
                    'capability_sha256': newer_hash})
                atomic_json(self.home / 'consumer.json', newer)
                atomic_json(self.home / 'policy.json', {'consumer_sha256': newer_hash,
                    'mission_approval_sha256': digest((newer_dir / 'approval.json').read_bytes())})
                output = io.StringIO()
                with patch.object(sys, 'argv', ['verification', 'run-status', self.url,
                        '--home', str(self.home), '--runtime', 'synthetic-runtime',
                        '--mission-id', 'legacy', '--continuation-sha256', fingerprint]), \
                        contextlib.redirect_stdout(output):
                    self.assertEqual(delivery.main(), 0)
                historical_status = json.loads(output.getvalue())
                self.assertEqual(historical_status['status'], 'READY_FOR_INTEGRATION')
                self.assertEqual(historical_status['approval_integrity'], 'legacy_receipt_unverified')
                historic = delivery.IssueRun(self.home, self.url, 'synthetic-runtime', historical=True)
                delivery.external_run(historic, fingerprint)
                with self.assertRaisesRegex(ValueError, 'historical_mission_read_only'):
                    delivery.trusted_integration(historic)
                saved = report.read_bytes()
                report.write_bytes(saved + b' changed')
                with self.assertRaisesRegex(ValueError, 'external_review_changed'):
                    historic.status()
                report.write_bytes(saved)
            return
        if scoped:
            self.assertEqual(outcome['status'], 'SCOPED_VERIFIED', outcome.get('reason'))
            self.assertEqual(run.status(), outcome)
            self.assertEqual(outcome['verification']['qualification'], 'scoped')
            if cloud:
                real_run = subprocess.run
                def failed_driver(command, *args, **kwargs):
                    if delivery.TRUSTED_INTEGRATION_DRIVER in command:
                        kwargs['stdout'].write(b'retained stdout')
                        kwargs['stderr'].write(b'retained stderr')
                        if interrupted_integration:
                            raise KeyboardInterrupt()
                        return subprocess.CompletedProcess(command, 1)
                    return real_run(command, *args, **kwargs)
                with patch.object(subprocess, 'run', side_effect=failed_driver):
                    if interrupted_integration:
                        with self.assertRaises(KeyboardInterrupt):
                            delivery.trusted_integration(run)
                    else:
                        with self.assertRaisesRegex(ValueError, 'trusted_integration_failed'):
                            delivery.trusted_integration(run)
                attempts = run.directory / 'integration-attempts'
                first_attempt = next(attempts.iterdir())
                self.assertEqual((first_attempt / 'integration.stdout').read_bytes(), b'retained stdout')
                self.assertEqual((first_attempt / 'integration.stderr').read_bytes(), b'retained stderr')
                if interrupted_integration:
                    self.assertFalse((first_attempt / 'finished.json').exists())
                    with self.assertRaisesRegex(ValueError, 'integration_interrupted_requires_resolution'):
                        delivery.trusted_integration(run)
                    self.assertEqual(len(list(attempts.iterdir())), 1)
                    with self.assertRaisesRegex(ValueError, 'owner_approval_denied'):
                        delivery.reconcile_integration(run, first_attempt.name, lambda _: False)
                    delivery.reconcile_integration(run, first_attempt.name, lambda _: True)
                else:
                    self.assertEqual(json.loads((first_attempt / 'finished.json').read_bytes())['status'], 'failed')
                with self.assertRaisesRegex(ValueError, 'integration_requires_explicit_recovery'):
                    delivery.trusted_integration(run, automatic=True)
                self.assertEqual(len(list(attempts.iterdir())), 1)
                if finished_boundary:
                    write = delivery.atomic_json
                    def interrupt_state(path, value):
                        if path == run.directory / 'state.json' and value.get('status') == 'READY_FOR_INTEGRATION':
                            raise KeyboardInterrupt()
                        return write(path, value)
                    with patch.object(delivery, 'atomic_json', side_effect=interrupt_state):
                        with self.assertRaises(KeyboardInterrupt):
                            delivery.trusted_integration(run)
                    successful = next(p for p in attempts.iterdir() if p != first_attempt)
                    evidence = successful / 'integration.json'
                    saved_evidence = evidence.read_bytes()
                    evidence.write_bytes(saved_evidence + b' ')
                    with self.assertRaisesRegex(ValueError, 'integration_interrupted_requires_resolution'):
                        delivery.trusted_integration(run)
                    evidence.write_bytes(saved_evidence)
                    def no_driver(command, *args, **kwargs):
                        if delivery.TRUSTED_INTEGRATION_DRIVER in command:
                            raise AssertionError('integration replayed')
                        return real_run(command, *args, **kwargs)
                    with patch.object(subprocess, 'run', side_effect=no_driver):
                        outcome = delivery.trusted_integration(run, automatic=True)
                else:
                    with patch.dict(os.environ, {'PATH': '/usr/bin:/bin'}):
                        outcome = delivery.trusted_integration(run)
                self.assertEqual(len(list(attempts.iterdir())), 2)
                self.assertEqual((first_attempt / 'integration.stdout').read_bytes(), b'retained stdout')
                self.assertEqual((first_attempt / 'integration.stderr').read_bytes(), b'retained stderr')
            else:
                outcome = delivery.trusted_integration(run)
            self.assert_delivered(outcome, run)
            output = run.directory / 'integration-attempts' / outcome['integration_attempt'] / 'integration.stdout'
            saved = output.read_bytes()
            output.write_bytes(saved + b'tampered')
            with self.assertRaisesRegex(ValueError, 'integration_evidence_changed'):
                run.status()
            output.write_bytes(saved)
        else:
            self.assert_delivered(outcome, run)
        self.assertNotIn('CONTEXT_SENTINEL', engineer.prompts[0])
        self.assertIn('def select(values)', engineer.prompts[0])
        dependency.write_bytes(dependency.read_bytes() + b'# changed after delivery\n')
        with self.assertRaisesRegex(ValueError, 'stale_execution_evidence'):
            run.status()

    def test_executable_repair_preserves_budget_and_delivers(self):
        wrong = '[value for value in values if value != 0 and value is not None]'
        result, run, engineer, reviewer = self.execute([(self.old, wrong), (wrong, self.good)])
        self.assert_delivered(result, run)
        self.assertEqual(engineer.calls, 2)

    def test_fallback_engineer_repairs_after_primary_repair_fails(self):
        wrong = '[value for value in values if value != 0 and value is not None]'
        still_wrong = '[value for value in values if value is not None][:1]'
        fallback = FallbackEngineer([(still_wrong, self.good)])
        # Without an owner-pinned fallback identity the failed repair stays exhausted.
        engineer = ScriptedEngineer([(self.old, wrong), (wrong, still_wrong)])
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        result = delivery.progress_issue(run, engineer, ScriptedReviewer(), fallback)
        self.assertNotEqual(result['status'], 'READY_FOR_INTEGRATION')
        self.assertEqual(fallback.calls, 0)

    def test_pinned_fallback_engineer_completes_failed_repair(self):
        wrong = '[value for value in values if value != 0 and value is not None]'
        still_wrong = '[value for value in values if value is not None][:1]'
        self.value['fallback_digest'] = FALLBACK
        self.approve()
        engineer = ScriptedEngineer([(self.old, wrong), (wrong, still_wrong)])
        fallback = FallbackEngineer([(still_wrong, self.good)])
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        result = delivery.progress_issue(run, engineer, ScriptedReviewer(), fallback)
        self.assert_delivered(result, run)
        self.assertEqual((engineer.calls, fallback.calls), (2, 1))
        [results] = [path for path in self.home.rglob('results.json') if path.parent.name.endswith('-fb')]
        receipt = json.loads(results.read_text(encoding='utf-8'))
        self.assertEqual([call['model'] for call in receipt['calls']], [lite.FALLBACK_MODEL])
        self.assertEqual(receipt['tasks'][0]['static'], 'pass')
        self.assertTrue((results.parent / 'execution.json').is_file())

    def test_review_repair_rechecks_and_rereviews(self):
        wrong = self.good + '[:2]'
        result, run, engineer, reviewer = self.execute([(self.old, wrong), (wrong, self.good)], True)
        self.assert_delivered(result, run)
        self.assertEqual((engineer.calls, reviewer.calls), (2, 2))
        # The reviewer's counterexample ran offline against the truncating candidate and was confirmed.
        evidence = [json.loads(path.read_text()) for path in self.home.rglob('*.executable-review.json')]
        confirmed = [item for item in evidence if item['decisions'] == [['truncated-output', 'confirmed']]]
        self.assertEqual(len(confirmed), 1)
        self.assertEqual(confirmed[0]['result']['candidate'][0], [False, [1, 2], None])

    def test_unavailable_windows_verifier_dispatches_nothing(self):
        self.value['verification']['kind'] = 'windows-python314'
        self.approve()
        engineer = ScriptedEngineer([])
        reviewer = ScriptedReviewer()
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        with self.assertRaisesRegex(ValueError, 'repository_verifier_unavailable'):
            delivery.progress_issue(run, engineer, reviewer)
        self.assertEqual((engineer.calls, reviewer.calls), (0, 0))
        self.assertFalse(run.directory.exists())

    def test_changed_requirements_dispatch_nothing(self):
        engineer = ScriptedEngineer([])
        reviewer = ScriptedReviewer()
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        with patch.object(delivery.github, 'fetch_issue', return_value={'title': 'Changed', 'body': ''}):
            with self.assertRaisesRegex(ValueError, 'requirements_changed'):
                delivery.progress_issue(run, engineer, reviewer)
        self.assertFalse(run.directory.exists())
        self.assertEqual(engineer.calls, 0)

    def test_stale_review_blocks_delivery(self):
        original = ScriptedReviewer.generate_structured
        def stale(reviewer, prompt, timeout):
            result = original(reviewer, prompt, timeout)
            verdict = json.loads(result['message']['content'])
            verdict['candidate_sha256'] = 'f' * 64
            result['message']['content'] = json.dumps(verdict)
            return result
        with patch.object(ScriptedReviewer, 'generate_structured', stale):
            result, run, engineer, reviewer = self.execute([(self.old, self.good)])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['reason'], 'invalid_review')
        self.assertFalse((self.home / 'worktrees').exists())

    def test_review_evidence_tampering_invalidates_status(self):
        result, run, _, _ = self.execute([(self.old, self.good)])
        self.assert_delivered(result, run)
        atomic_json(run.directory / result['review_record'], {})
        with self.assertRaisesRegex(ValueError, 'delivery_evidence_changed'):
            run.status()

    def test_required_repository_skip_blocks_commit(self):
        (self.root / 'tests/test_skip.py').write_text(
            'import unittest\nclass Unsupported(unittest.TestCase):\n'
            '    @unittest.skip("synthetic mandatory skip")\n'
            '    def test_required(self):\n        pass\n')
        git(self.root, 'add', '--all')
        git(self.root, '-c', 'user.name=Synthetic Fixture', '-c', 'user.email=fixture@example.test',
            '-c', 'core.hooksPath=NUL', '-c', 'commit.gpgSign=false', 'commit', '-qm', 'Synthetic skip')
        self.value['baseline'] = git(self.root, 'rev-parse', 'HEAD').decode().strip()
        self.value['baseline_inventory_sha256'] = digest(consumer.encode({
            p: digest(b) for p, b in delivery.repository_files(self.root, self.value['baseline']).items()}))
        self.value['verification']['expected_tests'] = 3
        self.approve()
        result, _, _, reviewer = self.execute([(self.old, self.good)])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['reason'], 'ordinary_repository_check_failed')
        self.assertEqual(reviewer.calls, 0)

    def test_interrupted_commit_is_reconciled_without_model_or_second_commit(self):
        original = delivery.git
        def interrupted(root, *args):
            result = original(root, *args)
            if 'commit' in args and Path(root).is_relative_to(self.home / 'worktrees'):
                raise SystemExit('synthetic process termination after commit')
            return result
        engineer = ScriptedEngineer([(self.old, self.good)])
        reviewer = ScriptedReviewer()
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        with patch.object(delivery, 'git', interrupted), self.assertRaises(SystemExit):
            delivery.progress_issue(run, engineer, reviewer)
        self.assertEqual(run.status()['status'], 'commit_prepared')
        result = delivery.progress_issue(run, engineer, reviewer)
        self.assert_delivered(result, run)
        self.assertEqual((engineer.calls, reviewer.calls), (1, 1))

    def test_prepared_but_unstarted_commit_resumes_once(self):
        original = delivery.git
        def interrupted(root, *args):
            if 'commit' in args and Path(root).is_relative_to(self.home / 'worktrees'):
                raise SystemExit('synthetic termination before commit')
            return original(root, *args)
        engineer = ScriptedEngineer([(self.old, self.good)])
        reviewer = ScriptedReviewer()
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        with patch.object(delivery, 'git', interrupted), self.assertRaises(SystemExit):
            delivery.progress_issue(run, engineer, reviewer)
        result = delivery.progress_issue(run, engineer, reviewer)
        self.assert_delivered(result, run)
        self.assertEqual((engineer.calls, reviewer.calls), (1, 1))

    def test_secret_proposal_never_reaches_commit(self):
        secret = 'ghp_' + 'A' * 36
        replacement = "'"+secret+"'"
        result, _, _, reviewer = self.execute([(self.old, replacement)] * 2)
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(reviewer.calls, 0)
        self.assertFalse((self.home / 'worktrees').exists())

    def test_unexpected_materialized_file_blocks_commit(self):
        import lite_profiles
        original = lite_profiles.scoped_path
        def injected(root, name, *args, **kwargs):
            if Path(root).is_relative_to(self.home / 'worktrees'):
                (Path(root) / 'unexpected.txt').write_text('synthetic')
            return original(root, name, *args, **kwargs)
        with patch.object(lite_profiles, 'scoped_path', injected):
            result, _, _, _ = self.execute([(self.old, self.good)])
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['reason'], 'unexpected_candidate_path')

    def test_running_effect_blocks_replay(self):
        engineer = ScriptedEngineer([])
        reviewer = ScriptedReviewer()
        run = delivery.IssueRun(self.home, self.url, 'synthetic-runtime')
        with delivery.configuration(self.home, self.value):
            approval = delivery.admitted(self.url, self.value)
        run.directory.mkdir(parents=True)
        atomic_json(run.directory / 'state.json', {
            'url': self.url, 'runtime': 'synthetic-runtime', 'status': 'running',
            'admission': approval,
            'capability_sha256': digest((self.home / 'consumer.json').read_bytes())})
        result = delivery.progress_issue(run, engineer, reviewer)
        self.assertEqual(result['reason'], 'interrupted_effect_completion_unknown')
        self.assertEqual((engineer.calls, reviewer.calls), (0, 0))

    def test_repository_only_failure_uses_single_executable_repair(self):
        path = self.root / 'tests/test_existing.py'
        path.write_text(path.read_text().replace('select([3,3]), [3,3]', 'select([3,3,3]), [3,3,3]'))
        git(self.root, 'add', '--all')
        git(self.root, '-c', 'user.name=Synthetic Fixture', '-c', 'user.email=fixture@example.test',
            '-c', 'core.hooksPath=NUL', '-c', 'commit.gpgSign=false',
            'commit', '-qm', 'Synthetic repository assertion')
        self.value['baseline'] = git(self.root, 'rev-parse', 'HEAD').decode().strip()
        self.value['baseline_inventory_sha256'] = digest(consumer.encode({
            p: digest(b) for p, b in delivery.repository_files(self.root, self.value['baseline']).items()}))
        self.approve()
        wrong = self.good + '[:2]'
        result, run, engineer, reviewer = self.execute([(self.old, wrong), (wrong, self.good)])
        self.assert_delivered(result, run)
        self.assertEqual((engineer.calls, reviewer.calls), (2, 1))

    def test_fake_success_print_does_not_pass_focused_checks(self):
        wrong = "(print('verified_tests=2'), " + self.good + ")[1]"
        result, _, _, reviewer = self.execute([(self.old, wrong)] * 3)
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(reviewer.calls, 0)

    def test_altered_delivery_commit_invalidates_status(self):
        result, run, _, _ = self.execute([(self.old, self.good)])
        self.assert_delivered(result, run)
        worktree = Path(result['worktree'])
        (worktree / 'unexpected.txt').write_text('synthetic change')
        with self.assertRaisesRegex(ValueError, 'delivery_commit_changed'):
            run.status()


class CompletionRecordTests(unittest.TestCase):
    @unittest.skipUnless(sys.version_info[:2] == (3, 14), 'trusted integration requires Python 3.14')
    def test_completion_record_matrix(self):
        from copy import deepcopy
        from types import SimpleNamespace
        from unittest.mock import Mock

        cases = ('valid_success', 'valid_failure', 'pass_as_failed', 'failed_zero', 'failed_boolean',
                 'failed_missing_exit', 'failed_extra_field', 'failed_success_evidence', 'unknown_status',
                 'started_hash_changed', 'state_binding_changed', 'legacy_failure', 'output_changed',
                 'missing_output', 'unknown_file', 'malformed_finished', 'missing_finished',
                 'success_nonzero', 'success_missing_binding', 'success_evidence_changed')
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                directory = home / 'state/issues/fixture'
                directory.mkdir(parents=True)
                state = {'status': 'SCOPED_VERIFIED', 'worktree': str(home / 'work'),
                         'candidate_sha256': 'a' * 64, 'commit': 'b' * 40, 'expected_tree': 'c' * 40}
                atomic_json(directory / 'state.json', state)
                run = SimpleNamespace(home=home, directory=directory, runtime='runtime',
                                      status=lambda: deepcopy(state), require_active=lambda _: None)
                attempt = directory / 'integration-attempts' / ('d' * 32)
                attempt.mkdir(parents=True)
                started = {'schema': 1, 'attempt': attempt.name, 'candidate_sha256': state['candidate_sha256'],
                           'commit': state['commit'], 'capability_sha256': 'e' * 64,
                           'tree': state['expected_tree'], 'state_sha256': digest((directory / 'state.json').read_bytes()),
                           'time': 'synthetic'}
                if case == 'state_binding_changed':
                    started['state_sha256'] = '0' * 64
                if case == 'legacy_failure':
                    del started['state_sha256']
                atomic_json(attempt / 'started.json', started)
                stdout, stderr = b'stdout', b'stderr'
                (attempt / 'integration.stdout').write_bytes(stdout)
                (attempt / 'integration.stderr').write_bytes(stderr)
                profile = {'kind': 'python314-unittest-scoped', 'test_ids': ['test.synthetic'], 'allowed_skips': {}}
                evidence = {'status': 'pass', 'commit': state['commit'], 'tree': state['expected_tree'],
                            'capability_sha256': 'e' * 64,
                            'configuration_sha256': digest(consumer.encode(profile)),
                            'driver_sha256': digest(delivery.TRUSTED_INTEGRATION_DRIVER.encode()),
                            'python': sys.version, 'tests': 1, 'allowed_skips': {},
                            'authority': 'trusted local operator; host Docker daemon accessible',
                            'stdout_sha256': digest(stdout), 'stderr_sha256': digest(stderr)}
                success = case in ('valid_success', 'pass_as_failed', 'success_nonzero',
                                   'success_missing_binding', 'success_evidence_changed')
                finished = {'status': 'pass' if success else 'failed', 'exit_code': 0 if success else 1,
                            'started_sha256': digest((attempt / 'started.json').read_bytes()),
                            'stdout_sha256': digest(stdout), 'stderr_sha256': digest(stderr)}
                if success or case == 'failed_success_evidence':
                    atomic_json(attempt / 'integration.json', evidence)
                if success:
                    finished['integration_sha256'] = digest((attempt / 'integration.json').read_bytes())
                if case == 'pass_as_failed': finished['status'] = 'failed'
                if case == 'failed_zero': finished['exit_code'] = 0
                if case == 'failed_boolean': finished['exit_code'] = True
                if case == 'failed_missing_exit': del finished['exit_code']
                if case == 'failed_extra_field': finished['extra'] = True
                if case == 'unknown_status': finished['status'] = 'unknown'
                if case == 'started_hash_changed': finished['started_sha256'] = '0' * 64
                if case == 'output_changed': (attempt / 'integration.stdout').write_bytes(b'tampered')
                if case == 'missing_output': (attempt / 'integration.stdout').unlink()
                if case == 'unknown_file': (attempt / 'unexpected').write_bytes(b'x')
                if case == 'success_nonzero': finished['exit_code'] = 1
                if case == 'success_missing_binding': del finished['integration_sha256']
                if case == 'success_evidence_changed': (attempt / 'integration.json').write_bytes(b'{}\n')
                if case == 'malformed_finished':
                    (attempt / 'finished.json').write_bytes(b'{')
                elif case != 'missing_finished':
                    atomic_json(attempt / 'finished.json', finished)
                with patch.object(delivery, 'capability', return_value=({}, 'e' * 64)), \
                        patch.object(delivery, 'check_profile', return_value=profile), \
                        patch.object(delivery, 'delivery_report'), \
                        patch.object(subprocess, 'run', side_effect=RuntimeError('checkout reached')) as execute:
                    if case == 'valid_success':
                        self.assertEqual(delivery.trusted_integration(run)['status'], 'READY_FOR_INTEGRATION')
                        execute.assert_not_called()
                        self.assertEqual(list(attempt.parent.iterdir()), [attempt])
                    elif case == 'valid_failure':
                        with self.assertRaisesRegex(RuntimeError, 'checkout reached'):
                            delivery.trusted_integration(run)
                        self.assertEqual(len(list(attempt.parent.iterdir())), 2)
                        self.assertEqual(execute.call_count, 1)
                    else:
                        reason = ('integration_interrupted_requires_resolution' if case in
                                  ('success_evidence_changed', 'missing_finished')
                                  else 'integration_completion_invalid')
                        with patch.object(delivery, 'TemporaryDirectory', side_effect=AssertionError('new attempt')):
                            with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
                                delivery.trusted_integration(run)
                        execute.assert_not_called()
                        self.assertEqual(list(attempt.parent.iterdir()), [attempt])


class SandboxBoundaryTests(unittest.TestCase):
    def run_runner(self, cleanup=0, network='none'):
        container = 'a' * 64
        inspection = {'Id': container, 'Image': consumer.IMAGE, 'Mounts': [],
                      'Config': {'User': '65534:65534', 'Env': []},
                      'HostConfig': {'NetworkMode': network, 'Privileged': False,
                                     'CapDrop': ['ALL'], 'PidsLimit': 128, 'Memory': 512 * 1024 * 1024,
                                     'SecurityOpt': ['no-new-privileges']}}
        calls = []
        def execute(args, **kwargs):
            calls.append(args)
            operation = args[1]
            image = {'Id': consumer.IMAGE, 'Os': 'linux', 'Architecture': 'amd64',
                     'Config': {'Env': []}}
            output = {'image': json.dumps([image]).encode(),
                      'create': container.encode(), 'inspect': json.dumps([inspection]).encode(),
                      'wait': b'0'}.get(operation, b'')
            return subprocess.CompletedProcess(args, cleanup if operation == 'rm' else 0,
                                               output, b'')
        with patch.object(consumer.subprocess, 'run', execute):
            result = consumer.offline(Path('synthetic-snapshot'), 'check')
        return result, calls

    def test_actual_flags_and_created_container_cleanup(self):
        result, calls = self.run_runner()
        self.assertEqual(result[0], 0)
        create = next(call for call in calls if call[1] == 'create')
        self.assertIn('--pull', create)
        self.assertEqual(create[create.index('--pull') + 1], 'never')
        self.assertEqual(create[create.index('--network') + 1], 'none')
        self.assertNotIn('--mount', create)
        self.assertNotIn('-v', create)
        self.assertEqual(calls[-1][-1], 'a' * 64)

    def test_cleanup_failure_blocks_acceptance(self):
        with self.assertRaisesRegex(ValueError, 'offline_cleanup_failed'):
            self.run_runner(cleanup=1)

    def test_inspected_network_mismatch_blocks_acceptance(self):
        with self.assertRaisesRegex(ValueError, 'offline_isolation_verification_failed'):
            self.run_runner(network='bridge')

    def test_review_context_reserves_generation_before_dispatch(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            (store / 'candidate').mkdir()
            patch_bytes = b'synthetic patch'
            (store / 'candidate/candidate.patch').write_bytes(patch_bytes)
            task = SimpleNamespace(spec={'requirement': 'x' * 7000},
                                   selector={'compatibility': []})
            receipt = {'candidate_sha256': digest(patch_bytes), 'run_id': 'candidate'}
            client = Mock()
            with patch.object(lite, 'STORE', store):
                with self.assertRaisesRegex(ValueError, 'review_context_too_large'):
                    task.spec.update(source='example.py', symbol='select')
                    delivery.review_candidate(task, receipt, {}, {'review': {'digest': REVIEWER}}, client)
            client.generate_structured.assert_not_called()


if __name__ == '__main__':
    unittest.main()
