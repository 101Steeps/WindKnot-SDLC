"""Pure projection tests; these synthetic rows are not qualification evidence."""
import sys
import importlib
import os
import shutil
import types
from tempfile import TemporaryDirectory
from contextlib import nullcontext
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'integrations'))
import qualification
import windknot_verification as verification
from windknot_store import atomic_json, digest


class QualificationProjectionTests(unittest.TestCase):
    def setUp(self):
        self.state = {
            'candidate_sha256': 'a' * 64,
            'verification': {'checks': [
                {'check': 'standalone-red', 'exit_code': 0, 'tests': 1,
                 'stdout_sha256': '1' * 64, 'stderr_sha256': '2' * 64},
                {'check': 'standalone-green', 'exit_code': 0, 'tests': 1,
                 'stdout_sha256': '3' * 64, 'stderr_sha256': '4' * 64}]},
            'security': {'scan': 'pass', 'history_scan': 'pass', 'diff_sha256': '5' * 64,
                         'rules_sha256': '6' * 64, 'stdout_sha256': '7' * 64,
                         'stderr_sha256': '8' * 64},
            'status': 'SCOPED_VERIFIED', 'commit': 'e' * 40, 'expected_tree': 'f' * 40,
        }
        self.context = {'security_sha256': '9' * 64, 'provenance_sha256': 'a' * 64,
                        'review_evidence_sha256': 'b' * 64,
                        'reviewer_context': 'review-opaque-001',
                        'implementer_context': 'engineering-run-001',
                        'verification_sha256': 'c' * 64,
                        'candidate_sha256': 'a' * 64, 'commit': 'e' * 40, 'tree': 'f' * 40}
        self.provenance = {'execution': 'executable_pass', 'candidate_sha256': 'a' * 64}
        self.context['verification_sha256'] = qualification._digest(qualification._encode(self.state['verification']))
        self.context['security_sha256'] = qualification._digest(qualification._encode(self.state['security']))
        self.context['provenance_sha256'] = qualification._digest(qualification._encode(self.provenance))

    def test_projects_only_exact_revalidated_checks_and_context_handles(self):
        checks = qualification.build_checks(
            ['standalone-red', 'standalone-green', 'security', 'provenance', 'independent_review'],
            self.state, self.context, self.provenance)
        self.assertEqual(set(checks), {'standalone-red', 'standalone-green', 'security',
                                       'provenance', 'independent_review'})
        self.assertEqual(checks['independent_review']['reviewer'], 'review-context:review-opaque-001')
        self.assertEqual(checks['independent_review']['implementer'],
                         'engineering-run:engineering-run-001')
        self.assertNotEqual(checks['independent_review']['reviewer'],
                            checks['independent_review']['implementer'])

    def test_unittest_maps_to_validated_repository_row(self):
        self.state['verification']['checks'].append(
            {'check': 'repository', 'exit_code': 0, 'tests': 42,
             'stdout_sha256': 'd' * 64, 'stderr_sha256': 'e' * 64})
        self.context['verification_sha256'] = qualification._digest(
            qualification._encode(self.state['verification']))
        checks = qualification.build_checks(['unittest'], self.state, self.context, self.provenance)
        self.assertEqual(checks['unittest']['outcome'], 'pass')

    def test_unittest_uses_bound_trusted_integration_when_profile_is_scoped(self):
        self.state['verification']['checks'] = [
            row for row in self.state['verification']['checks'] if row['check'] != 'repository']
        self.state.update(status='READY_FOR_INTEGRATION', integration_sha256='d' * 64)
        checks = qualification.build_checks(['unittest'], self.state, self.context, self.provenance)
        self.assertNotEqual(checks['unittest']['evidence_sha256'], 'd' * 64)

    def test_unsupported_policy_check_fails_closed(self):
        with self.assertRaisesRegex(ValueError, 'qualification_evidence_missing_or_stale'):
            qualification.build_checks(['unmapped-check'], self.state, self.context, self.provenance)

    def test_failed_or_malformed_check_fails_closed(self):
        self.state['verification']['checks'][0]['exit_code'] = 1
        with self.assertRaisesRegex(ValueError, 'qualification_evidence_missing_or_stale'):
            qualification.build_checks(['standalone-red'], self.state, self.context, self.provenance)

    def test_boolean_exit_code_is_not_a_pass(self):
        self.state['verification']['checks'][0]['exit_code'] = True
        with self.assertRaisesRegex(ValueError, 'qualification_evidence_missing_or_stale'):
            qualification.build_checks(['standalone-red'], self.state, self.context, self.provenance)

    def test_duplicate_or_malformed_check_ids_fail_closed(self):
        for requested in (['standalone-red', 'standalone-red'], ['Standalone-red']):
            with self.subTest(requested=requested):
                with self.assertRaisesRegex(ValueError, 'qualification_evidence_missing_or_stale'):
                    qualification.build_checks(requested, self.state, self.context, self.provenance)

    def test_same_operational_context_cannot_satisfy_independence(self):
        self.context['reviewer_context'] = self.context['implementer_context']
        with self.assertRaisesRegex(ValueError, 'qualification_evidence_missing_or_stale'):
            qualification.build_checks(['independent_review'], self.state, self.context, self.provenance)

    def test_provenance_must_bind_the_verified_candidate(self):
        self.provenance['candidate_sha256'] = 'd' * 64
        with self.assertRaisesRegex(ValueError, 'qualification_evidence_missing_or_stale'):
            qualification.build_checks(['provenance'], self.state, self.context, self.provenance)

    def binding_fixture(self, root):
        run = type('Run', (), {})()
        run.home = Path(root)
        run.directory = Path(root) / 'issues' / ('a' * 64)
        run.directory.mkdir(parents=True)
        run.url = 'https://github.com/example/repo/issues/7'
        run.mission_id = 'b' * 32
        run.runtime = 'c' * 64
        scope_record = {'approved_scope': 'slice-7'}
        admission = {'url': run.url, 'repository': 'example/repo', 'scope': 'slice-7',
                     'requirements_sha256': '1' * 64, 'baseline': 'd' * 40,
                     'admission_sha256': digest(verification.consumer.encode(scope_record))}
        state = {'url': run.url, 'runtime': run.runtime, 'capability_sha256': '3' * 64,
                 'admission': admission, 'candidate_sha256': '4' * 64,
                 'commit': '5' * 40, 'expected_tree': '6' * 40,
                 'verification': {'checks': [{'check': 'unittest'}]},
                 'security': {'scan': 'pass', 'history_scan': 'pass'},
                 'provenance_run': 'run-7', 'review': {'candidate_sha256': '4' * 64,
                                                        'verdict': 'accept'},
                 'review_record': 'review-0.json'}
        value = {'baseline': 'd' * 40,
                 'review': {'kind': 'local', 'fresh_context': True, 'digest': '7' * 64,
                            'qualification_sha256': '8' * 64}}
        prompt = b'{"candidate_sha256":"4"}'
        response = b'{"candidate_sha256":"4","findings":[],"verdict":"accept"}'
        prompt_hash, response_hash = digest(prompt), digest(response)
        review = {'verdict': state['review'],
                  'usage': {'review_context_id': '9' * 32, 'prompt_sha256': prompt_hash,
                            'response_sha256': response_hash, 'model_digest': '7' * 64,
                            'observed_identity': {'digest': '7' * 64}},
                  'implementation_context_id': 'run-7',
                  'review_profile_sha256': digest(verification.consumer.encode(value['review'])),
                  'verification': state['verification']}
        atomic_json(run.directory / 'review-0.json', review)
        review_hash = digest((run.directory / 'review-0.json').read_bytes())
        store = Path(root) / 'lite'
        artifacts = store / '_reviews'
        artifacts.mkdir(parents=True)
        (artifacts / (prompt_hash + '.prompt.json')).write_bytes(prompt)
        (artifacts / (response_hash + '.response.json')).write_bytes(response)
        provenance = {'execution': 'executable_pass', 'candidate_sha256': state['candidate_sha256']}
        binding = {'schema': 1, 'issue_url': run.url, 'mission_id': run.mission_id,
                   'runtime': run.runtime, 'capability_sha256': state['capability_sha256'],
                   'admission_sha256': digest(verification.consumer.encode(admission)),
                   'requirements_sha256': admission['requirements_sha256'],
                   'scope_sha256': digest(verification.consumer.encode({'scope': 'slice-7'})),
                   'candidate_sha256': state['candidate_sha256'], 'commit': state['commit'],
                   'tree': state['expected_tree'],
                   'verification_sha256': digest(verification.consumer.encode(state['verification'])),
                   'security_sha256': digest(verification.consumer.encode(state['security'])),
                   'provenance_run': 'run-7',
                   'provenance_sha256': digest(verification.consumer.encode(provenance)),
                   'review_profile_sha256': digest(verification.consumer.encode(value['review'])),
                   'implementer_context': 'run-7', 'reviewer_context': '9' * 32,
                   'review_prompt_sha256': prompt_hash, 'review_response_sha256': response_hash,
                   'review_evidence_sha256': review_hash}
        atomic_json(run.directory / 'qualification-context.json', binding)
        state['qualification_context_sha256'] = digest(
            (run.directory / 'qualification-context.json').read_bytes())
        return run, state, value, store, provenance, scope_record

    def test_binding_revalidates_scope_provenance_and_saved_review_bytes(self):
        with TemporaryDirectory() as temporary:
            run, state, value, store, provenance, scope_record = self.binding_fixture(temporary)
            spec = {'scope': 'slice-7'}
            with patch.object(verification, 'admitted', return_value=state['admission']), \
                 patch.object(verification.github, 'issue_identity', return_value=('example/repo', 7)), \
                 patch.object(verification.github, 'canonical_issue_url', return_value=run.url), \
                 patch.object(verification.github, 'registration', return_value={
                     'repository': 'example/repo', 'issues': {'7': {'scopes': ['slice-7'],
                         'requirements_sha256': state['admission']['requirements_sha256']}}}), \
                 patch.object(verification.policy, 'context', return_value=(scope_record, spec)), \
                 patch.object(verification.lite, 'resume', return_value=provenance), \
                 patch.object(verification.lite, 'STORE', store):
                binding = verification.validate_qualification_context(run, state, value)
            self.assertEqual(binding['scope_sha256'], digest(verification.consumer.encode(spec)))

    def test_historical_binding_uses_status_validated_baseline_receipt(self):
        with TemporaryDirectory() as temporary:
            run, state, value, store, provenance, _ = self.binding_fixture(temporary)
            run.historical = True
            spec = {'scope': 'slice-7'}
            with patch.object(verification, 'admitted', return_value=state['admission']), \
                 patch.object(verification.github, 'issue_identity', return_value=('example/repo', 7)), \
                 patch.object(verification.github, 'canonical_issue_url', return_value=run.url), \
                 patch.object(verification.github, 'registration', return_value={
                     'repository': 'example/repo', 'issues': {'7': {'scopes': ['slice-7'],
                         'requirements_sha256': state['admission']['requirements_sha256']}}}), \
                 patch.object(verification.policy, 'repository_policy', return_value={'scopes': {}}), \
                 patch.object(verification.policy, 'scope_policy', return_value=spec), \
                 patch.object(verification.policy, 'context', side_effect=AssertionError('live root context')), \
                 patch.object(verification.lite, 'resume', side_effect=AssertionError('replay current root')), \
                 patch.object(verification.lite, 'STORE', store):
                result = verification.validate_qualification_context(
                    run, state, value, provenance=provenance)
            self.assertEqual(result['scope_sha256'], digest(verification.consumer.encode(spec)))

    def test_stale_scope_provenance_or_review_file_blocks_binding(self):
        with TemporaryDirectory() as temporary:
            run, state, value, store, provenance, scope_record = self.binding_fixture(temporary)
            bad_scope = {'scope': 'different'}
            with patch.object(verification, 'admitted', return_value=state['admission']), \
                 patch.object(verification.github, 'issue_identity', return_value=('example/repo', 7)), \
                 patch.object(verification.github, 'canonical_issue_url', return_value=run.url), \
                 patch.object(verification.github, 'registration', return_value={
                     'repository': 'example/repo', 'issues': {'7': {'scopes': ['slice-7'],
                         'requirements_sha256': state['admission']['requirements_sha256']}}}), \
                 patch.object(verification.policy, 'context', return_value=(scope_record, bad_scope)), \
                 patch.object(verification.lite, 'resume', return_value=provenance), \
                 patch.object(verification.lite, 'STORE', store):
                with self.assertRaisesRegex(ValueError, 'qualification_context_changed'):
                    verification.validate_qualification_context(run, state, value)

    def test_review_model_must_match_owner_pinned_profile(self):
        for field in ('model_digest', 'observed_identity'):
            with self.subTest(field=field), TemporaryDirectory() as temporary:
                run, state, value, store, provenance, scope_record = self.binding_fixture(temporary)
                review_path = run.directory / 'review-0.json'
                review = verification.document(review_path)[0]
                review['usage'][field] = ('f' * 64 if field == 'model_digest'
                                          else {'digest': 'f' * 64})
                atomic_json(review_path, review)
                binding_path = run.directory / 'qualification-context.json'
                binding = verification.document(binding_path)[0]
                binding['review_evidence_sha256'] = digest(review_path.read_bytes())
                atomic_json(binding_path, binding)
                state['qualification_context_sha256'] = digest(binding_path.read_bytes())
                spec = {'scope': 'slice-7'}
                with patch.object(verification, 'admitted', return_value=state['admission']), \
                     patch.object(verification.github, 'issue_identity', return_value=('example/repo', 7)), \
                     patch.object(verification.github, 'canonical_issue_url', return_value=run.url), \
                     patch.object(verification.github, 'registration', return_value={
                         'repository': 'example/repo', 'issues': {'7': {'scopes': ['slice-7'],
                             'requirements_sha256': state['admission']['requirements_sha256']}}}), \
                     patch.object(verification.policy, 'context', return_value=(scope_record, spec)), \
                     patch.object(verification.lite, 'resume', return_value=provenance), \
                     patch.object(verification.lite, 'STORE', store):
                    with self.assertRaisesRegex(ValueError, 'qualification_context_changed'):
                        verification.validate_qualification_context(run, state, value)
            spec = {'scope': 'slice-7'}
            altered = {**provenance, 'candidate_sha256': 'a' * 64}
            with patch.object(verification, 'admitted', return_value=state['admission']), \
                 patch.object(verification.github, 'issue_identity', return_value=('example/repo', 7)), \
                 patch.object(verification.github, 'canonical_issue_url', return_value=run.url), \
                 patch.object(verification.github, 'registration', return_value={
                     'repository': 'example/repo', 'issues': {'7': {'scopes': ['slice-7'],
                         'requirements_sha256': state['admission']['requirements_sha256']}}}), \
                 patch.object(verification.policy, 'context', return_value=(scope_record, spec)), \
                 patch.object(verification.lite, 'resume', return_value=altered), \
                 patch.object(verification.lite, 'STORE', store):
                with self.assertRaisesRegex(ValueError, 'qualification_context_changed'):
                    verification.validate_qualification_context(run, state, value)
        with TemporaryDirectory() as temporary:
            run, state, value, store, provenance, scope_record = self.binding_fixture(temporary)
            prompt = next((store / '_reviews').glob('*.prompt.json'))
            prompt.write_bytes(b'{"candidate_sha256":"stale"}')
            spec = {'scope': 'slice-7'}
            with patch.object(verification, 'admitted', return_value=state['admission']), \
                 patch.object(verification.github, 'issue_identity', return_value=('example/repo', 7)), \
                 patch.object(verification.github, 'canonical_issue_url', return_value=run.url), \
                 patch.object(verification.github, 'registration', return_value={
                     'repository': 'example/repo', 'issues': {'7': {'scopes': ['slice-7'],
                         'requirements_sha256': state['admission']['requirements_sha256']}}}), \
                 patch.object(verification.policy, 'context', return_value=(scope_record, spec)), \
                 patch.object(verification.lite, 'resume', return_value=provenance), \
                 patch.object(verification.lite, 'STORE', store):
                with self.assertRaisesRegex(ValueError, 'qualification_context_changed'):
                    verification.validate_qualification_context(run, state, value)

    def test_changed_or_missing_binding_document_fails_closed(self):
        with TemporaryDirectory() as temporary:
            run, state, value, _, _, _ = self.binding_fixture(temporary)
            path = run.directory / 'qualification-context.json'
            path.write_bytes(path.read_bytes().replace(b'run-7', b'run-8'))
            with self.assertRaisesRegex(ValueError, 'qualification_context_changed'):
                verification.validate_qualification_context(run, state, value)
        with TemporaryDirectory() as temporary:
            run, state, value, _, _, _ = self.binding_fixture(temporary)
            (run.directory / 'qualification-context.json').unlink()
            with self.assertRaisesRegex(ValueError, 'qualification_context_changed'):
                verification.validate_qualification_context(run, state, value)

    def test_positive_adapter_path_accepts_canonical_scope_with_runtime_inputs_overlay(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            home = root / 'home'
            (home / 'integrations').mkdir(parents=True)
            scripts = root / 'trusted-scripts'
            scripts.mkdir()
            candidate = root / 'candidate'
            candidate.mkdir()
            adapter_file = home / 'integrations' / 'qualification.py'
            adapter_file.write_text('', encoding='ascii')
            issue_url = 'https://github.com/example/repo/issues/7'
            identity = {'commit': 'e' * 40, 'source_sha256': 'f' * 64}
            capability_sha = '1' * 64
            capability = {'mission_id': '2' * 32, 'review': {'kind': 'local', 'digest': '3' * 64}}
            scope_spec = {'source': 'example.py', 'symbol': 'select'}
            task_spec = {**scope_spec,
                         'inputs': {'example.py': {'role': 'production', 'sha256': '4' * 64}}}
            state = {'status': 'READY_FOR_INTEGRATION', 'runtime': identity['source_sha256'],
                     'capability_sha256': capability_sha, 'qualification_context_sha256': '5' * 64,
                     'candidate_sha256': '6' * 64, 'commit': identity['commit'],
                     'expected_tree': '7' * 40, 'provenance_run': 'run-7',
                     'admission': {'requirements_sha256': '8' * 64},
                     'verification': {'checks': []}, 'security': {'scan': 'pass'}}
            binding = {'review_profile_sha256': qualification._digest(
                           qualification._encode(capability['review'])),
                       'issue_url': issue_url, 'requirements_sha256': '8' * 64,
                       'scope_sha256': qualification._digest(qualification._encode(scope_spec)),
                       'candidate_sha256': state['candidate_sha256'], 'provenance_run': 'run-7',
                       'verification_sha256': qualification._digest(
                           qualification._encode(state['verification'])),
                       'security_sha256': qualification._digest(qualification._encode(state['security']))}
            receipt = {'run_id': 'run-7', 'candidate_sha256': state['candidate_sha256']}
            provenance = {'execution': 'executable_pass', 'candidate_sha256': state['candidate_sha256']}
            policy_bytes = b'{"required_checks":["unittest"]}'
            (home / 'policy.json').write_bytes(policy_bytes)
            (scripts / 'windknot_verification.py').write_text(f'''
import json
from contextlib import contextmanager
from pathlib import Path
IDENTITY = {identity!r}
CANDIDATE = {str(candidate)!r}
CAPABILITY = {capability!r}
CAPABILITY_SHA = {capability_sha!r}
ISSUE_URL = {issue_url!r}
STATE = {state!r}
BINDING = {binding!r}
TASK_SPEC = {task_spec!r}
RECEIPT = {receipt!r}
PROVENANCE = {provenance!r}
class Consumer:
    @staticmethod
    def encode(value):
        return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
consumer = Consumer()
class Store:
    def __init__(self, home): pass
    def load(self, *args): return IDENTITY, Path(CANDIDATE)
def document(path):
    raw = Path(path).read_bytes()
    return json.loads(raw), __import__('hashlib').sha256(raw).hexdigest()
def capability(home, runtime): return CAPABILITY, CAPABILITY_SHA
def active_issue(capability): return ISSUE_URL
class IssueRun:
    def __init__(self, home, url, runtime, mission_id): pass
    def status(self): return STATE
def validate_qualification_context(run, state, capability):
    assert BINDING['scope_sha256'] == __import__('hashlib').sha256(consumer.encode({scope_spec!r})).hexdigest()
    return BINDING
@contextmanager
def configuration(home, capability): yield
class Lite:
    def resume(self, run_id): return PROVENANCE
lite = Lite()
def revalidate_scoped_candidate(run, capability, state):
    return type('Task', (), {{'spec': TASK_SPEC}})(), RECEIPT, None
''',encoding='utf-8')
            owner_policy = {'required_checks': ['unittest']}
            expected_checks = sorted(set(owner_policy['required_checks']) |
                                     {'security', 'provenance', 'independent_review'})
            self.assertNotEqual(qualification._digest(qualification._encode(task_spec)),
                                binding['scope_sha256'])
            request = {'schema': 1, 'mode': 'test', 'identity': identity,
                       'source': str(candidate),
                       'policy_sha256': qualification._digest(policy_bytes),
                       'required_checks': expected_checks}
            checks = {name: {'outcome': 'pass', 'evidence_sha256': 'a' * 64}
                      for name in expected_checks}
            with patch.object(qualification, '__file__', str(adapter_file)), \
                 patch.object(qualification, '__trusted_scripts__', scripts, create=True), \
                 patch.object(qualification, '_verify_trusted_bundle'), \
                 patch.object(qualification, '_trusted_modules', side_effect=lambda *a, **k: nullcontext()), \
                 patch.object(qualification, 'build_checks', return_value=checks):
                result = qualification.verify(request)
            self.assertEqual(result['checks'], checks)
            self.assertEqual(result['identity'], identity)

    def test_adapter_rejects_malformed_runtime_request_before_file_access(self):
        with self.assertRaisesRegex(ValueError, 'qualification_evidence_missing_or_stale'):
            qualification.verify({'schema': 1, 'mode': 'test'})

    def test_trusted_import_ignores_poisoned_cached_local_dependency(self):
        with TemporaryDirectory() as temporary:
            scripts = Path(temporary) / 'scripts'
            scripts.mkdir()
            (scripts / 'local_dep.py').write_text('VALUE = "candidate"\n', encoding='ascii')
            (scripts / 'local_entry.py').write_text('import local_dep\nVALUE = local_dep.VALUE\n', encoding='ascii')
            poisoned = types.ModuleType('local_dep')
            poisoned.__file__ = '/untrusted/installed/local_dep.py'
            poisoned.VALUE = 'installed'
            previous = sys.modules.get('local_dep')
            sys.modules['local_dep'] = poisoned
            try:
                with qualification._trusted_modules(scripts, verify_bundle=False):
                    loaded = importlib.import_module('local_entry')
                    self.assertEqual(loaded.VALUE, 'candidate')
                    self.assertEqual(Path(sys.modules['local_dep'].__file__).resolve(),
                                     (scripts / 'local_dep.py').resolve())
            finally:
                sys.modules.pop('local_entry', None)
                if previous is None:
                    sys.modules.pop('local_dep', None)
                else:
                    sys.modules['local_dep'] = previous

    def make_trusted_bundle(self, root):
        bundle = Path(root) / 'qualification-runtime'
        bundle.mkdir()
        for name in qualification.TRUSTED_MODULE_SHA256:
            shutil.copyfile(ROOT / 'scripts' / name, bundle / name)
        return bundle

    def test_trusted_bundle_requires_exact_hash_bound_regular_files(self):
        with TemporaryDirectory() as temporary:
            bundle = self.make_trusted_bundle(temporary)
            qualification._verify_trusted_bundle(bundle)
            (bundle / 'unexpected.py').write_text('raise RuntimeError\n', encoding='ascii')
            with self.assertRaisesRegex(ValueError, 'qualification_runtime_bundle_invalid'):
                qualification._verify_trusted_bundle(bundle)
        with TemporaryDirectory() as temporary:
            bundle = self.make_trusted_bundle(temporary)
            (bundle / 'lite_hybrid.py').unlink()
            with self.assertRaisesRegex(ValueError, 'qualification_runtime_bundle_invalid'):
                qualification._verify_trusted_bundle(bundle)
        with TemporaryDirectory() as temporary:
            bundle = self.make_trusted_bundle(temporary)
            (bundle / 'lite_hybrid.py').write_text('# altered\n', encoding='ascii')
            with self.assertRaisesRegex(ValueError, 'qualification_runtime_bundle_invalid'):
                qualification._verify_trusted_bundle(bundle)

    def test_trusted_bundle_rejects_link_and_never_executes_altered_code(self):
        with TemporaryDirectory() as temporary:
            bundle = self.make_trusted_bundle(temporary)
            target = Path(temporary) / 'outside-target.py'
            target.write_text('raise RuntimeError\n', encoding='ascii')
            linked = bundle / 'lite_hybrid.py'
            linked.unlink()
            try:
                os.symlink(target, linked)
            except OSError as error:
                self.skipTest(f'file symlink unavailable: {type(error).__name__}')
            with self.assertRaisesRegex(ValueError, 'qualification_runtime_bundle_invalid'):
                qualification._verify_trusted_bundle(bundle)
        with TemporaryDirectory() as temporary:
            bundle = self.make_trusted_bundle(temporary)
            marker = Path(temporary) / 'executed'
            (bundle / 'windknot_verification.py').write_text(
                f"from pathlib import Path; Path({str(marker)!r}).write_text('bad')\n",
                encoding='ascii')
            source = Path(temporary) / 'candidate'
            source.mkdir()
            request = {'schema': 1, 'mode': 'test', 'identity': {},
                       'source': str(source), 'policy_sha256': 'a' * 64,
                       'required_checks': []}
            with patch.object(qualification, '__trusted_scripts__', bundle, create=True):
                with self.assertRaisesRegex(ValueError, 'qualification_runtime_bundle_invalid'):
                    qualification.verify(request)
            self.assertFalse(marker.exists())


if __name__ == '__main__':
    unittest.main()
