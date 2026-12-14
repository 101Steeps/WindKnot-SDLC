"""Translate repository admissions into existing V4.1 runner contracts."""
import ast
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

import lite_mission as lite
import lite_opencode_policy as local
from lite_opencode_workflow import next_action
from lite_profiles import (IDENTIFIER, compact, link, read_execution, read_inputs,
                           record_execution, register_evidence, require, snapshot)


WORK = lite.ROOT / '.local/v5-consumers'
ADMISSIONS = lite.ROOT / 'config/lite/opencode/consumers.json'
ROOTS = lite.ROOT / '.local/lite-input/opencode-consumers.json'
DRIVER = lite.ROOT / 'fixtures/lite-qualification/check_consumer.py'
IMAGE = 'sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34'
GIT_IMAGE = 'sha256:acb7243cabea678dc927ec9020c633d3d82b37b86b1bbcd49dd3f95f6b77ba89'
PY314_REPOSITORY_IMAGE = 'sha256:f0280f6299789bf8b54c1917011c2fc408531897e58d1fddca3bcd08eb1e1699'
MAX_BASELINE_RED_ATTEMPTS = 2
PHASES = ('implementation', 'impl_fallback', 'tests', 'repair', 'fallback')
DOCKER = 'docker'
DOCKER_HOST = None
DOCKER_CONFIG = None
DOCKER_RECEIPTS = None
RUNTIME_BASELINE = None


class OfflinePreflightInfrastructure(Exception):
    """A retryable Docker failure with known pre-execution or cleaned state."""
    def __init__(self, kind, stdout=b'', stderr=b'', stage='image_inspect'):
        self.kind = kind
        self.stdout = stdout if isinstance(stdout, bytes) else b''
        self.stderr = stderr if isinstance(stderr, bytes) else b''
        self.stage = stage


def safe(path):
    for part in (path, *path.parents):
        try:
            require(not link(part), 'linked_artifact_path')
        except FileNotFoundError:
            pass
    return path


def read_json(path):
    with safe(path).open('rb') as handle:
        raw = handle.read(65537)
    require(len(raw) <= 65536, 'configuration_too_large')
    return lite.strict_json(raw.decode('utf-8'))


def encode(value):
    return json.dumps(value, sort_keys=True).encode('ascii')


def failure_details(stderr, selector):
    marker = re.search(rb'^AssertionError: case_failure=(\{[^\r\n]+\})$', stderr, re.M)
    require(marker is not None, 'verification_failure_details_missing')
    details = lite.strict_json(marker.group(1).decode('utf-8'))
    require(isinstance(details, dict) and details.keys() in (
                {'args', 'expected', 'actual'}, {'args', 'kwargs', 'expected', 'actual'})
            and any(encode([details['args'], details.get('kwargs', {}), details['expected']])
                    == encode([case['args'], case.get('kwargs', {}), case['expected']])
                    for case in (selector['regression'], *selector['compatibility'])),
            'verification_failure_details_unapproved')
    mismatch = (encode(details['actual']) != encode(details['expected'])
                if selector.get('comparison') == 'type_sensitive'
                else details['actual'] != details['expected'])
    require(mismatch,
            'verification_failure_details_not_failing')
    return details


def catalog():
    return read_json(ADMISSIONS)


def requirements(mission):
    admissions = catalog()
    approved = local.policies()
    if mission == 'consumers':
        return {'repositories': [*admissions, *(key for key in approved if key not in admissions)]}
    if mission in approved:
        policy = approved[mission]
        return {'repository': mission, 'approval': policy['approval'], 'scopes': [
            {'id': key, **{field: spec[field] for field in
                           ('source', 'symbol', 'test', 'requirement', 'selector', 'attempts_per_task')}}
            for key, spec in policy['scopes'].items()]}
    repository, _, task = mission.partition('--')
    require(repository in admissions, 'unknown_repository')
    admitted = admissions[repository]
    require(not task or task in admitted, 'unknown_admitted_task')
    return {'repository': repository, 'tasks': [
        {'id': key, 'requirement': spec['requirement']}
        for key, spec in admitted.items() if not task or key == task]}


class ConsumerTask:
    def __init__(self, proposal):
        self.local_policy = '--' not in proposal and proposal.startswith('local-')
        self.image = IMAGE
        self.git_selector = False
        if self.local_policy:
            record, spec = local.admission(proposal)
            self.proposal, self.repository, self.task = proposal, record['repository'], record['scope']
            self.root = Path(record['root'])
            self.directory = safe(WORK / proposal)
            self.spec = {**spec, 'inputs': record['inputs']}
            self.runtime_dependencies = record.get('runtime_dependencies', {})
            self.image = record['image']
            self.git_selector = spec['selector'] == local.GIT_SELECTOR
            driver = lite.ROOT / 'scripts' / (
                'lite_git_acceptance.py' if self.git_selector else 'lite_literal_acceptance.py')
            self.driver = safe(driver).read_bytes()
            require(lite.sha(self.driver) == record['evaluator_sha256'], 'stale_proposal')
            if self.git_selector:
                self.spec['module'] = '_check_consumer'
                self.git_dependency = safe(lite.ROOT / local.GIT_DEPENDENCY).read_bytes()
                require(lite.sha(self.git_dependency) == record['dependency_sha256'], 'stale_proposal')
                self.selector = {'module': '_check_consumer', 'symbol': 'probe', 'test': spec['test'],
                                 'regression': {'args': ['true'], 'expected': '6e65770a',
                                                'message': 'git_patch_expected_byte_mismatch'},
                                 'compatibility': ['false', 'input']}
            else:
                self.literal_dependency = safe(DRIVER).read_bytes()
                require(lite.sha(self.literal_dependency) == record['dependency_sha256'], 'stale_proposal')
                self.selector = {key: spec[key] for key in
                                 ('import_root', 'module', 'symbol', 'test', 'regression', 'compatibility')}
                if 'registry_fixtures' in spec:
                    self.selector['registry_fixtures'] = spec['registry_fixtures']
            self.binding = lite.sha(encode({'admission': record, 'image': self.image}))
            return
        repository, separator, task = proposal.partition('--')
        require(separator and IDENTIFIER.fullmatch(proposal + '-repair')
                and '--' not in task, 'invalid_proposal_id')
        admissions = catalog()
        require(repository in admissions and task in admissions[repository], 'unknown_admitted_task')
        self.spec = admissions[repository][task]
        self.proposal = proposal
        self.repository = repository
        self.task = task
        roots = read_json(ROOTS) if safe(ROOTS).is_file() else {}
        require(repository in roots, 'repository_root_not_registered')
        self.root = safe(Path(roots[repository]))
        require(self.root.is_absolute(), 'repository_root_not_absolute')
        self.directory = safe(WORK / proposal)
        self.selector = {key: self.spec[key] for key in
                         ('import_root', 'module', 'symbol', 'test', 'regression', 'compatibility')}
        self.driver = safe(DRIVER).read_bytes()
        self.binding = lite.sha(encode({'admission': self.spec, 'root': str(self.root),
                                       'driver': lite.sha(self.driver), 'image': IMAGE}))

    def run_id(self, phase):
        return self.proposal + '-' + {'implementation': 'impl', 'fallback': 'fb', 'impl_fallback': 'ifb'}.get(phase, phase)

    def fallback_enabled(self):
        return (getattr(self, 'fallback_digest', None) is not None
                or getattr(self, 'fallback_client', None) is not None)

    def fallback_failure(self, parent):
        """Failure evidence handed to the fallback: the failed repair, or the checks a static repair left."""
        if parent.get('execution') == 'executable_fail':
            return 'repair', parent, parent['tasks'][0]['id']
        tests = lite.resume(self.run_id('tests'))
        require(parent['candidate_sha256'] == tests['candidate_sha256'], 'fallback_parent_changed')
        return 'check', tests, self.run_id('tests')

    def policy(self, phase, parent):
        run = self.run_id(phase)
        inputs = self.spec['inputs']
        test_stage = phase == 'tests'
        name = self.spec['test' if test_stage else 'source']
        entry = inputs[name]
        scope = {'role': entry['role'], 'operation': 'create' if test_stage else 'modify',
                 'base_sha256': (parent['candidate_inventory'] if parent else
                                 {p: data['sha256'] for p, data in inputs.items()})[name]}
        task = {'id': run, 'route': 'local_model', 'profile': 'test_only' if test_stage else 'bounded_functional',
                'stage': {'implementation': 'implementation', 'tests': 'test_authorship',
                          'repair': 'executable_repair', 'fallback': 'executable_repair',
                          'impl_fallback': 'implementation'}[phase],
                'requirement': self.spec['test_requirement' if test_stage else 'requirement'],
                'allowed_edits': {name: scope},
                'required_checks': [self.run_id('red'),
                                    self.run_id(phase if phase in ('repair', 'fallback') else 'check')]}
        if phase in ('fallback', 'impl_fallback'):
            task.update(model=getattr(self, 'fallback_model', None) or lite.FALLBACK_MODEL, model_role='fallback')
        elif getattr(self, 'engineer_model', None) not in (None, lite.MODEL):
            task.update(model=self.engineer_model, model_role='engineer')
        if test_stage:
            task['allowed_imports'] = ['unittest', self.spec['module']]
        else:
            scope['symbols'] = [self.spec['symbol']]
            # Implementation and repair edit exactly one approved function, so the harness resolves its
            # boundaries (replace_symbol) instead of requiring an exact old-text anchor from the model.
            task['symbol_replacement'] = True
        if self.git_selector or (not test_stage and self.spec['import_root'] not in ('', '.')):
            # All inputs remain verified; prompts contain only approved edits and imports.
            task['prompt_context'] = 'approved_edits'
        result = {'schema_version': 2, 'mission_id': self.proposal, 'change_id': self.task,
                   'consumer_root': str(self.root), 'local_inference': True, 'inputs': inputs,
                   'admission_sha256': self.binding, 'tasks': [task]}
        if self.local_policy:
            result['attempts_per_task'] = self.spec['attempts_per_task']
        if parent:
            result['parent'] = {key: parent[key] for key in ('run_id', 'candidate_sha256')}
        if phase in ('repair', 'fallback'):
            name, failed, parent_task = (('check', parent, self.run_id('tests')) if phase == 'repair'
                                         else self.fallback_failure(parent))
            proof_path = safe(self.directory / f'{name}.acceptance.json')
            failure = read_execution(proof_path, failed, self.root)
            stderr_path = safe(self.directory / f"{name}.{failure['stderr_sha256']}.stderr.txt")
            stderr = stderr_path.read_bytes()
            require(len(stderr) <= 65536 and lite.sha(stderr) == failure['stderr_sha256'],
                    'unbound_verification_failure_details')
            case_failure = failure_details(stderr, self.selector)
            task.update(parent_task_id=parent_task,
                        failure='The candidate failed the authorized offline checks. Satisfy the stated '
                                'behaviour and preserve compatibility. Do not change the regression. '
                                'Exact failing approved case (JSON): ' +
                                json.dumps(case_failure, sort_keys=True, separators=(',', ':'),
                                           ensure_ascii=False),
                        evidence={**{key: failure[key] for key in ('candidate_sha256', 'exit_code', 'selector_id')},
                                  'sha256': register_evidence(proof_path)['evidence_sha256']})
        return result

    def current(self):
        for phase in reversed(PHASES):
            run = self.run_id(phase)
            path = safe(lite.STORE / run)
            if path.exists():
                policy = read_json(path / 'mission.json')
                require(policy.get('admission_sha256') == self.binding, 'admission_changed')
                safe(path / 'execution.json')
                return phase, lite.resume(run)
        return None, None

    def status(self):
        phase, receipt = self.current()
        if receipt is None:
            return {'mission_id': self.proposal, 'status': 'not_started', 'next_action': 'implement',
                    'execution': 'pending', 'review': 'pending', 'integration': 'not_applied'}
        state = compact(receipt)
        state['attempts_this_run'] = state.pop('attempts')
        state['attempts_total'] = receipt['consumed_calls']
        state['integration_ready'] = False
        state['next_action'] = next_action(phase, receipt['status'], receipt['execution'],
                                           self.fallback_enabled())
        if receipt['execution'] in ('executable_pass', 'executable_fail'):
            self.verify_acceptance(phase, receipt)
            state['acceptance'] = {'baseline': 'expected_assertion_failure',
                                   'scope': 'admitted function and focused unittest checks'}
        return state

    def verify_acceptance(self, phase, receipt):
        regression = receipt if phase == 'tests' else lite.resume(self.run_id('tests'))
        self.evaluate('tests', regression, red=True, record=False)
        self.evaluate(phase, receipt, record=False)

    def preview(self):
        read_inputs(self.policy('implementation', None))
        preview = {'id': self.proposal, 'repository': self.repository, 'requirement': self.spec['requirement'],
                'production_scope': self.spec['source'] + ':' + self.spec['symbol'], 'test_scope': self.spec['test'],
                'checks': local.verification_checks(local.GIT_SELECTOR if self.git_selector else None)}
        if self.local_policy:
            preview.update(preview_only=True, selector=self.spec['selector'],
                           attempts_per_task=self.spec['attempts_per_task'])
        return preview

    def start(self, phase, parent):
        self.directory.mkdir(parents=True, exist_ok=True)
        self.baseline_red_preflight()
        policy = self.policy(phase, parent)
        run = self.run_id(phase)
        path = safe(self.directory / (run + '.json'))
        if phase == 'tests' and getattr(self, 'deterministic_tests', False):
            require(not self.git_selector, 'unsupported_standalone_import')
            local.validate_import_root(self.spec['import_root'])
            content = literal_regression(self.selector).decode('utf-8')
            artifact = encode({'task_id': run, 'status': 'proposal', 'edits': [
                {'path': self.spec['test'], 'operation': 'create', 'content': content}]})
            digest = lite.sha(artifact)
            directory = safe(lite.STORE / '_registered')
            directory.mkdir(parents=True, exist_ok=True)
            target = safe(directory / (digest + '.json'))
            if target.exists():
                require(target.read_bytes() == artifact, 'registered_artifact_changed')
            else:
                save_new(target, artifact)
            policy['tasks'][0].update(route='registered_proposal', registration={
                'origin': 'deterministic', 'proposal_sha256': digest,
                'approval_ref': self.proposal, 'generator': 'literal-unittest-v1',
                'generator_sha256': lite.sha(Path(__file__).read_bytes()),
                'selector_sha256': lite.sha(encode(self.selector))})
        raw = encode(policy)
        if not path.exists():
            save_new(path, raw)
        require(path.read_bytes() == raw, 'contract_changed')
        expected = getattr(self, 'engineer_digest', None)
        client = getattr(self, 'client', None)
        if phase in ('fallback', 'impl_fallback'):
            require(self.fallback_enabled(), 'fallback_not_configured')
            client = getattr(self, 'fallback_client', None)
            if client is None:
                client = lite.Ollama(expected_digest=self.fallback_digest,
                                     model=getattr(self, 'fallback_model', None) or lite.FALLBACK_MODEL)
        elif client is None and expected is not None:
            client = lite.Ollama(expected_digest=expected, model=getattr(self, 'engineer_model', None))
        lite.run(path, run, client)

    def baseline_red_preflight(self):
        """Prove the approved regression fails on its pinned baseline before dispatch."""
        self.directory.mkdir(parents=True, exist_ok=True)
        from windknot_store import atomic_json, lock
        with lock(safe(self.directory / 'baseline-red.lock'), 'baseline_red_preflight_busy'):
            return self._baseline_red_preflight_locked(atomic_json)

    def _baseline_red_preflight_locked(self, atomic_json):
        regression = self.selector.get('regression')
        if self.git_selector:
            require(regression == {'args': ['true'], 'expected': '6e65770a',
                                   'message': 'git_patch_expected_byte_mismatch'}
                    and self.selector.get('compatibility') == ['false', 'input'],
                    'trusted_baseline_regression_unavailable')
        else:
            require(isinstance(regression, dict)
                    and {'args', 'baseline', 'expected'} <= regression.keys()
                    and regression['baseline'] != regression['expected'],
                    'trusted_baseline_regression_unavailable')
        regression_bytes = literal_regression(self.selector)
        vet_regression(regression_bytes, self.selector)
        inputs = read_inputs(self.policy('implementation', None))
        files = {path: data for path, data in inputs.items() if data is not None}
        files[self.spec['test']] = regression_bytes
        runtime_dependencies = {}
        if self.local_policy:
            from lite_profiles import scoped_path
            for path, expected in self.runtime_dependencies.items():
                require(path not in files, 'runtime_dependency_scope_conflict')
                with scoped_path(self.root, path).open('rb') as stream:
                    dependency = stream.read(4 * 1024 * 1024 + 1)
                require(len(dependency) <= 4 * 1024 * 1024 and lite.sha(dependency) == expected,
                        'runtime_dependency_changed')
                files[path] = dependency
                runtime_dependencies[path] = expected
        # Baseline evidence must come from the trusted literal evaluator, which
        # invokes the admitted target in an isolated child. The legacy catalog
        # evaluator imports candidate code beside unittest and can therefore
        # let target code spoof the expected failure through monkeypatching.
        evaluator = self.driver if self.local_policy else safe(
            lite.ROOT / 'scripts/lite_literal_acceptance.py').read_bytes()
        files['_check_consumer.py'] = evaluator
        proof_dependencies = {}
        if self.git_selector:
            files[local.GIT_DEPENDENCY] = self.git_dependency
            proof_dependencies['git_dependency_sha256'] = lite.sha(self.git_dependency)
        else:
            legacy_checks = self.literal_dependency if self.local_policy else safe(DRIVER).read_bytes()
            files['_selector.json'] = encode(self.selector)
            files['_lite_legacy_checks.py'] = legacy_checks
            proof_dependencies['legacy_checks_sha256'] = lite.sha(legacy_checks)
            if 'registry_fixtures' in self.selector:
                from lite_literal_acceptance import registry_fixture_files
                files.update(registry_fixture_files(self.selector['registry_fixtures']))
        baseline_inventory = {path: lite.sha(data) for path, data in inputs.items() if data is not None}
        binding = {
            'schema': 1, 'kind': 'trusted_baseline_red_preflight',
            'proposal': self.proposal, 'admission_sha256': self.binding,
            'scope_sha256': lite.sha(encode(self.spec)),
            'baseline_inventory': baseline_inventory,
            'regression_sha256': lite.sha(regression_bytes),
            'selector_sha256': lite.sha(encode(self.selector)),
            'runtime_dependencies': runtime_dependencies,
            'snapshot_inventory': {path: lite.sha(data) for path, data in files.items()},
            'driver_sha256': lite.sha(evaluator), **proof_dependencies,
            'image': self.image,
        }
        proof_path = safe(self.directory / 'baseline-red.acceptance.json')
        binding_sha = lite.sha(encode(binding))

        def log_data(digest, stream):
            require(isinstance(digest, str) and re.fullmatch(r'[a-f0-9]{64}', digest),
                    'baseline_red_preflight_changed')
            data = safe(self.directory / f'baseline-red.{digest}.{stream}.txt').read_bytes()
            require(lite.sha(data) == digest, 'baseline_red_preflight_changed')
            return data

        def validate(proof):
            require(isinstance(proof, dict)
                    and set(proof) == set(binding) | {'exit_code', 'stdout_sha256', 'stderr_sha256'}
                    and all(proof[key] == value for key, value in binding.items())
                    and type(proof['exit_code']) is int and proof['exit_code'] == 1,
                    'baseline_red_preflight_changed')
            logs = {stream: log_data(proof[stream + '_sha256'], stream)
                    for stream in ('stdout', 'stderr')}
            test_path = ('/work/' + self.spec['test']).encode('utf-8')
            test_lines = [index for index, line in enumerate(regression_bytes.splitlines(), 1)
                          if line.startswith(b'        self.assertEqual(')]
            require(len(test_lines) == 1, 'trusted_baseline_regression_unavailable')
            test_line = str(test_lines[0]).encode('ascii')
            stderr = logs['stderr']
            work_frames = re.findall(rb'^  File "(/work/[^"\r\n]+)", line [0-9]+, in [^\r\n]+$',
                                     stderr, re.M)
            require(re.search(rb'^regression=expected_assertion_failure\r?$', logs['stdout'], re.M)
                    and re.search(rb'^python=3\.11\.\d+ child_egress=denied\r?$', logs['stdout'], re.M)
                    and re.search(rb'^FAIL: test_approved_behavior '
                                  rb'\(lite_regression\.ApprovedRegression\.test_approved_behavior\)\r?$',
                                  stderr, re.M)
                    and re.search(rb'^  File "' + re.escape(test_path) + rb'", line ' + test_line
                                  + rb', in test_approved_behavior\r?$', stderr, re.M)
                    and re.search(rb'^AssertionError: .+\r?$', stderr, re.M)
                    and work_frames == [test_path], 'baseline_red_preflight_failed')

        if proof_path.exists():
            validate(read_json(proof_path))
            return

        def attempt_paths(number):
            prefix = f'baseline-red.attempt-{number:03d}'
            return (safe(self.directory / (prefix + '.started.json')),
                    safe(self.directory / (prefix + '.result.json')))

        attempts = []
        for number in range(1, MAX_BASELINE_RED_ATTEMPTS + 1):
            started_path, result_path = attempt_paths(number)
            if not started_path.exists() and not result_path.exists():
                if any(path.exists() for later in range(number + 1, MAX_BASELINE_RED_ATTEMPTS + 1)
                       for path in attempt_paths(later)):
                    raise ValueError('baseline_red_preflight_changed')
                break
            require(started_path.is_file() and result_path.is_file(),
                    'baseline_red_preflight_interrupted')
            started = read_json(started_path)
            require(started == {'schema': 1, 'attempt': number, 'binding_sha256': binding_sha},
                    'baseline_red_preflight_changed')
            result = read_json(result_path)
            require(isinstance(result, dict) and result.get('schema') == 1
                    and result.get('attempt') == number
                    and result.get('binding_sha256') == binding_sha,
                    'baseline_red_preflight_changed')
            if result.get('state') == 'retryable_infrastructure':
                require(set(result) == {'schema', 'attempt', 'binding_sha256', 'state',
                                        'error_kind', 'error_stage', 'stdout_sha256', 'stderr_sha256'}
                        and result['error_kind'] in {'docker_command_failed', 'docker_timeout',
                                                     'docker_unavailable'}
                        and result['error_stage'] in {'image_inspect', 'container_inspect',
                                                      'container_cp', 'container_start',
                                                      'container_wait', 'container_logs'},
                        'baseline_red_preflight_changed')
                log_data(result['stdout_sha256'], 'stdout')
                log_data(result['stderr_sha256'], 'stderr')
                attempts.append((number, result))
                continue
            require(result.get('state') == 'completed' and set(result) == {
                    'schema', 'attempt', 'binding_sha256', 'state', 'proof'}
                    and isinstance(result['proof'], dict), 'baseline_red_preflight_changed')
            validate(result['proof'])
            if not proof_path.exists():
                save_new(proof_path, encode(result['proof']))
            return

        if proof_path.exists():
            validate(read_json(proof_path))
            return
        if attempts and attempts[-1][0] >= MAX_BASELINE_RED_ATTEMPTS:
            raise ValueError('baseline_red_preflight_exhausted')

        for number in range(len(attempts) + 1, MAX_BASELINE_RED_ATTEMPTS + 1):
            started_path, result_path = attempt_paths(number)
            require(not started_path.exists() and not result_path.exists(),
                    'baseline_red_preflight_changed')
            save_new(started_path, encode({'schema': 1, 'attempt': number,
                                           'binding_sha256': binding_sha}))
            try:
                with TemporaryDirectory(dir=self.directory) as temporary:
                    target = Path(temporary) / 'snapshot'
                    snapshot(target, files)
                    selector_args = (self.spec['test'],) if self.git_selector else ()
                    outcome, stdout, stderr = offline(target, 'red', self.image, *selector_args,
                                                      isolated=True, retry_preflight=True)
            except OfflinePreflightInfrastructure as error:
                stdout, stderr = error.stdout, error.stderr
                save_log(self.directory, 'baseline-red', 'stdout', stdout)
                save_log(self.directory, 'baseline-red', 'stderr', stderr)
                atomic_json(result_path, {'schema': 1, 'attempt': number,
                                          'binding_sha256': binding_sha,
                                          'state': 'retryable_infrastructure',
                                          'error_kind': error.kind,
                                          'error_stage': error.stage,
                                          'stdout_sha256': lite.sha(stdout),
                                          'stderr_sha256': lite.sha(stderr)})
                if number == MAX_BASELINE_RED_ATTEMPTS:
                    raise ValueError('baseline_red_preflight_exhausted') from None
                continue
            save_log(self.directory, 'baseline-red', 'stdout', stdout)
            save_log(self.directory, 'baseline-red', 'stderr', stderr)
            proof = {**binding, 'exit_code': outcome,
                     'stdout_sha256': lite.sha(stdout), 'stderr_sha256': lite.sha(stderr)}
            atomic_json(result_path, {'schema': 1, 'attempt': number,
                                      'binding_sha256': binding_sha, 'state': 'completed',
                                      'proof': proof})
            validate(proof)
            save_new(proof_path, encode(proof))
            return
        raise ValueError('baseline_red_preflight_exhausted')

    def evaluate(self, phase, receipt, red=False, *, record=True):
        name = 'red' if red else ('check' if phase == 'tests' else phase)
        proof_path = safe(self.directory / (name + '.acceptance.json'))
        base = read_inputs(self.policy('implementation', None))
        files = {}
        for path, expected in receipt['candidate_inventory'].items():
            if expected is not None:
                data = safe(lite.STORE / receipt['run_id'] / 'scratch' / path).read_bytes()
                require(lite.sha(data) == expected, 'stale_execution_evidence')
                files[path] = data
        vet_regression(files[self.spec['test']], self.selector)
        if red:
            files.update({path: data for path, data in base.items() if data is not None})
        if self.local_policy:
            from lite_profiles import scoped_path
            for path, expected in self.runtime_dependencies.items():
                require(path not in files, 'runtime_dependency_scope_conflict')
                with scoped_path(self.root, path).open('rb') as stream:
                    dependency = stream.read(4 * 1024 * 1024 + 1)
                require(len(dependency) <= 4 * 1024 * 1024 and lite.sha(dependency) == expected,
                        'runtime_dependency_changed')
                files[path] = dependency
        files['_check_consumer.py'] = self.driver
        if self.git_selector:
            files[local.GIT_DEPENDENCY] = self.git_dependency
        else:
            files['_selector.json'] = encode(self.selector)
            if 'registry_fixtures' in self.selector:
                from lite_literal_acceptance import registry_fixture_files
                files.update(registry_fixture_files(self.selector['registry_fixtures']))
            if self.local_policy:
                files['_lite_legacy_checks.py'] = self.literal_dependency
        binding = {'selector_id': self.run_id(name), 'run_id': receipt['run_id'],
                   'candidate_sha256': receipt['candidate_sha256'],
                   'candidate_inventory': receipt['candidate_inventory'],
                   'snapshot_inventory': {path: lite.sha(data) for path, data in files.items()},
                   'driver_sha256': lite.sha(self.driver), 'image': self.image}
        if self.local_policy and self.runtime_dependencies:
            binding['execution_inputs'] = self.runtime_dependencies
        if not proof_path.exists():
            require(record, 'offline_evidence_missing')
            with TemporaryDirectory(dir=self.directory) as temporary:
                target = Path(temporary) / 'snapshot'
                snapshot(target, files)
                mode = 'red' if red else 'check'
                if self.local_policy:
                    args = (self.spec['test'],) if self.git_selector else ()
                    outcome, stdout, stderr = offline(target, mode, self.image, *args, isolated=True)
                else:
                    outcome, stdout, stderr = offline(target, mode)
            # An interrupted evaluation leaves its logs, and can be rerun without
            # dispatching a model. Keep any earlier logs under their content hash.
            save_log(self.directory, name, 'stdout', stdout)
            save_log(self.directory, name, 'stderr', stderr)
            save_new(proof_path, encode({**binding, 'exit_code': outcome,
                                        'stdout_sha256': lite.sha(stdout), 'stderr_sha256': lite.sha(stderr)}))
        proof = read_json(proof_path)
        require(all(proof[key] == value for key, value in binding.items()), 'unbound_offline_evidence')
        logs = {}
        for stream in ('stdout', 'stderr'):
            digest = proof[stream + '_sha256']
            require(re.fullmatch(r'[a-f0-9]{64}', digest), 'unbound_offline_evidence')
            logs[stream] = safe(self.directory / f'{name}.{digest}.{stream}.txt').read_bytes()
            require(lite.sha(logs[stream]) == digest, 'unbound_offline_evidence')
        stdout = logs['stdout']
        require(re.search(rb'^python=3\.11\.\d+ child_egress=denied\r?$', stdout, re.M),
                'offline_egress_check_failed')
        if red:
            require(proof['exit_code'] == 1 and b'regression=expected_assertion_failure' in stdout,
                    'regression_did_not_fail_as_expected_on_baseline')
        else:
            count = 2 + len(self.selector['compatibility'])
            require(proof['exit_code'] in (0, 1) and
                    re.search(rb'^candidate_checks=' + str(count).encode() + rb'\r?$', stdout, re.M),
                    'offline_evaluator_did_not_complete_suite')
            if record:
                record_execution(receipt['run_id'], proof_path)
            else:
                bound = read_json(lite.STORE / receipt['run_id'] / 'execution.json')
                require(bound == read_execution(proof_path, receipt, self.root), 'unbound_offline_evidence')

    def progress(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        for _ in range(10):
            if self.local_policy:
                local.admission(self.proposal)
            phase, receipt = self.current()
            action = next_action(phase, receipt['status'] if receipt else None,
                                 receipt['execution'] if receipt else None, self.fallback_enabled())
            if action in ('complete', 'blocked'):
                break
            if action == 'validate':
                if phase == 'tests':
                    self.evaluate(phase, receipt, red=True)
                self.evaluate(phase, receipt)
            else:
                self.start({'implement': 'implementation', 'author_tests': 'tests', 'repair': 'repair',
                            'fallback': 'fallback', 'impl_fallback': 'impl_fallback'}[action],
                           None if action == 'impl_fallback' else receipt)
        return self.status()


def save_new(path, data):
    with safe(path).open('xb') as handle:
        handle.write(data)


def save_log(directory, name, stream, data):
    path = safe(directory / f'{name}.{lite.sha(data)}.{stream}.txt')
    if not path.exists():
        save_new(path, data)


def literal_regression(selector):
    """Render only the approved ordinary Python unittest, then use the existing vetter."""
    require(selector['module'].isidentifier() and selector['symbol'].isidentifier(),
            'invalid_literal_selector')
    from lite_literal_acceptance import _case
    regression = selector['regression']
    git_patch = selector['module'] == '_check_consumer' and selector['symbol'] == 'probe'
    if git_patch:
        require(set(selector) == {'module', 'symbol', 'test', 'regression', 'compatibility'}
                and regression == {'args': ['true'], 'expected': '6e65770a',
                                   'message': 'git_patch_expected_byte_mismatch'}
                and selector['compatibility'] == ['false', 'input'], 'invalid_git_patch_regression')
        _case({key: value for key, value in regression.items() if key != 'message'})
    else:
        _case(regression, baseline='baseline' in regression)
        for case in selector['compatibility']:
            _case(case)
    cases = [selector['regression'], *selector['compatibility']]
    lite.strict_json(json.dumps(cases, allow_nan=False))
    args = ', '.join(repr(value) for value in selector['regression']['args'])
    kwargs = selector['regression'].get('kwargs', {})
    keyword_text = ''.join(('' if not args and index == 0 else ', ') + f'{name}={value!r}'
                           for index, (name, value) in enumerate(sorted(kwargs.items())))
    expected = repr(selector['regression']['expected'])
    message = selector['regression'].get('message')
    suffix = ', ' + repr(message) if message is not None else ''
    text = (f"import unittest\nfrom {selector['module']} import {selector['symbol']}\n\n"
            f"class ApprovedRegression(unittest.TestCase):\n"
            f"    def test_approved_behavior(self):\n"
            f"        self.assertEqual({selector['symbol']}({args}{keyword_text}), {expected}{suffix})\n")
    data = text.encode('utf-8')
    require(len(data) <= 24000, 'regression_too_large')
    vet_regression(data, selector)
    return data


def vet_regression(data, selector):
    """Admit only the focused literal unittest shape, with no extra code."""
    tree = ast.parse(data, feature_version=(3, 11))
    nodes = tree.body
    require(len(nodes) == 3 and isinstance(nodes[2], ast.ClassDef), 'regression_not_admitted')
    imports = ast.parse(f"import unittest\nfrom {selector['module']} import {selector['symbol']}").body
    case = nodes[2]
    require(sorted(map(ast.dump, nodes[:2])) == sorted(map(ast.dump, imports))
            and not (case.decorator_list or case.keywords) and len(case.bases) == len(case.body) == 1
            and ast.dump(case.bases[0]) == ast.dump(ast.parse('unittest.TestCase', mode='eval').body),
            'regression_not_admitted')
    test = case.body[0]
    require(isinstance(test, ast.FunctionDef) and test.name.startswith('test_'), 'regression_not_admitted')
    regression = selector['regression']
    args = ', '.join(repr(arg) for arg in regression['args'])
    kwargs = ''.join(('' if not args and index == 0 else ', ') + f'{name}={value!r}'
                     for index, (name, value) in enumerate(sorted(regression.get('kwargs', {}).items())))
    message = ', ' + repr(regression['message']) if 'message' in regression else ''
    expected = ast.parse(f"def {test.name}(self):\n"
                         f"    self.assertEqual({selector['symbol']}({args}{kwargs}), {regression['expected']!r}{message})").body[0]
    require(not test.decorator_list and ast.dump(test.args) == ast.dump(expected.args)
            and test.returns is None and len(test.body) == 1
            and ast.dump(test.body[0]) == ast.dump(expected.body[0]), 'regression_not_admitted')


def offline(snapshot_path, mode, image=IMAGE, *selector_args, isolated=False, repository_image=False,
            retry_preflight=False):
    def docker(*args, check=True):
        options = [DOCKER]
        if DOCKER_HOST is not None:
            options.extend(['--host', DOCKER_HOST])
        if DOCKER_CONFIG is not None:
            options.extend(['--config', str(DOCKER_CONFIG)])
        return subprocess.run([*options, *args], capture_output=True, check=check, timeout=60)

    require(image in {IMAGE, GIT_IMAGE} or
            (image == PY314_REPOSITORY_IMAGE and repository_image and isolated
             and mode in ('repository', 'standalone-red', 'standalone-green', 'inventory')),
            'unapproved_offline_image')
    try:
        approved_image = json.loads(docker('image', 'inspect', image).stdout)[0]
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
        if not retry_preflight:
            raise
        kind = ('docker_timeout' if isinstance(error, subprocess.TimeoutExpired)
                else 'docker_command_failed' if isinstance(error, subprocess.CalledProcessError)
                else 'docker_unavailable')
        output = getattr(error, 'stdout', None) or getattr(error, 'output', None)
        if isinstance(output, str):
            output = output.encode('utf-8', 'replace')
        stderr = getattr(error, 'stderr', None)
        if isinstance(stderr, str):
            stderr = stderr.encode('utf-8', 'replace')
        raise OfflinePreflightInfrastructure(kind, output, stderr) from None
    require(approved_image['Id'] == image and approved_image['Os'] == 'linux'
            and approved_image['Architecture'] == 'amd64', 'offline_image_mismatch')
    interpreter = 'python3' if image == GIT_IMAGE else 'python'
    flags = ('-I', '-B') if isolated else ('-B',)
    container = docker('create', '--pull', 'never', '--network', 'none', '--cap-drop', 'ALL',
                       '--security-opt', 'no-new-privileges', '--pids-limit', '128', '--memory', '512m',
                       '--log-driver', 'json-file', '--log-opt', 'max-size=64k', '--log-opt', 'max-file=1',
                       '--user', '65534:65534', '--workdir', '/work', image, 'timeout', '-k', '5s', '30s',
                       interpreter, *flags, '/work/_check_consumer.py', mode, *selector_args).stdout.decode('ascii').strip()
    require(re.fullmatch(r'[a-f0-9]{64}', container), 'offline_container_creation_failed')
    receipt_path = None
    if DOCKER_RECEIPTS is not None:
        receipt_path = safe(DOCKER_RECEIPTS / ('container-' + container + '.json'))
    stage = 'container_inspect'
    operation_error = None
    try:
        if receipt_path is not None:
            from windknot_store import atomic_json
            atomic_json(receipt_path, {'container': container, 'image': image, 'state': 'created'})
        isolation = json.loads(docker('inspect', container).stdout)[0]
        host = isolation['HostConfig']
        require(isolation['Id'] == container and isolation['Image'] == image
                and not isolation['Mounts'] and isolation['Config']['User'] == '65534:65534'
                and sorted(isolation['Config']['Env']) == sorted(approved_image['Config']['Env'])
                and host['NetworkMode'] == 'none' and host['Privileged'] is False
                and host['CapDrop'] == ['ALL'] and host['PidsLimit'] == 128
                and host['Memory'] == 512 * 1024 * 1024
                and 'no-new-privileges' in host['SecurityOpt'],
                'offline_isolation_verification_failed')
        stage = 'container_cp'
        docker('cp', str(snapshot_path) + '/.', container + ':/work/')
        stage = 'container_start'
        docker('start', container)
        stage = 'container_wait'
        outcome = int(docker('wait', container).stdout)
        stage = 'container_logs'
        logs = docker('logs', container)
        return outcome, logs.stdout, logs.stderr
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
        operation_error = error
    finally:
        # This is the disposable container just created above, never an owner container.
        cleanup = docker('rm', '-f', container, check=False)
        if receipt_path is not None:
            atomic_json(receipt_path, {'container': container, 'image': image,
                                      'state': 'removed' if cleanup.returncode == 0 else 'cleanup_failed'})
        require(cleanup.returncode == 0, 'offline_cleanup_failed')
    if operation_error is not None:
        if retry_preflight and stage in {'container_inspect', 'container_cp', 'container_start',
                                         'container_wait', 'container_logs'}:
            kind = ('docker_timeout' if isinstance(operation_error, subprocess.TimeoutExpired)
                    else 'docker_command_failed' if isinstance(operation_error,
                                                                subprocess.CalledProcessError)
                    else 'docker_unavailable')
            output = getattr(operation_error, 'stdout', None) or getattr(operation_error, 'output', None)
            if isinstance(output, str):
                output = output.encode('utf-8', 'replace')
            stderr = getattr(operation_error, 'stderr', None)
            if isinstance(stderr, str):
                stderr = stderr.encode('utf-8', 'replace')
            raise OfflinePreflightInfrastructure(kind, output, stderr, stage=stage) from None
        raise operation_error
