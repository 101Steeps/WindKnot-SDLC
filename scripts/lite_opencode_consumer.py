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
PHASES = ('implementation', 'tests', 'repair')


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
        return self.proposal + '-' + ('impl' if phase == 'implementation' else phase)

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
                          'repair': 'executable_repair'}[phase],
                'requirement': self.spec['test_requirement' if test_stage else 'requirement'],
                'allowed_edits': {name: scope},
                'required_checks': [self.run_id('red'), self.run_id('repair' if phase == 'repair' else 'check')]}
        if test_stage:
            task['allowed_imports'] = ['unittest', self.spec['module']]
        else:
            scope['symbols'] = [self.spec['symbol']]
        if self.git_selector:
            # The full file remains in the verified input inventory and snapshot.
            task['prompt_context'] = 'approved_edits'
        result = {'schema_version': 2, 'mission_id': self.proposal, 'change_id': self.task,
                   'consumer_root': str(self.root), 'local_inference': True, 'inputs': inputs,
                   'admission_sha256': self.binding, 'tasks': [task]}
        if self.local_policy:
            result['attempts_per_task'] = self.spec['attempts_per_task']
        if parent:
            result['parent'] = {key: parent[key] for key in ('run_id', 'candidate_sha256')}
        if phase == 'repair':
            proof_path = safe(self.directory / 'check.acceptance.json')
            failure = read_execution(proof_path, parent, self.root)
            task.update(parent_task_id=self.run_id('tests'),
                        failure='The candidate failed the authorized offline checks. Satisfy the stated '
                                'behaviour and preserve compatibility. Do not change the regression.',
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
        state['next_action'] = next_action(phase, receipt['status'], receipt['execution'])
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
                'checks': ['generated regression fails on baseline for the expected assertion',
                           'generated regression and trusted compatibility checks pass in offline Docker']}
        if self.local_policy:
            preview.update(preview_only=True, selector=self.spec['selector'],
                           attempts_per_task=self.spec['attempts_per_task'])
        if self.git_selector:
            preview['checks'].extend(['trusted exact-byte matrix: true, false, input',
                                      'controlled Windows verification and full hosted CI remain separate'])
        return preview

    def start(self, phase, parent):
        policy = self.policy(phase, parent)
        run = self.run_id(phase)
        path = safe(self.directory / (run + '.json'))
        raw = encode(policy)
        if not path.exists():
            save_new(path, raw)
        require(path.read_bytes() == raw, 'contract_changed')
        lite.run(path, run)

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
        files['_check_consumer.py'] = self.driver
        if self.git_selector:
            files[local.GIT_DEPENDENCY] = self.git_dependency
        else:
            files['_selector.json'] = encode(self.selector)
            if self.local_policy:
                files['_lite_legacy_checks.py'] = self.literal_dependency
        binding = {'selector_id': self.run_id(name), 'run_id': receipt['run_id'],
                   'candidate_sha256': receipt['candidate_sha256'],
                   'candidate_inventory': receipt['candidate_inventory'],
                   'snapshot_inventory': {path: lite.sha(data) for path, data in files.items()},
                   'driver_sha256': lite.sha(self.driver), 'image': self.image}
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
        for _ in range(6):
            if self.local_policy:
                local.admission(self.proposal)
            phase, receipt = self.current()
            action = next_action(phase, receipt['status'] if receipt else None,
                                 receipt['execution'] if receipt else None)
            if action in ('complete', 'blocked'):
                break
            if action == 'validate':
                if phase == 'tests':
                    self.evaluate(phase, receipt, red=True)
                self.evaluate(phase, receipt)
            else:
                self.start({'implement': 'implementation', 'author_tests': 'tests', 'repair': 'repair'}[action],
                           receipt)
        return self.status()


def save_new(path, data):
    with safe(path).open('xb') as handle:
        handle.write(data)


def save_log(directory, name, stream, data):
    path = safe(directory / f'{name}.{lite.sha(data)}.{stream}.txt')
    if not path.exists():
        save_new(path, data)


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
    message = ', ' + repr(regression['message']) if 'message' in regression else ''
    expected = ast.parse(f"def {test.name}(self):\n"
                         f"    self.assertEqual({selector['symbol']}({args}), {regression['expected']!r}{message})").body[0]
    require(not test.decorator_list and ast.dump(test.args) == ast.dump(expected.args)
            and test.returns is None and len(test.body) == 1
            and ast.dump(test.body[0]) == ast.dump(expected.body[0]), 'regression_not_admitted')


def offline(snapshot_path, mode, image=IMAGE, *selector_args, isolated=False):
    def docker(*args, check=True):
        return subprocess.run(['docker', *args], capture_output=True, check=check, timeout=60)

    interpreter = 'python3' if image == GIT_IMAGE else 'python'
    flags = ('-I', '-B') if isolated else ('-B',)
    container = docker('create', '--pull', 'never', '--network', 'none', '--cap-drop', 'ALL',
                       '--security-opt', 'no-new-privileges', '--pids-limit', '128', '--memory', '512m',
                       '--log-driver', 'json-file', '--log-opt', 'max-size=64k', '--log-opt', 'max-file=1',
                       '--user', '65534:65534', '--workdir', '/work', image, 'timeout', '-k', '5s', '30s',
                       interpreter, *flags, '/work/_check_consumer.py', mode, *selector_args).stdout.decode('ascii').strip()
    require(re.fullmatch(r'[a-f0-9]{64}', container), 'offline_container_creation_failed')
    try:
        isolation = docker('inspect', '--format',
                           '{{.Image}} {{.HostConfig.NetworkMode}} {{len .Mounts}} {{.Config.User}}',
                           container).stdout.decode('ascii').strip()
        require(isolation == f'{image} none 0 65534:65534', 'offline_isolation_verification_failed')
        docker('cp', str(snapshot_path) + '/.', container + ':/work/')
        docker('start', container)
        outcome = int(docker('wait', container).stdout)
        logs = docker('logs', container)
        return outcome, logs.stdout, logs.stderr
    finally:
        # This is the disposable container just created above, never an owner container.
        docker('rm', '-f', container, check=False)
