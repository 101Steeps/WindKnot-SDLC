"""Owner policy and immutable task admission for the local MCP launcher."""
from pathlib import Path
import re
import stat
import sys

import lite_mission as lite
from lite_profiles import IDENTIFIER, checked_source, link, require, scope_parts, scoped_path


POLICIES = lite.ROOT / '.local/lite-input/opencode-policies.json'
PROPOSALS = lite.ROOT / '.local/v5-admissions'
GIT_SELECTOR = 'git_patch_bytes'
LITERAL_SELECTOR = 'literal_unittest'
GIT_DEPENDENCY = 'scripts/pragmatic_admission.py'
REGISTRY_FIXTURE_ROOT = Path('/work/.local/windknot-registry-fixture-root')
REGISTRY_FIXTURE_MARKER = '.local/windknot-registry-fixture-root/.trusted-root'


def validate_import_root(root):
    """Validate an explicitly scoped Python import directory without resolving links."""
    require(isinstance(root, str), 'invalid_import_root')
    if root in ('', '.'):
        return root
    require(len(root) <= 200 and all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', part)
                                     for part in root.split('/')),
            'invalid_import_root')
    return root


def verification_checks(selector):
    checks = ['generated regression fails on baseline for the expected assertion',
              'generated regression and trusted compatibility checks pass in offline Docker']
    if selector == GIT_SELECTOR:
        checks.extend(['trusted exact-byte matrix: true, false, input',
                       'controlled Windows verification and full hosted CI remain separate'])
    return checks


def policies():
    from lite_opencode_consumer import read_json, safe
    if not safe(POLICIES).is_file():
        return {}
    document = read_json(POLICIES)
    require(document.keys() == {'version', 'repositories'} and document['version'] == 1
            and isinstance(document['repositories'], dict), 'invalid_repository_policy')
    return document['repositories']


def repository_policy(repository):
    approved = policies()
    require(repository in approved, 'unknown_repository')
    policy = approved[repository]
    require(isinstance(policy, dict) and policy.keys() == {'approval', 'scopes'}
            and isinstance(policy['approval'], str) and IDENTIFIER.fullmatch(policy['approval'])
            and isinstance(policy['scopes'], dict), 'invalid_repository_policy')
    return policy


def repository_root(repository):
    from lite_opencode_consumer import ROOTS, read_json, safe
    require(safe(ROOTS).is_file(), 'repository_root_not_registered')
    roots = read_json(ROOTS)
    require(isinstance(roots, dict) and repository in roots, 'repository_root_not_registered')
    path = Path(roots[repository])
    require(path.is_absolute(), 'repository_root_not_absolute')
    root = safe(path).resolve(strict=True)
    if path == REGISTRY_FIXTURE_ROOT:
        marker = safe(REGISTRY_FIXTURE_ROOT / Path(REGISTRY_FIXTURE_MARKER).name)
        require(repository.startswith('fixture-') and root == REGISTRY_FIXTURE_ROOT
                and marker.is_file()
                and marker.read_bytes() == b'windknot synthetic registry root v1\n',
                'invalid_registry_fixture_root')
        return root
    engine = lite.ROOT.resolve()
    require(not root.is_relative_to(engine) and not engine.is_relative_to(root),
            'trusted_engine_overlaps_target')
    require(root.is_dir(), 'repository_root_not_directory')
    return root


def scope_policy(policy, scope):
    require(scope in policy['scopes'], 'scope_not_approved')
    spec = policy['scopes'][scope]
    fields = {'source', 'symbol', 'test', 'context', 'selector', 'requirement',
              'test_requirement', 'attempts_per_task'}
    selector = spec['selector']
    if selector == LITERAL_SELECTOR:
        fields |= {'import_root', 'module', 'regression', 'compatibility'}
        if 'registry_fixtures' in spec:
            fields.add('registry_fixtures')
        if 'runtime_dependencies' in spec:
            fields.add('runtime_dependencies')
    dependencies = spec.get('runtime_dependencies', [])
    require(isinstance(dependencies, list) and len(dependencies) <= 16
            and all(isinstance(name, str) for name in dependencies)
            and (not dependencies or (selector == LITERAL_SELECTOR
                                      and spec.get('import_root') not in ('', '.'))),
            'invalid_runtime_dependencies')
    require(spec.keys() == fields and isinstance(spec['context'], list) and len(spec['context']) <= 10
            and all(isinstance(spec[field], str) and 0 < len(spec[field]) <= 1500
                    for field in ('requirement', 'test_requirement'))
            and len({name.casefold() for name in [spec['source'], spec['test'], *spec['context'], *dependencies]})
            == 2 + len(spec['context']) + len(dependencies)
            and type(spec['attempts_per_task']) is int and 1 <= spec['attempts_per_task'] <= 2
            and selector in {GIT_SELECTOR, LITERAL_SELECTOR}, 'invalid_scope_policy')
    reserved = {'_check_consumer.py', '_lite_legacy_checks.py', '_selector.json'}
    from lite_literal_acceptance import FIXTURE_PATHS
    reserved.update(path.casefold() for path in FIXTURE_PATHS.values())
    reserved.add(REGISTRY_FIXTURE_MARKER.casefold())
    require(not reserved.intersection(name.casefold() for name in
                                      [spec['source'], spec['test'], *spec['context'], *dependencies]),
            'reserved_evaluator_path')
    for field in ('requirement', 'test_requirement'):
        lite.scan('policy.txt', spec[field].encode('utf-8'))
    if selector == GIT_SELECTOR:
        require((spec['source'], spec['symbol'], spec['context']) ==
                ('scripts/lite_mission.py', 'git_check', []),
                'unsupported_git_selector_scope')
    else:
        validate_import_root(spec['import_root'])
        from lite_literal_acceptance import _case
        module = spec['module']
        require(module.isidentifier() and spec['symbol'].isidentifier()
                and spec['source'] == (Path(spec['import_root']) / (module + '.py')).as_posix()
                and isinstance(spec['compatibility'], list) and len(spec['compatibility']) <= 16
                and {'args', 'baseline', 'expected'} <= spec['regression'].keys() <=
                    {'args', 'baseline', 'expected', 'kwargs'}
                and spec['regression']['baseline'] != spec['regression']['expected']
                and all({'args', 'expected'} <= case.keys() <= {'args', 'expected', 'kwargs'}
                        for case in spec['compatibility'])
                and all(isinstance(case['args'], list)
                        and isinstance(case.get('kwargs', {}), dict)
                        and len(case['args']) <= 32 and len(case.get('kwargs', {})) <= 32
                        and all(isinstance(key, str) and key.isidentifier()
                                for key in case.get('kwargs', {}))
                        for case in [spec['regression'], *spec['compatibility']]),
                'invalid_literal_selector')
        _case(spec['regression'], baseline=True)
        for case in spec['compatibility']:
            _case(case)
        if 'registry_fixtures' in spec:
            from lite_literal_acceptance import registry_fixture_files
            registry_fixture_files(spec['registry_fixtures'])
        require(module not in {'_check_consumer', '_lite_legacy_checks', 'lite_regression'}
                and module not in sys.stdlib_module_names, 'reserved_module_name')
    return spec


def context(repository, scope):
    from lite_opencode_consumer import GIT_IMAGE, IMAGE, encode, safe
    policy = repository_policy(repository)
    spec = scope_policy(policy, scope)
    selector = spec['selector']
    if selector == GIT_SELECTOR:
        evaluator, image = 'scripts/lite_git_acceptance.py', GIT_IMAGE
    else:
        evaluator, image = 'scripts/lite_literal_acceptance.py', IMAGE
    root = repository_root(repository)
    engine = lite.ROOT.resolve()
    inputs = {}
    for name in (spec['source'], *spec['context']):
        source = scoped_path(root, name)
        require(source.stat().st_size <= 32768, 'input_too_large')
        data = source.read_bytes()
        _, tree = checked_source(name, data)
        if name == spec['source']:
            require(any(getattr(node, 'name', None) == spec['symbol'] for node in tree.body),
                    'approved_symbol_missing')
        inputs[name] = {'role': 'production', 'sha256': lite.sha(data)}
    scoped_path(root, spec['test'], test=True, absent=True)
    inputs[spec['test']] = {'role': 'test', 'sha256': None, 'synthetic_vetted': True}
    record = {'repository': repository, 'scope': scope, 'root': str(root), 'inputs': inputs, 'image': image,
              'policy_sha256': lite.sha(encode(policy)),
              'evaluator_sha256': lite.sha(safe(engine / evaluator).read_bytes())}
    if dependencies := spec.get('runtime_dependencies', []):
        from lite_opencode_consumer import RUNTIME_BASELINE
        from windknot_store import git
        require(isinstance(RUNTIME_BASELINE, str) and re.fullmatch(r'[a-f0-9]{40}', RUNTIME_BASELINE),
                'runtime_dependency_baseline_missing')
        require(git(root, 'rev-parse', 'HEAD').decode().strip() == RUNTIME_BASELINE,
                'runtime_dependency_baseline_changed')
        bound = {}
        total = 0
        for name in dependencies:
            path = scoped_path(root, name)
            require(path.stat().st_size <= 4 * 1024 * 1024, 'runtime_dependency_too_large')
            size = int(git(root, 'cat-file', '-s', RUNTIME_BASELINE + ':' + name))
            require(size <= 4 * 1024 * 1024, 'runtime_dependency_too_large')
            with path.open('rb') as stream:
                data = stream.read(4 * 1024 * 1024 + 1)
            total += len(data)
            require(len(data) <= 4 * 1024 * 1024 and total <= 16 * 1024 * 1024
                    and data == git(root, 'show', RUNTIME_BASELINE + ':' + name),
                    'runtime_dependency_changed')
            bound[name] = lite.sha(data)
        record['runtime_dependencies'] = bound
    if selector == GIT_SELECTOR:
        dependency = safe(engine / GIT_DEPENDENCY).read_bytes()
        require(scoped_path(root, GIT_DEPENDENCY).read_bytes() == dependency,
                'trusted_git_dependency_changed')
        record['dependency_sha256'] = lite.sha(dependency)
    else:
        record['dependency_sha256'] = lite.sha(
            safe(engine / 'fixtures/lite-qualification/check_consumer.py').read_bytes())
    return record, spec


def planned_creation_diagnostic(root, name):
    """Describe an occupied approved creation path without following or reading it."""
    try:
        parts = scope_parts(name, test=True)
        require(not any(link(path) for path in (root, *root.parents)))
        current = root
        for part in parts[:-1]:
            require(current.is_dir())
            matches = [path for path in current.iterdir() if path.name.casefold() == part.casefold()]
            require(len(matches) == 1 and matches[0].name == part and not link(matches[0]))
            current = matches[0]
        require(current.is_dir())
        matches = [path for path in current.iterdir() if path.name.casefold() == parts[-1].casefold()]
        if not matches:
            return None
        if len(matches) != 1:
            kind = 'ambiguous'
        else:
            path = matches[0]
            info = path.lstat()
            if path.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400:
                kind = 'link'
            elif stat.S_ISREG(info.st_mode):
                kind = 'regular_file'
            elif stat.S_ISDIR(info.st_mode):
                kind = 'directory'
            else:
                kind = 'other'
        return {'path': name, 'expected': 'absent', 'observed': 'occupied', 'kind': kind,
                'next_action': 'owner_resolve_occupied_path'}
    except (OSError, ValueError):
        return None


def planned_creation_diagnostic_for_scope(repository, scope):
    try:
        policy = repository_policy(repository)
        spec = scope_policy(policy, scope)
        return planned_creation_diagnostic(repository_root(repository), spec['test'])
    except (ValueError, OSError, KeyError, TypeError, SyntaxError):
        return None


def persist(key, record):
    from lite_opencode_consumer import encode, read_json, safe, save_new
    path = safe(PROPOSALS / (key + '.json'))
    safe(PROPOSALS).mkdir(parents=True, exist_ok=True)
    try:
        save_new(path, encode(record))
    except FileExistsError:
        require(read_json(path) == record, 'proposal_record_conflict')
    return key


def rejected(repository, scope, reason, *, issue=None, diagnostic=None):
    from lite_opencode_consumer import encode
    # IDs have already been validated by the MCP schema. Never persist free text.
    record = {'status': 'rejected', 'repository': repository, 'scope': scope, 'reason': reason}
    if issue is not None:
        record['issue'] = issue
    if diagnostic is not None:
        record['diagnostic'] = diagnostic
    key = 'deny-' + lite.sha(encode(record))[:32]
    return {'id': persist(key, record), **record, 'next_action': 'prepare_escalation'}


def check_requirement(requirement):
    require(isinstance(requirement, str) and 0 < len(requirement.strip()) <= 1500,
             'invalid_requirement')
    lite.scan('request.txt', requirement.encode('utf-8'))


def propose(repository, scope, requirement):
    check_requirement(requirement)
    # A request selects a scope; it cannot replace owner-written behaviour or checks.
    admission = admit_scope(repository, scope)
    return admission if isinstance(admission, dict) else admission.preview()


def admit_scope(repository, scope, *, issue=None):
    from lite_opencode_consumer import ConsumerTask, encode
    try:
        record, _ = context(repository, scope)
    except (ValueError, OSError, KeyError, TypeError, SyntaxError) as error:
        reason = str(error)
        diagnostic = (planned_creation_diagnostic_for_scope(repository, scope)
                      if reason == 'stale_base' else None)
        return rejected(repository, scope, reason if reason.isidentifier() else 'admission_unavailable',
                        issue=issue, diagnostic=diagnostic)
    key = 'local-' + lite.sha(encode(record))[:32]
    return ConsumerTask(persist(key, record))


def load(key):
    from lite_opencode_consumer import read_json
    require(IDENTIFIER.fullmatch(key), 'invalid_proposal_id')
    return read_json(PROPOSALS / (key + '.json'))


def admission(key):
    from lite_opencode_consumer import encode
    record = load(key)
    require(key == 'local-' + lite.sha(encode(record))[:32], 'invalid_admission_digest')
    try:
        fresh, spec = context(record['repository'], record['scope'])
    except (ValueError, OSError, KeyError, TypeError, SyntaxError) as error:
        raise ValueError('stale_proposal') from error
    require(fresh == record, 'stale_proposal')
    return record, spec
