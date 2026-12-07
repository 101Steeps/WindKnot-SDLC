"""Run policy-selected literal checks without importing candidate code in the verifier."""
import importlib.util
import json
import keyword
import os
from pathlib import Path
import re
import subprocess
import sys
from types import ModuleType
import unittest

ROOT = Path(__file__).resolve().parent
INVOKE = (
    'import importlib,json,sys; sys.path.insert(0,sys.argv[1]); '
    'target=getattr(importlib.import_module(sys.argv[2]),sys.argv[3]); '
    'call=json.loads(sys.argv[4]); print(json.dumps(target(*call["args"],**call["kwargs"]),allow_nan=False))'
)
INVOKE_NESTED = (
    'import importlib,importlib.util,json,pathlib,sys; '
    'root=pathlib.Path(sys.argv[1]).resolve(); sys.path.insert(0,str(root)); '
    'expected=root/(sys.argv[2]+".py"); spec=importlib.util.find_spec(sys.argv[2]); '
    'assert spec is not None and pathlib.Path(spec.origin).resolve()==expected; '
    'module=importlib.import_module(sys.argv[2]); '
    'assert pathlib.Path(module.__file__).resolve()==expected; '
    'target=getattr(module,sys.argv[3]); '
    'call=json.loads(sys.argv[4]); print(json.dumps(target(*call["args"],**call["kwargs"]),allow_nan=False))'
)

FIXTURE_ROOT = Path('/work/.local/windknot-registry-fixture-root')
FIXTURE_ROOT_MARKER = '.local/windknot-registry-fixture-root/.trusted-root'
FIXTURE_PATHS = {
    'github': '.local/lite-input/opencode-github.json',
    'policies': '.local/lite-input/opencode-policies.json',
    'roots': '.local/lite-input/opencode-consumers.json',
}


def registry_fixture_files(fixtures):
    """Encode a small synthetic registry through a closed, data-only contract."""
    if (not isinstance(fixtures, dict) or fixtures.keys() != {'version', 'repositories'}
            or type(fixtures['version']) is not int or fixtures['version'] != 1):
        raise ValueError('invalid_registry_fixtures')
    repositories = fixtures['repositories']
    if not isinstance(repositories, dict) or not 1 <= len(repositories) <= 4:
        raise ValueError('invalid_registry_fixtures')
    github, policies, roots = {}, {}, {}
    for alias, entry in repositories.items():
        if (not isinstance(alias, str) or not re.fullmatch(r'fixture-[a-z0-9][a-z0-9-]{0,40}', alias)
                or not isinstance(entry, dict) or entry.keys() != {'repository', 'scope'}):
            raise ValueError('invalid_registry_fixtures')
        identity, scope = entry['repository'], entry['scope']
        if (not isinstance(identity, str)
                or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', identity)
                or identity != identity.lower()
                or not isinstance(scope, str) or not re.fullmatch(r'fixture-[a-z0-9][a-z0-9-]{0,40}', scope)):
            raise ValueError('invalid_registry_fixtures')
        github[identity] = {'repository': alias, 'issues': {}}
        policies[alias] = {'approval': 'synthetic-owner', 'scopes': {scope: {}}}
        roots[alias] = str(FIXTURE_ROOT)
    values = {
        FIXTURE_ROOT_MARKER: b'windknot synthetic registry root v1\n',
        FIXTURE_PATHS['github']: {'version': 1, 'repositories': github},
        FIXTURE_PATHS['policies']: {'version': 1, 'repositories': policies},
        FIXTURE_PATHS['roots']: roots,
    }
    encoded = {path: value if isinstance(value, bytes) else
               json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')
               for path, value in values.items()}
    if any(len(data) > 4096 for data in encoded.values()) or sum(map(len, encoded.values())) > 8192:
        raise ValueError('registry_fixtures_too_large')
    return encoded


def _case(case, baseline=False):
    keys = {'args', 'baseline', 'expected'} if baseline else {'args', 'expected'}
    if not isinstance(case, dict) or not keys <= case.keys() <= keys | {'kwargs'}:
        raise ValueError('invalid_literal_case')
    args, kwargs = case['args'], case.get('kwargs', {})
    if (not isinstance(args, list) or not isinstance(kwargs, dict) or len(args) > 32 or len(kwargs) > 32
            or any(not isinstance(key, str) or not key.isidentifier() or keyword.iskeyword(key)
                   for key in kwargs)
            or len(json.dumps(case, allow_nan=False)) > 8192):
        raise ValueError('invalid_literal_case')
    return {'args': args, 'kwargs': kwargs}


def literal_equal(actual, expected):
    """Versioned strict JSON equality keeps bool and int distinct recursively."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            literal_equal(left, right) for left, right in zip(actual, expected))
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            literal_equal(actual[key], expected[key]) for key in expected)
    return actual == expected


def main(mode):
    dependency = importlib.util.spec_from_file_location('_lite_legacy_checks',
                                                        ROOT / '_lite_legacy_checks.py')
    checks = importlib.util.module_from_spec(dependency)
    dependency.loader.exec_module(checks)
    checks.check_network()
    config = json.loads((ROOT / '_selector.json').read_bytes())
    module, symbol = config['module'], config['symbol']
    regression_call = _case(config['regression'], baseline=True)
    approved_cases = [config['regression'], *config['compatibility']]
    calls = [_case(case, baseline=index == 0) for index, case in enumerate(approved_cases)]
    fixture_files = registry_fixture_files(config['registry_fixtures']) if 'registry_fixtures' in config else {}
    for name, data in fixture_files.items():
        path = ROOT / name
        if not path.is_file() or path.is_symlink() or path.read_bytes() != data:
            raise ValueError('registry_fixture_binding_mismatch')
    compare = literal_equal if config.get('comparison') == 'type_sensitive' else lambda a, b: a == b
    names = ('.', '_check_consumer.py', '_selector.json', '_lite_legacy_checks.py', *fixture_files,
             config['import_root'], config['test'])
    if any(os.access(ROOT / name, os.W_OK) for name in names):
        raise ValueError('Untrusted write access to evaluator inputs')

    def invoke(*args, **kwargs):
        invocation = INVOKE if config['import_root'] in ('', '.') else INVOKE_NESTED
        result = subprocess.run([sys.executable, '-I', '-B', '-c', invocation,
                                 str(ROOT / config['import_root']), module, symbol,
                                 json.dumps({'args': args, 'kwargs': kwargs})],
                                capture_output=True, check=True, timeout=5)
        return json.loads(result.stdout)

    proxy = ModuleType(module)
    setattr(proxy, symbol, invoke)
    sys.modules[module] = proxy
    spec = importlib.util.spec_from_file_location('lite_regression', ROOT / config['test'])
    regression_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(regression_module)
    suite = unittest.defaultTestLoader.loadTestsFromModule(regression_module)
    case = config['regression']
    if mode == 'red':
        if not compare(invoke(*regression_call['args'], **regression_call['kwargs']), case['baseline']):
            return 2
    else:
        for case, call in zip(approved_cases, calls):
            def verify(case=case):
                call = _case(case, baseline='baseline' in case)
                actual = invoke(*call['args'], **call['kwargs'])
                if not compare(actual, case['expected']):
                    detail = {'args': call['args'], 'kwargs': call['kwargs'],
                              'expected': case['expected'], 'actual': actual}
                    raise AssertionError('case_failure=' + json.dumps(
                        detail, sort_keys=True, separators=(',', ':'), allow_nan=False))
            suite.addTest(unittest.FunctionTestCase(verify))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if mode == 'red':
        if result.testsRun != 1 or len(result.failures) != 1 or result.errors:
            return 2
        print('regression=expected_assertion_failure', flush=True)
        return 1
    print(f'candidate_checks={result.testsRun}', flush=True)
    return int(not result.wasSuccessful())


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
