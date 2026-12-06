"""Run policy-selected literal checks without importing candidate code in the verifier."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from types import ModuleType
import unittest

ROOT = Path(__file__).resolve().parent
INVOKE = (
    'import importlib,json,sys; sys.path.insert(0,sys.argv[1]); '
    'target=getattr(importlib.import_module(sys.argv[2]),sys.argv[3]); '
    'print(json.dumps(target(*json.loads(sys.argv[4])),allow_nan=False))'
)
INVOKE_NESTED = (
    'import importlib,importlib.util,json,pathlib,sys; '
    'root=pathlib.Path(sys.argv[1]).resolve(); sys.path.insert(0,str(root)); '
    'expected=root/(sys.argv[2]+".py"); spec=importlib.util.find_spec(sys.argv[2]); '
    'assert spec is not None and pathlib.Path(spec.origin).resolve()==expected; '
    'module=importlib.import_module(sys.argv[2]); '
    'assert pathlib.Path(module.__file__).resolve()==expected; '
    'target=getattr(module,sys.argv[3]); '
    'print(json.dumps(target(*json.loads(sys.argv[4])),allow_nan=False))'
)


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
    compare = literal_equal if config.get('comparison') == 'type_sensitive' else lambda a, b: a == b
    names = ('.', '_check_consumer.py', '_selector.json', '_lite_legacy_checks.py',
             config['import_root'], config['test'])
    if any(os.access(ROOT / name, os.W_OK) for name in names):
        raise ValueError('Untrusted write access to evaluator inputs')

    def invoke(*args):
        invocation = INVOKE if config['import_root'] in ('', '.') else INVOKE_NESTED
        result = subprocess.run([sys.executable, '-I', '-B', '-c', invocation,
                                 str(ROOT / config['import_root']), module, symbol, json.dumps(args)],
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
        if not compare(invoke(*case['args']), case['baseline']):
            return 2
    else:
        for case in [case, *config['compatibility']]:
            def verify(case=case):
                actual = invoke(*case['args'])
                if not compare(actual, case['expected']):
                    detail = {'args': case['args'], 'expected': case['expected'], 'actual': actual}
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
