"""Trusted evaluator for admitted, dependency-free consumer function checks."""
import importlib
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import unittest


def check_network():
    assert {name for _, name in socket.if_nameindex()} == {'lo'}
    result = subprocess.run([sys.executable, '-c',
        "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(('192.0.2.1', 9))"],
        capture_output=True, timeout=5)
    assert result.returncode and b'Network is unreachable' in result.stderr
    assert sys.version_info[:2] == (3, 11)
    print(f'python={sys.version.split()[0]} child_egress=denied', flush=True)


def main():
    check_network()
    root = Path(__file__).resolve().parent
    selector = json.loads((root / '_selector.json').read_text(encoding='utf-8'))
    sys.path.insert(0, str(root / selector['import_root']))
    module = importlib.import_module(selector['module'])
    target = getattr(module, selector['symbol'])
    specification = importlib.util.spec_from_file_location('lite_regression', root / selector['test'])
    test_module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(test_module)
    suite = unittest.defaultTestLoader.loadTestsFromModule(test_module)
    baseline = sys.argv[1] == 'red'
    regression = selector['regression']
    if baseline:
        if target(*regression['args']) != regression['baseline']:
            return 2
    else:
        for case in [regression, *selector['compatibility']]:
            def check(case=case):
                unittest.TestCase().assertEqual(target(*case['args']), case['expected'])
            suite.addTest(unittest.FunctionTestCase(check))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if baseline:
        if result.testsRun != 1 or len(result.failures) != 1 or result.errors:
            return 2
        print('regression=expected_assertion_failure', flush=True)
        return 1
    print(f'candidate_checks={result.testsRun}', flush=True)
    return int(not result.wasSuccessful())


if __name__ == '__main__':
    sys.exit(main())
