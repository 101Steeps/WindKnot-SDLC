"""Trusted synthetic Git byte evaluator; candidate checks run only offline."""
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parent
EXPECTED = '6e65770a'
ASSERTION = 'git_patch_expected_byte_mismatch'


def probe(autocrlf):
    if autocrlf not in ('true', 'false', 'input'):
        raise ValueError('Unsupported Git configuration')
    with TemporaryDirectory() as temporary:
        root = Path(temporary)
        config = root / 'gitconfig'
        config.write_text(f'[core]\n\tautocrlf = {autocrlf}\n', encoding='ascii')
        workspace = root / 'snapshot'
        workspace.mkdir()
        path = workspace / 'sample.txt'
        path.write_bytes(b'old\n')
        diff = root / 'candidate.patch'
        diff.write_bytes(b'--- a/sample.txt\n+++ b/sample.txt\n@@ -1 +1 @@\n-old\n+new\n')
        environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        environment.update(GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM='1',
                           GIT_CEILING_DIRECTORIES=str(root))
        effective = subprocess.check_output(['git', 'config', '--get', 'core.autocrlf'],
                                            cwd=workspace, env=environment, timeout=5).strip()
        if effective != autocrlf.encode('ascii'):
            raise ValueError('Controlled Git configuration did not take effect')
        child = (
            'from pathlib import Path; import sys; '
            'sys.path.insert(0, sys.argv[1]); from lite_mission import git_check; '
            'git_check(Path.cwd(), Path(sys.argv[2]), apply=sys.argv[3] == "apply")'
        )
        for mode in ('check', 'apply'):
            subprocess.run([sys.executable, '-I', '-B', '-c', child, str(ROOT / 'scripts'),
                            str(diff), mode], cwd=workspace, env=environment, capture_output=True,
                           check=True, timeout=10)
            if mode == 'check' and path.read_bytes() != b'old\n':
                raise ValueError('Git check changed source bytes')
        return path.read_bytes().hex()


def enforce_offline():
    if {name for _, name in socket.if_nameindex()} != {'lo'} or sys.version_info[:2] != (3, 11):
        raise ValueError('Unapproved offline environment')
    result = subprocess.run([sys.executable, '-c',
        "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(('192.0.2.1', 9))"],
        capture_output=True, timeout=5)
    if not result.returncode or b'Network is unreachable' not in result.stderr:
        raise ValueError('Child egress check failed')
    print(f'python={sys.version.split()[0]} child_egress=denied', flush=True)


def evaluate(mode, path):
    enforce_offline()
    if any(os.access(ROOT / name, os.W_OK) for name in ('.', '_check_consumer.py', 'scripts', path)):
        raise ValueError('Trusted snapshot must be read-only to the execution user')
    # Alias the immutable driver when discovery imports the generated regression.
    sys.modules['_check_consumer'] = sys.modules[__name__]
    import importlib.util
    spec = importlib.util.spec_from_file_location('lite_regression', ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    if suite.countTestCases() != 1:
        return 2
    if mode == 'red':
        if probe('true') != '6e65770d0a' or probe('false') != EXPECTED:
            return 2
    else:
        for setting in ('true', 'false', 'input'):
            def verify(setting=setting):
                unittest.TestCase().assertEqual(probe(setting), EXPECTED)
            suite.addTest(unittest.FunctionTestCase(verify))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if mode == 'red':
        if len(result.failures) != 1 or result.errors or ASSERTION not in result.failures[0][1]:
            return 2
        print('regression=expected_assertion_failure', flush=True)
        return 1
    print(f'candidate_checks={result.testsRun}', flush=True)
    return int(not result.wasSuccessful())


if __name__ == '__main__':
    sys.exit(evaluate(sys.argv[1], sys.argv[2]))
