"""Regression for environment-independent application of an LF Git patch."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from lite_mission import git_check


PATCH = b'--- a/sample.txt\n+++ b/sample.txt\n@@ -1 +1 @@\n-old\n+new\n'


class GitPatchEnvironmentTests(unittest.TestCase):
    def test_exact_lf_bytes_and_check_only(self):
        for source in ('global', 'environment'):
            for value in ('true', 'false', 'input'):
                with self.subTest(source=source, autocrlf=value):
                    with tempfile.TemporaryDirectory() as tmp:
                        root = Path(tmp)
                        work = root / 'work'
                        work.mkdir()
                        target = work / 'sample.txt'
                        target.write_bytes(b'old\n')
                        delta = root / 'change.patch'
                        delta.write_bytes(PATCH)
                        config = root / 'gitconfig'
                        config.write_bytes(b'')
                        env = {k: v for k, v in os.environ.items()
                               if not k.upper().startswith('GIT_')}
                        env.update(GIT_CONFIG_NOSYSTEM='1',
                                   GIT_CONFIG_GLOBAL=str(config),
                                   GIT_CEILING_DIRECTORIES=str(root))
                        if source == 'global':
                            config.write_bytes(f'[core]\n\tautocrlf = {value}\n'.encode())
                        else:
                            env.update(GIT_CONFIG_COUNT='1',
                                       GIT_CONFIG_KEY_0='core.autocrlf',
                                       GIT_CONFIG_VALUE_0=value)
                        with patch.dict(os.environ, env, clear=True):
                            git_check(work, delta)
                            self.assertEqual(target.read_bytes(), b'old\n')
                            git_check(work, delta, apply=True)
                            self.assertEqual(target.read_bytes(), b'new\n')
                            for apply in (False, True):
                                with self.assertRaisesRegex(ValueError, '^patch_conflict$'):
                                    git_check(work, delta, apply=apply)
                                self.assertEqual(target.read_bytes(), b'new\n')
