"""Install only the standard-library coordinator into a fresh private Linux home."""
import argparse
import os
import shlex
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from windknot_store import atomic_json, digest, git

QUALIFICATION_MODULES = (
    'windknot_verification.py', 'lite_hybrid.py', 'lite_literal_acceptance.py',
    'lite_mission.py', 'lite_opencode_consumer.py', 'lite_opencode_github.py',
    'lite_opencode_policy.py', 'lite_opencode_workflow.py', 'lite_profiles.py',
    'lite_usage.py', 'lite_codex_usage.py', 'lite_usage_primitives.py',
    'pragmatic_admission.py', 'windknot_store.py',
)


def install(source, destination):
    source = source.resolve(strict=True)
    destination = destination.absolute()
    if sys.platform != 'linux' or sys.version_info[:2] != (3, 14):
        raise ValueError('Linux Python 3.14 required')
    if destination.exists() or any(p.is_symlink() for p in (destination, *destination.parents)):
        raise ValueError('Fresh unlinked installation path required')
    if not destination.parent.is_dir():
        raise ValueError('Installation parent must already exist')
    if Path(git(source, 'rev-parse', '--show-toplevel').decode().strip()) != source:
        raise ValueError('Source must be the engine checkout root')
    probe = subprocess.run(['git', '-C', str(destination.parent), 'rev-parse',
                            '--absolute-git-dir'], capture_output=True, timeout=10,
                           env={k: v for k, v in os.environ.items()
                                if not k.upper().startswith('GIT_')})
    if probe.returncode == 0:
        raise ValueError('Install outside Git repositories')
    with TemporaryDirectory(prefix='.windknot-install-', dir=destination.parent) as staging:
        root = Path(staging) / 'runtime'
        root.mkdir(mode=0o700)
        (root / 'bin').mkdir(mode=0o700)
        for name in ('windknot_runtime.py', 'windknot_store.py',
                     'lite_mission.py', 'pragmatic_admission.py',
                     'windknot_projection.py', 'windknot_tui.py', 'windknot_owner.py',
                     'windknot_claude_review.py'):
            shutil.copyfile(source / 'scripts' / name, root / 'bin' / name)
        qualification_runtime = root / 'bin' / 'qualification-runtime'
        qualification_runtime.mkdir(mode=0o700)
        for name in QUALIFICATION_MODULES:
            shutil.copyfile(source / 'scripts' / name, qualification_runtime / name)
        launcher = root / 'bin' / 'windknot'
        launcher.write_text('#!/bin/sh\n'
                            'DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P) || exit 1\n'
                            'case "$1" in\n'
                            '  "") set -- tui ;;\n'
                            '  status|doctor) command=$1; shift; set -- "$command" --headless "$@" ;;\n'
                            'esac\n'
                            'exec ' + shlex.quote(sys.executable) +
                            ' -B -E -s "$DIR/windknot_runtime.py" "$@"\n')
        launcher.chmod(0o700)
        atomic_json(root / 'install.json', {'schema': 1, 'source': str(source)})
        # An empty capability authorizes no issue, model, tool or commit.
        atomic_json(root / 'consumer.json', {})
        atomic_json(root / 'policy.json', {
            'schema': 1, 'required_checks': ['linux-scripted'],
            'consumer_sha256': digest((root / 'consumer.json').read_bytes())})
        root.rename(destination)
    return destination


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--install-root', type=Path, required=True)
    args = parser.parse_args()
    print(install(args.source, args.install_root))
