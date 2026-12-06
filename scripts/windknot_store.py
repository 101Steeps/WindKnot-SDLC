"""Local runtime state and exact Git snapshot handling for the Windows launcher."""
from contextlib import contextmanager
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory
from zipfile import BadZipFile, ZipFile


SCHEMA = 1
BACKEND = 'scripts/lite_opencode.py'
CONFIG = 'config/lite/opencode/opencode.example.jsonc'
COMMIT = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})')
SHA256 = re.compile(r'[0-9a-f]{64}')
SEGMENT = re.compile(r'[a-zA-Z0-9_.-]+')
DEVICE = re.compile(r'CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]', re.I)


class Blocked(Exception):
    """A safe, fixed diagnostic for CLI output."""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def read_json(path):
    return json.loads(path.read_bytes())


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        with temporary.open('wb') as stream:
            stream.write(encode(value) + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def lock(path, blocker):
    """The OS releases the lock on process exit, including interrupted writes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('a+b') as handle:
        try:
            if os.name == 'nt':
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Blocked(blocker) from None
        yield handle


def git(root, *args):
    # Git context must come from the registered checkout, never the calling shell.
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('GIT_')}
    env.update(GIT_NO_LAZY_FETCH='1', GIT_NO_REPLACE_OBJECTS='1', GIT_OPTIONAL_LOCKS='0',
               GIT_TERMINAL_PROMPT='0')
    executable = 'git.exe' if os.name == 'nt' else 'git'
    paths = (Path(part) for part in os.get_exec_path(env))
    git_path = next((str(path / executable) for path in paths
                     if path.is_absolute() and (path / executable).is_file()), None)
    if git_path is None:
        raise Blocked('source_git_unavailable')
    try:
        completed = subprocess.run([git_path, '-c', 'core.longpaths=true', '-c', 'core.fsmonitor=false', '-C', str(root), *args], env=env,
                                   capture_output=True, check=True, timeout=45)
    except (OSError, subprocess.SubprocessError):
        raise Blocked('source_git_unavailable') from None
    return completed.stdout


def worktrees(root):
    for record in git(root, 'worktree', 'list', '--porcelain', '-z').split(b'\0\0'):
        fields = dict(field.split(b' ', 1) for field in record.split(b'\0') if b' ' in field)
        if b'HEAD' not in fields or b'worktree' not in fields:
            continue
        commit = fields[b'HEAD'].decode('ascii')
        checkout = Path(os.fsdecode(fields[b'worktree']))
        try:
            dirty = git(checkout, 'status', '--porcelain=v1', '-z', '--untracked-files=all',
                        '--ignore-submodules=none')
            # Re-read HEAD so a checkout switch does not get classified against the old tip.
            if git(checkout, 'rev-parse', 'HEAD').strip() != fields[b'HEAD']:
                raise Blocked('worktree_changed')
            state = 'uncommitted' if dirty else 'clean'
        except Blocked:
            state = 'unavailable'
        yield commit, state


def local_changes(root):
    changes = {commit: set() for commit in
               git(root, 'for-each-ref', '--format=%(objectname)', 'refs/heads').decode('ascii').splitlines()}
    for commit, state in worktrees(root):
        if COMMIT.fullmatch(commit):
            changes.setdefault(commit, set()).add(state)
    return changes


def require_candidate(root, commit):
    if not COMMIT.fullmatch(commit):
        raise Blocked('use_full_candidate_commit')
    states = local_changes(root).get(commit)
    if states is None:
        raise Blocked('candidate_no_longer_a_local_tip')
    if states - {'clean'}:
        raise Blocked('candidate_worktree_dirty_or_unavailable')


def portable(name):
    parts = name.split('/')
    return parts[0].lower() != '.local' and all(
        SEGMENT.fullmatch(part) and not part.endswith('.') and part.lower() != '.git'
        and not DEVICE.fullmatch(part.split('.')[0]) for part in parts
    )


def archive(root, commit, destination):
    tree = {}
    for entry in git(root, 'ls-tree', '-r', '-z', commit).split(b'\0')[:-1]:
        meta, raw_name = entry.split(b'\t', 1)
        mode, kind, blob = meta.decode('ascii').split()
        name = raw_name.decode('utf-8')
        if mode not in ('100644', '100755') or kind != 'blob' or not portable(name):
            raise Blocked('unsupported_runtime_tree_entry')
        tree[name] = blob
    spellings = {}
    for name in tree:
        for path in (name, *(part.as_posix() for part in Path(name).parents)):
            other = spellings.setdefault(path.lower(), path)
            if other != path:
                raise Blocked('case_conflict_in_runtime_tree')
    result = {}
    with ZipFile(BytesIO(git(root, 'archive', '--format=zip', commit))) as package:
        for entry in package.infolist():
            if entry.is_dir():
                continue
            name = entry.filename
            if name in result or name not in tree:
                raise Blocked('runtime_archive_tree_mismatch')
            data = package.read(entry)
            git_blob = f'blob {len(data)}\0'.encode('ascii') + data
            algorithm = 'sha1' if len(tree[name]) == 40 else 'sha256'
            if hashlib.new(algorithm, git_blob).hexdigest() != tree[name]:
                raise Blocked('runtime_archive_blob_mismatch')
            path = destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            result[name] = digest(data)
    if result.keys() != tree.keys() or not {BACKEND, CONFIG} <= result.keys():
        raise Blocked('incomplete_runtime_tree')
    return result


def plain(path, kind):
    info = path.lstat()
    if not kind(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise Blocked('runtime_snapshot_contains_link_or_special_file')


def verify_tree(root, inventory):
    directories = {part.as_posix() for path in inventory for part in Path(path).parents}
    plain(root, stat.S_ISDIR)

    def walk(directory):
        for path in directory.iterdir():
            name = path.relative_to(root).as_posix()
            if name == '.local':
                plain(path, stat.S_ISDIR)
            elif name in directories:
                plain(path, stat.S_ISDIR)
                yield from walk(path)
            elif name in inventory:
                plain(path, stat.S_ISREG)
                if digest(path.read_bytes()) != inventory[name]:
                    raise Blocked('runtime_snapshot_bytes_changed')
                yield name
            else:
                raise Blocked('runtime_snapshot_has_unexpected_files')

    if set(walk(root)) != inventory.keys():
        raise Blocked('runtime_snapshot_incomplete')


class Store:
    def __init__(self, home):
        self.home = home
        self.releases = home / 'releases'
        self.pointer = home / 'stable.json'

    def selected(self):
        if not self.pointer.exists():
            return {'schema': SCHEMA, 'selected': None, 'previous': None}
        state = read_json(self.pointer)
        if (not isinstance(state, dict) or state.keys() != {'schema', 'selected', 'previous'}
                or state['schema'] != SCHEMA or state['selected'] is None):
            raise Blocked('stable_manifest_invalid')
        for entry in (state['selected'], state['previous']):
            if entry is not None and (
                not isinstance(entry, dict) or entry.keys() != {'identity', 'policy_sha256', 'evidence'}
                or not isinstance(entry['identity'], dict)
                or not COMMIT.fullmatch(entry['identity'].get('commit', ''))
                or not SHA256.fullmatch(entry['policy_sha256'])
                or not isinstance(entry['evidence'], dict) or not entry['evidence']
                or any(not SHA256.fullmatch(value) for value in entry['evidence'].values())
            ):
                raise Blocked('stable_manifest_invalid')
        return state

    def load(self, channel, commit, expected=None):
        if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
            raise Blocked('runtime_identity_invalid')
        release = self.releases / channel / commit
        source = release / 'source'
        plain(self.releases, stat.S_ISDIR)
        plain(release.parent, stat.S_ISDIR)
        plain(release, stat.S_ISDIR)
        plain(release / 'inventory.json', stat.S_ISREG)
        inventory = read_json(release / 'inventory.json')
        if (not isinstance(inventory, dict) or not {BACKEND, CONFIG} <= inventory.keys()
                or any(not portable(name) or not isinstance(value, str) or not SHA256.fullmatch(value)
                       for name, value in inventory.items())):
            raise Blocked('runtime_inventory_invalid')
        identity = {'commit': commit, 'source_sha256': digest(encode(inventory)),
                    'backend': BACKEND, 'backend_sha256': inventory[BACKEND],
                    'config_sha256': inventory[CONFIG], 'runtime_schema': SCHEMA}
        if expected is not None and identity != expected:
            raise Blocked('runtime_snapshot_identity_changed')
        verify_tree(source, inventory)
        return identity, source

    def prepare(self, root, channel, commit):
        require_candidate(root, commit)
        self.releases.mkdir(parents=True, exist_ok=True)
        plain(self.releases, stat.S_ISDIR)
        channel_root = self.releases / channel
        channel_root.mkdir(exist_ok=True)
        plain(channel_root, stat.S_ISDIR)
        release = channel_root / commit
        # Always derive the candidate identity independently of pre-existing local inventory.
        try:
            with TemporaryDirectory(dir=channel_root, prefix='.prepare-') as directory:
                prepared = Path(directory) / 'release'
                inventory = archive(root, commit, prepared / 'source')
                atomic_json(prepared / 'inventory.json', inventory)
                if not release.exists():
                    os.rename(prepared, release)
        except (BadZipFile, UnicodeError):
            raise Blocked('runtime_archive_invalid') from None
        identity, source = self.load(channel, commit)
        if identity['source_sha256'] != digest(encode(inventory)):
            raise Blocked('runtime_snapshot_differs_from_commit')
        return identity, source
