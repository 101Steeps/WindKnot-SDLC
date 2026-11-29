"""Fail-closed admission for explicit, bounded artifact-only snapshots."""
import ast
import hashlib
from pathlib import Path, PurePosixPath
import re


def scan(path, data):
    name = PurePosixPath(path)
    if (name.is_absolute() or '\\' in path or ':' in path or '..' in name.parts
            or any(p.lower() in {'.git', '.codex', '.env', 'node_modules', '.venv'} for p in name.parts)
            or name.name.lower().startswith(('cookies', 'credentials', 'auth.'))):
        raise ValueError('Excluded snapshot path')
    text = data.decode('utf-8')
    if len(data) > 32768 or re.search(
            r'(?i)(-----BEGIN .*PRIVATE KEY|(?:api[_-]?key|password|secret|token)\s*[:=]\s*[\x22\x27][^\x22\x27]{8,}|gh[pousr]_[a-z0-9]{20,}|sk-[a-z0-9]{20,}|(?<![A-Za-z0-9_])[A-Z]:[\\/]|/Users/|/home/|[\w.+-]+@[\w.-]+\.[a-z]{2,})', text):
        raise ValueError('Snapshot requires sanitisation')
    return hashlib.sha256(data).hexdigest()


def admit(root, inventory, read_scope, write_scope, *, disclosure=False):
    root = Path(root)
    if not root.is_dir() or root.is_symlink():
        raise ValueError('Expected isolated snapshot directory')
    found = {}
    for path in root.rglob('*'):
        if path.is_symlink() or getattr(path.lstat(), 'st_file_attributes', 0) & 0x400:
            raise ValueError('Reparse points are excluded')
        if path.is_file():
            relative = path.relative_to(root).as_posix()
            found[relative] = scan(relative, path.read_bytes())
    if found != inventory or set(found) != set(read_scope) or not set(write_scope) <= set(read_scope):
        raise ValueError('Snapshot inventory or scope mismatch')
    return {'inventory': found, 'execution': 'static-only', 'cloudDisclosure': disclosure}


def accept_initializer(source):
    """Independent non-executing acceptance: module docstring and comments only."""
    if not isinstance(source, str) or len(source.encode()) > 2048:
        raise ValueError('Invalid initializer size')
    tree = ast.parse(source)
    if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.Expr)
            or not isinstance(tree.body[0].value, ast.Constant)
            or not isinstance(tree.body[0].value.value, str)
            or not tree.body[0].value.value.strip()):
        raise ValueError('Initializer must contain only a module docstring')
    compile(tree, '<admitted-initializer>', 'exec')  # Never execute generated code.
    return hashlib.sha256(source.encode()).hexdigest()
