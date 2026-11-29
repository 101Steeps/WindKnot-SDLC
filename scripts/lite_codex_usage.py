"""Read only numeric counters for the explicitly bound local Codex thread."""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat


UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
FIELDS = {'input': 'input_tokens', 'cached_input': 'cached_input_tokens',
          'output': 'output_tokens', 'reasoning_output': 'reasoning_output_tokens',
          'cache_write_input': 'cache_write_input_tokens'}
EVENTS = (b'"session_meta"', b'"turn_context"', b'"task_started"', b'"task_complete"',
          b'"token_count"', b'"context_compacted"', b'"compacted"')
MAX_LOG = 128 * 1024 * 1024
MAX_LINE = 8 * 1024 * 1024


def opaque(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()


def ordinary(path, directory=False):
    mode = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    return kind(mode.st_mode) and not getattr(mode, 'st_file_attributes', 0) & 0x400


def locate(root, thread):
    if not UUID.fullmatch(thread):
        raise ValueError('unbound_thread')
    if not all(ordinary(path, True) for path in (root, *root.parents)):
        raise ValueError('untrusted_log_root')
    date_folders = [root]
    for pattern in (r'20\d\d', r'0[1-9]|1[0-2]', r'0[1-9]|[12]\d|3[01]'):
        date_folders = [p for folder in date_folders for p in folder.iterdir()
                        if re.fullmatch(pattern, p.name) and ordinary(p, True)]
        if len(date_folders) > 4096:
            raise ValueError('log_discovery_limit')
    pattern = re.compile(r'rollout-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-' + thread + r'\.jsonl')
    paths = [p for folder in date_folders for p in folder.iterdir()
             if pattern.fullmatch(p.name) and ordinary(p)]
    if len(paths) != 1:
        raise ValueError('ambiguous_log')
    return paths[0]


def parse_stream(stream, thread, identity, bound_turn=None):
    source = opaque('codex-rollout', thread, *identity)
    meta = False
    epoch = 0
    turn = None
    current_model = {}
    first = last = timestamp = None
    observed = 0
    completed = False
    raw_previous = None
    warning = None
    while True:
        offset = stream.tell()
        raw = stream.readline(MAX_LINE + 1)
        if len(raw) > MAX_LINE or offset > MAX_LOG:
            raise ValueError('log_read_limit')
        if not raw or not raw.endswith(b'\n'):
            break
        if not any(event in raw for event in EVENTS):
            continue
        try:
            value = json.loads(raw)
            payload = value['payload']
            kind = payload.get('type') if value['type'] == 'event_msg' else value['type']
        except (ValueError, AttributeError, KeyError, TypeError):
            continue
        if kind == 'session_meta':
            if meta or payload.get('id') != thread or payload.get('session_id', thread) != thread:
                raise ValueError('unbound_thread')
            meta = True
        if not meta:
            continue
        if kind == 'task_started' and UUID.fullmatch(str(payload.get('turn_id', ''))):
            next_turn = opaque(thread, payload['turn_id'])
            if bound_turn == turn and turn is not None:
                break
            turn = next_turn
            first = last = timestamp = None
            observed = 0
            completed = False
            current_model = {}
            warning = None
        if kind == 'turn_context' and turn == opaque(thread, payload.get('turn_id')):
            current_model = {key: payload.get(key) for key in ('model', 'effort')
                             if re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', str(payload.get(key, '')))}
        if kind in {'compacted', 'context_compacted'}:
            epoch += 1
            first = last = None
            raw_previous = None
            warning = 'compaction'
        if kind == 'task_complete' and turn == opaque(thread, payload.get('turn_id')):
            completed = True
        if kind != 'token_count' or not turn:
            continue
        info = payload.get('info')
        total = info.get('total_token_usage') if isinstance(info, dict) else None
        if not isinstance(total, dict):
            continue
        counts = {k: total.get(v) for k, v in FIELDS.items()}
        if any(v is not None and (type(v) is not int or v < 0) for v in counts.values()):
            warning = 'invalid_counter'
            continue
        if counts['input'] is None or counts['output'] is None:
            continue
        try:
            instant = datetime.fromisoformat(value['timestamp'])
            if instant.tzinfo is None:
                continue
        except (ValueError, KeyError, TypeError):
            continue
        if timestamp is not None and instant < timestamp:
            warning = 'out_of_order'
            continue
        timestamp = instant
        if raw_previous is not None and any(
                n is not None and raw_previous[k] is not None and n < raw_previous[k]
                for k, n in counts.items()):
            epoch += 1
            first = last = None
            warning = 'counter_reset'
        if raw_previous == counts and last is not None:
            continue
        raw_previous = counts
        last = {'source_id': source, 'epoch': epoch, 'sequence': offset, 'tokens': counts,
                'timestamp': instant.isoformat()}
        if first is None:
            first = last
        observed += 1
    if not meta or turn is None or (bound_turn is not None and turn != bound_turn):
        raise ValueError('unbound_turn')
    return {'turn_id': turn, 'start': first, 'end': last, 'observed_events': observed,
            'pending_final_usage': not completed, 'warning': warning, **current_model}


def observe(bound_turn=None):
    thread = os.environ.get('CODEX_THREAD_ID', '')
    if not thread or thread != os.environ.get('CODEX_SESSION_ID'):
        raise ValueError('unbound_thread')
    profile = os.environ.get('USERPROFILE')
    if not profile:
        raise ValueError('untrusted_log_root')
    path = locate(Path(profile) / '.codex' / 'sessions', thread)
    before = path.stat(follow_symlinks=False)
    if not 0 < before.st_size <= MAX_LOG:
        raise ValueError('log_read_limit')
    with path.open('rb') as log:
        opened = os.fstat(log.fileno())
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError('log_identity_changed')
        return parse_stream(log, thread, (opened.st_dev, opened.st_ino), bound_turn)
