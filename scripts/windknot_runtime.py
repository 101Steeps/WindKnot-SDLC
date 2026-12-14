"""WindKnot's local PowerShell runtime coordinator. No inference or publication."""
import argparse
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from io import StringIO
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from lite_mission import MODEL as ENGINEERING_MODEL, Ollama, strict_json
from windknot_store import (BACKEND, COMMIT, CONFIG, SCHEMA, SHA256, Blocked, Store, atomic_json,
                            digest, encode, local_changes, lock, plain, read_json, require_candidate)


OPENCODE = '2.4.2'
AGENT = 'lite'
MODEL = 'ollama/qwen3.5:4b'
READ_ONLY_PROFILE_SHA256 = '091b7dcf829f56b2e5cd538989760fdd8c9a185a403cad5f8371f3e09933cb46'
READ_ONLY_TOOLS = ('lite_discover', 'lite_requirements', 'lite_status', 'lite_telemetry')
READ_ONLY_DENIED_TOOLS = ('lite_prepare_escalation', 'lite_progress', 'lite_propose')
CHANNELS = ('stable', 'candidate', 'development')
REQUIRED_GATES = {'security', 'provenance', 'independent_review'}
CHECK_ID = re.compile(r'[a-z][a-z0-9_-]{0,63}')
DEPENDENCIES = {
    'startup': 'startup_adapter_missing_or_unapproved_see_issue_9',
    'qualification': 'qualification_adapter_missing_or_unapproved_see_issues_5_and_8',
}

SESSION_FAILURE_STAGES = frozenset({
    'runtime_preflight', 'session_open', 'client_run', 'client_exit',
    'tool_execution', 'retry_summary_persistence', 'outcome_persistence',
    'session_cleanup',
})
SESSION_FAILURE_CATEGORIES = frozenset({
    'blocked', 'interrupted', 'timeout', 'os_error', 'subprocess_error',
    'value_error', 'type_error', 'key_error', 'runtime_error', 'other',
    'nonzero_exit',
})

def exception_category(error):
    """Return a fixed diagnostic class without retaining exception text."""
    if isinstance(error, Blocked):
        return 'blocked'
    if isinstance(error, KeyboardInterrupt):
        return 'interrupted'
    if isinstance(error, subprocess.TimeoutExpired):
        return 'timeout'
    if isinstance(error, OSError):
        return 'os_error'
    if isinstance(error, subprocess.SubprocessError):
        return 'subprocess_error'
    if isinstance(error, ValueError):
        return 'value_error'
    if isinstance(error, TypeError):
        return 'type_error'
    if isinstance(error, KeyError):
        return 'key_error'
    if isinstance(error, RuntimeError):
        return 'runtime_error'
    return 'other'

def blocked_failure_stage(error):
    """Map fixed public blockers to a bounded lifecycle boundary."""
    reason = str(error)
    if reason == 'managed_session_cleanup_failed':
        return 'session_cleanup'
    if reason == 'retry_summary_persistence_failed':
        return 'retry_summary_persistence'
    if reason == 'managed_session_outcome_persistence_failed':
        return 'outcome_persistence'
    if reason.startswith('opencode_'):
        return 'session_open'
    return 'runtime_preflight'


def is_sha(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def load_policy(home, *, headless=False):
    path = home / 'policy.json'
    if not path.exists():
        raise Blocked('owner_policy_missing')
    plain(path, stat.S_ISREG)
    data = path.read_bytes()
    policy = strict_json(data.decode('utf-8'))
    checks = policy.get('required_checks')
    if (policy.get('schema') != SCHEMA or not isinstance(checks, list) or not checks
            or any(not isinstance(check, str) or not CHECK_ID.fullmatch(check) for check in checks)
            or len(set(checks)) != len(checks) or REQUIRED_GATES.intersection(checks)
            or not is_sha(policy.get('consumer_sha256') if headless
                          else policy.get('opencode_sha256'))):
        raise Blocked('owner_policy_invalid')
    return policy, digest(data)


def load_integration(home, policy, name):
    expected = policy.get(name + '_sha256')
    path = home / 'integrations' / (name + '.py')
    if not is_sha(expected) or not path.is_file():
        raise Blocked(DEPENDENCIES[name])
    plain(path.parent, stat.S_ISDIR)
    plain(path, stat.S_ISREG)
    data = path.read_bytes()
    if digest(data) != expected:
        raise Blocked(DEPENDENCIES[name])
    namespace = {'__file__': str(path), '__name__': 'windknot_' + name + '_integration'}
    if name == 'qualification':
        # Qualification evidence must be validated by this installed runtime,
        # never by Python modules from the candidate snapshot under test.
        namespace['__trusted_scripts__'] = Path(__file__).resolve().parent / 'qualification-runtime'
    try:
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            exec(compile(data, str(path), 'exec'), namespace)
        operation = namespace['verify' if name == 'qualification' else 'open_session']
        if not callable(operation):
            raise TypeError
        return operation
    except Exception:
        raise Blocked(DEPENDENCIES[name]) from None


def environment(workspace):
    allowed = {'SYSTEMROOT', 'WINDIR', 'PATH', 'COMSPEC', 'PATHEXT', 'TEMP', 'TMP'}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    for key, name in (('HOME', 'home'), ('USERPROFILE', 'home'), ('APPDATA', 'config'),
                      ('LOCALAPPDATA', 'data'), ('XDG_CONFIG_HOME', 'config'),
                      ('XDG_DATA_HOME', 'data'), ('XDG_STATE_HOME', 'state'),
                      ('XDG_CACHE_HOME', 'cache')):
        private = workspace / name
        private.mkdir(exist_ok=True)
        plain(private, stat.S_ISDIR)
        env[key] = str(private)
    return env


def compatible_cli(policy, workspace, env):
    default = (Path(os.environ.get('LOCALAPPDATA', '')) /
               'Programs/ai.opencode.desktop/resources/opencode-cli.exe')
    cli = Path(policy.get('opencode_path', default))
    if not cli.is_absolute() or cli.name.lower() != 'opencode-cli.exe' or not cli.is_file():
        raise Blocked('pinned_opencode_cli_missing')
    plain(cli, stat.S_ISREG)
    if digest(cli.read_bytes()) != policy['opencode_sha256']:
        raise Blocked('opencode_executable_hash_mismatch')
    try:
        version = subprocess.run([str(cli), '--version'], cwd=workspace, env=env,
                                 capture_output=True, timeout=15, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        raise Blocked('opencode_version_check_failed') from None
    if version not in (OPENCODE.encode('ascii'), ('opencode v' + OPENCODE).encode('ascii')):
        raise Blocked('opencode_version_unsupported')
    return cli


def check_ollama():
    try:
        tags = Ollama().request('GET', '/api/tags', timeout=3)['models']
        for name in (MODEL.split('/', 1)[1], ENGINEERING_MODEL):
            matches = [entry for entry in tags if entry.get('name') == name]
            if (len(matches) != 1 or not is_sha(matches[0].get('digest'))
                    or matches[0].get('remote_host') or matches[0].get('remote_model')):
                raise Blocked('required_local_ollama_model_unavailable')
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise Blocked('local_ollama_unavailable') from error


def expected_startup(identity, source, profile_mode='production'):
    config = strict_json((source / CONFIG).read_text(encoding='utf-8'))
    tools = sorted(rule['resource'].removesuffix(':*') for rule in config['policies']
                   if rule['action'] == 'tool.use' and rule['effect'] == 'allow')
    if (config['default_agent'] != AGENT or config['model'] != MODEL
            or config['agents'][AGENT]['model'] != MODEL
            or not tools or any(not tool.startswith('lite_') for tool in tools)
            or len(tools) != len(set(tools))):
        raise Blocked('runtime_profile_invalid')
    expected = {'identity': identity, 'backend_path': str(source / BACKEND), 'agent': AGENT,
                'model': MODEL, 'opencode_version': OPENCODE, 'tools': tools,
                'provider': 'ollama', 'local_only': True, 'mcp_connected': True}
    if profile_mode == 'candidate_read_only':
        expected['profile'] = {'mode': profile_mode,
                               'permissions_sha256': READ_ONLY_PROFILE_SHA256,
                               'allowed_tools': list(READ_ONLY_TOOLS),
                               'denied_tools': list(READ_ONLY_DENIED_TOOLS)}
    elif profile_mode != 'production':
        raise Blocked('opencode_candidate_read_only_profile_unavailable')
    return expected


def evidence(receipt, identity, policy, policy_sha):
    expected = REQUIRED_GATES | set(policy['required_checks'])
    if (not isinstance(receipt, dict) or receipt.get('schema') != SCHEMA
            or receipt.get('identity') != identity or receipt.get('policy_sha256') != policy_sha
            or not isinstance(receipt.get('checks'), dict) or receipt['checks'].keys() != expected):
        raise Blocked('qualification_evidence_missing_or_stale')
    references = {}
    for name, check in receipt['checks'].items():
        if (not isinstance(check, dict) or check.get('outcome') != 'pass'
                or not is_sha(check.get('evidence_sha256'))):
            raise Blocked('required_qualification_gate_failed')
        if name == 'independent_review':
            reviewer = check.get('reviewer')
            implementer = check.get('implementer')
            if (not isinstance(reviewer, str) or not reviewer.strip()
                    or not isinstance(implementer, str) or not implementer.strip()
                    or reviewer.strip().casefold() == implementer.strip().casefold()):
                raise Blocked('independent_review_required')
        references[name] = check['evidence_sha256']
    return references


class Runtime:
    def __init__(self, home, root):
        self.home = home
        self.root = root
        self.store = Store(home)

    def state_lock(self):
        return lock(self.home / 'state.lock', 'runtime_state_busy_retry')

    def session_lock(self, channel):
        return lock(self.home / 'sessions' / (channel + '.lock'), 'channel_session_already_running')

    def running_path(self, channel):
        return self.home / 'sessions' / (channel + '.json')

    def event(self, event, **fields):
        now = datetime.now(timezone.utc).isoformat(timespec='microseconds')
        try:
            atomic_json(self.home / 'events' / (now.replace(':', '-') + '-' + uuid4().hex + '.json'),
                        {'time': now, 'event': event, **fields})
        except OSError:
            print('WindKnot event log unavailable.', file=sys.stderr)

    def event_required(self, event, **fields):
        """Persist mandatory audit evidence or fail the lifecycle closed."""
        now = datetime.now(timezone.utc).isoformat(timespec='microseconds')
        directory = self.home / 'events'
        try:
            plain(self.home, stat.S_ISDIR)
            directory.mkdir(exist_ok=True)
            plain(directory, stat.S_ISDIR)
            payload = {'time': now, 'event': event, **fields}
            if len(encode(payload)) > 16384:
                raise Blocked('runtime_event_size_invalid')
            for _ in range(3):
                path = directory / (now.replace(':', '-') + '-' + uuid4().hex + '.json')
                try:
                    path.lstat()
                except FileNotFoundError:
                    break
            else:
                raise Blocked('runtime_event_path_collision')
            atomic_json(path, payload)
            plain(path, stat.S_ISREG)
        except Blocked as error:
            raise Blocked(str(error) if str(error).isidentifier()
                          else 'runtime_event_log_unavailable') from None
        except (OSError, ValueError, TypeError):
            raise Blocked('runtime_event_log_unavailable') from None

    @staticmethod
    def retry_summary(run):
        server = getattr(run, '__self__', None)
        env = getattr(server, 'env', None)
        if not isinstance(env, dict):
            raise Blocked('retry_summary_session_unavailable')
        challenge = env.get('LITE_STARTUP_CHALLENGE')
        receipts = env.get('LITE_STARTUP_RECEIPTS')
        if (not isinstance(challenge, str) or not re.fullmatch(r'[a-f0-9]{32}', challenge)
                or not isinstance(receipts, str)):
            raise Blocked('retry_summary_session_unavailable')
        try:
            temp = Path(env['TEMP']).resolve(strict=True)
            temporary = Path(env['TMP']).resolve(strict=True)
            directory = Path(receipts).resolve(strict=True)
            plain(temp, stat.S_ISDIR)
            plain(directory, stat.S_ISDIR)
            if (temp != temporary or temp.name != 'tmp' or directory.parent != temp.parent
                    or not directory.name.startswith('mcp-')):
                raise Blocked('retry_summary_session_path_invalid')
            path = directory / 'invalid-call-ledger.state'
            plain(path, stat.S_ISREG)
            if path.stat().st_size > 8192:
                raise Blocked('retry_summary_size_invalid')
            ledger = read_json(path)
        except Blocked:
            raise
        except (KeyError, OSError, ValueError, TypeError, RecursionError):
            raise Blocked('retry_summary_unavailable') from None
        launch_id = digest(bytes.fromhex(challenge))
        if (not isinstance(ledger, dict)
                or ledger.keys() != {'schema', 'challenge_sha256', 'failed_total', 'uncertain',
                                    'uncertain_reason', 'terminal_reason', 'entries', 'pending',
                                    'completed'}
                or ledger.get('schema') != 1 or ledger.get('challenge_sha256') != launch_id
                or type(ledger.get('failed_total')) is not int
                or not 0 <= ledger['failed_total'] <= 6
                or type(ledger.get('uncertain')) is not bool
                or not isinstance(ledger.get('entries'), list)
                or len(ledger['entries']) > 6
                or not isinstance(ledger.get('pending'), list)
                or len(ledger['pending']) > 64
                or not isinstance(ledger.get('completed'), list)
                or len(ledger['completed']) > 64
                or len(ledger['pending']) + len(ledger['completed']) > 64):
            raise Blocked('retry_summary_state_invalid')
        total = 0
        signatures = set()
        for item in ledger['entries']:
            if (not isinstance(item, dict)
                    or item.keys() != {'signature', 'reason', 'occurrences'}
                    or not isinstance(item.get('signature'), str)
                    or not re.fullmatch(r'[a-f0-9]{64}', item['signature'])
                    or item['signature'] in signatures
                    or not isinstance(item.get('reason'), str)
                    or not item['reason'].isidentifier()
                    or type(item.get('occurrences')) is not int
                    or not 1 <= item['occurrences'] <= 2):
                raise Blocked('retry_summary_state_invalid')
            signatures.add(item['signature'])
            total += item['occurrences']
        if (total != ledger['failed_total']
                or any(not isinstance(item, str) or not re.fullmatch(r'[a-f0-9]{64}', item)
                       for item in ledger['pending'] + ledger['completed'])
                or len(set(ledger['pending'])) != len(ledger['pending'])
                or len(set(ledger['completed'])) != len(ledger['completed'])
                or set(ledger['pending']) & set(ledger['completed'])):
            raise Blocked('retry_summary_state_invalid')
        pending = len(ledger['pending'])
        completed = len(ledger['completed'])
        uncertain = ledger['uncertain'] or bool(pending)
        uncertain_reason = ledger.get('uncertain_reason')
        terminal_reason = ledger.get('terminal_reason')
        if pending:
            uncertain_reason = 'tool_execution_interrupted'
            terminal_reason = 'tool_outcome_unknown'
        if (uncertain_reason is not None and (not isinstance(uncertain_reason, str)
                                               or not uncertain_reason.isidentifier())
                or terminal_reason is not None and (not isinstance(terminal_reason, str)
                                                     or not terminal_reason.isidentifier())):
            raise Blocked('retry_summary_state_invalid')
        return {'schema': 1, 'launch_id': launch_id, 'failed_total': ledger['failed_total'],
                'uncertain': uncertain, 'uncertain_reason': uncertain_reason,
                'terminal_reason': terminal_reason,
                'entries': ledger['entries'], 'pending_count': pending,
                'completed_count': completed}

    @staticmethod
    def session_outcome_report(commit, exit_code, session_failure, summary,
                               failure_stage=None, failure_category=None):
        """Describe only what the managed session can prove after its CLI exits."""
        if type(exit_code) is not int:
            exit_code = None
        failure = (session_failure if isinstance(session_failure, str)
                   and session_failure.isidentifier() else None)
        if not isinstance(failure_stage, str) or failure_stage not in SESSION_FAILURE_STAGES:
            failure_stage = None
        if (not isinstance(failure_category, str)
                or failure_category not in SESSION_FAILURE_CATEGORIES):
            failure_category = None
        retry_reason = summary.get('terminal_reason')
        if not retry_reason and summary.get('uncertain'):
            retry_reason = summary.get('uncertain_reason') or 'tool_outcome_unknown'
        if failure or retry_reason:
            state = 'BLOCKED'
            reason = failure or retry_reason
        else:
            state = 'INCOMPLETE'
            reason = 'task_completion_unverified'
        message = ('INCOMPLETE: task completion unverified; termination unknown'
                   if state == 'INCOMPLETE' else 'BLOCKED: ' + reason)
        return {'schema': 1, 'commit': commit, 'process_exit_code': exit_code,
                'session_failure': failure, 'failure_stage': failure_stage,
                'failure_category': failure_category,
                'state': state, 'reason': reason, 'message': message,
                'retry_summary_sha256': digest(encode(summary)),
                'termination_reason': 'unknown', 'activity': 'unknown',
                'retrieval': 'unknown', 'task_completion': 'unverified',
                'review': 'pending', 'integration': 'not_applied'}

    def log(self):
        for path in sorted((self.home / 'events').glob('*.json'))[-30:]:
            item = read_json(path)
            commit = item.get('commit', '')
            if commit and not COMMIT.fullmatch(commit):
                raise Blocked('runtime_log_invalid')
            print(item['time'], item['event'], commit, item.get('reason', ''))

    def running(self, channel):
        try:
            with self.session_lock(channel):
                return self.stale_session_marker(channel)
        except Blocked:
            try:
                return read_json(self.running_path(channel))
            except FileNotFoundError:
                return {'state': 'starting'}

    def stale_session_marker(self, channel):
        """Return only a safe marker summary when no process owns the channel lock."""
        marker = self.running_path(channel)
        result = {'state': 'stale', 'reason': 'stale_session_requires_reconciliation'}
        try:
            info = marker.lstat()
        except FileNotFoundError:
            return None
        except OSError:
            return result
        if (not stat.S_ISREG(info.st_mode)
                or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or info.st_size > 4096):
            return result
        try:
            with marker.open('rb') as stream:
                raw = stream.read(4097)
            if len(raw) > 4096:
                return result
            value = strict_json(raw.decode('utf-8'))
            if (isinstance(value, dict) and set(value) == {'commit'}
                    and isinstance(value['commit'], str) and COMMIT.fullmatch(value['commit'])):
                result['commit'] = value['commit']
        except (Blocked, OSError, ValueError, TypeError, KeyError):
            pass
        return result

    def status(self, *, headless=False):
        with self.state_lock():
            state = self.store.selected()
            selected = state['selected']
            previous = state['previous']
            running = {channel: self.running(channel) for channel in CHANNELS}
            print('Selected stable:', selected['identity']['commit'] if selected else 'none')
            print('Previous approved:', previous['identity']['commit'] if previous else 'none')
            for channel, session in running.items():
                if session:
                    if session.get('state') == 'stale':
                        print(f'Stale {channel} session marker:', session.get('commit', 'unknown'),
                              '| reconciliation required')
                    else:
                        print(f'Running {channel}:', session.get('commit', 'starting'),
                              '| MCP verified' if session.get('commit') else '| awaiting preflight')
            if not any(running.values()):
                print('Running: none')
            if headless:
                print(f'Headless engineering model: {ENGINEERING_MODEL}')
            else:
                print(f'OpenCode pin: {OPENCODE} | agent: {AGENT} | model: {MODEL}')
            print('Cloud escalation: separate owner approval required')
            try:
                policy, policy_sha = load_policy(self.home, headless=headless)
                if selected:
                    self.load_approved(selected, policy_sha)
                for name, blocker in (() if headless else DEPENDENCIES.items()):
                    path = self.home / 'integrations' / (name + '.py')
                    if (not path.is_file() or not is_sha(policy.get(name + '_sha256'))
                            or digest(path.read_bytes()) != policy[name + '_sha256']):
                        print('Blocker:', blocker)
            except (Blocked, ValueError, KeyError, OSError) as error:
                print('Blocker:', str(error) if isinstance(error, Blocked) else 'local_state_invalid')
                policy_sha = None
            try:
                changes = local_changes(self.root)
            except Blocked:
                print('Blocker: source_git_unavailable')
                return
            for commit, states in sorted(changes.items()):
                approved = any(entry and entry['identity']['commit'] == commit
                               for entry in (selected, previous))
                active = any(session and session.get('commit') == commit for session in running.values())
                label = 'active' if active else 'promoted' if approved else 'committed'
                detail = ''
                if 'uncommitted' in states:
                    detail = 'uncommitted worktree changes'
                elif 'unavailable' in states:
                    detail = 'worktree unavailable'
                if not (active or approved):
                    label, detail = self.pending(commit, detail, policy_sha)
                print(f'{commit} {label}' + (f' | {detail}' if detail else ''))

    def pending(self, commit, detail, policy_sha):
        if detail:
            return ('uncommitted' if detail.startswith('uncommitted') else 'blocked'), detail
        record = self.home / 'attempts' / (commit + '.json')
        if record.exists():
            outcome = read_json(record)
            if outcome.get('state') == 'blocked':
                return 'blocked', outcome['reason']
            if policy_sha and outcome.get('policy_sha256') == policy_sha:
                try:
                    self.store.load('candidate', commit, outcome['identity'])
                    return 'qualified', 'owner promotion pending'
                except (Blocked, OSError, KeyError, ValueError):
                    return 'blocked', 'qualified snapshot missing or changed'
        return 'committed', 'verification pending'

    def load_approved(self, entry, policy_sha):
        if entry['policy_sha256'] != policy_sha:
            raise Blocked('approved_release_policy_changed')
        identity = entry['identity']
        return self.store.load('stable', identity['commit'], identity)

    def select(self, channel, commit, *, headless=False):
        if channel == 'stable':
            entry = self.store.selected()['selected']
            if entry is None:
                raise Blocked('no_promoted_runtime_use_test_and_update')
            policy, policy_sha = load_policy(self.home, headless=headless)
            return (*self.load_approved(entry, policy_sha), policy)
        policy, _ = load_policy(self.home, headless=headless)
        return (*self.store.prepare(self.root, channel, commit), policy)

    @contextmanager
    def open_session(self, channel, identity, source, policy, workspace, mode,
                     profile_mode='production'):
        if profile_mode == 'candidate_read_only' and channel != 'candidate':
            raise Blocked('opencode_candidate_read_only_profile_unavailable')
        operation = load_integration(self.home, policy, 'startup')
        workspace.mkdir(parents=True, exist_ok=True)
        plain(workspace, stat.S_ISDIR)
        env = environment(workspace)
        cli = compatible_cli(policy, workspace, env)
        check_ollama()
        expected = expected_startup(identity, source, profile_mode)
        request = {'schema': SCHEMA, 'mode': mode, 'channel': channel, 'identity': identity,
                   'backend_path': expected['backend_path'], 'source': str(source),
                   'template': str(source / CONFIG), 'workspace': str(workspace),
                   'python': sys.executable, 'opencode': str(cli),
                   'opencode_sha256': policy['opencode_sha256'], 'environment': env,
                   'profile_mode': profile_mode}
        # The adapter owns a single verified connection for the entire context. The
        # CLI must never start a second, unverified OpenCode process after this check.
        try:
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                connection = operation(request)
                session = connection.__enter__()
        except Blocked:
            raise
        except Exception:
            raise Blocked('opencode_mcp_preflight_failed') from None
        try:
            if not isinstance(session, tuple) or len(session) != 2:
                raise Blocked('opencode_effective_session_mismatch')
            observation, interactive = session
            if observation != expected or (mode == 'launch' and not callable(interactive)):
                raise Blocked('opencode_effective_session_mismatch')
            self.store.load(channel, identity['commit'], identity)
            if profile_mode == 'candidate_read_only':
                self.event_required('candidate_read_only_profile_verified',
                                    commit=identity['commit'],
                                    runtime_sha256=identity['source_sha256'],
                                    permissions_sha256=READ_ONLY_PROFILE_SHA256,
                                    allowed_tools=list(READ_ONLY_TOOLS),
                                    denied_tools=list(READ_ONLY_DENIED_TOOLS))
            yield interactive
        finally:
            try:
                with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                    connection.__exit__(*sys.exc_info())
            except Exception:
                raise Blocked('managed_session_cleanup_failed') from None

    def probe(self, channel, identity, source, policy, profile_mode='production'):
        directory = self.home / 'probes'
        directory.mkdir(exist_ok=True)
        plain(directory, stat.S_ISDIR)
        with TemporaryDirectory(dir=directory) as probe:
            with self.open_session(channel, identity, source, policy, Path(probe), 'doctor',
                                   profile_mode):
                pass

    def doctor(self, channel, commit, profile_mode='production'):
        with self.state_lock():
            identity, source, policy = self.select(channel, commit)
            self.probe(channel, identity, source, policy, profile_mode)
        suffix = ' | read-only candidate profile verified ' + READ_ONLY_PROFILE_SHA256[:12] \
            if profile_mode == 'candidate_read_only' else ''
        print(f'{channel} {identity["commit"]} | OpenCode {OPENCODE} | {MODEL} | MCP verified{suffix}')

    def qualify(self, commit, promote):
        if not COMMIT.fullmatch(commit):
            raise Blocked('use_full_candidate_commit')
        record = self.home / 'attempts' / (commit + '.json')
        with self.state_lock():
            try:
                policy, policy_sha = load_policy(self.home)
                identity, source = self.store.prepare(self.root, 'candidate', commit)
                operation = load_integration(self.home, policy, 'qualification')
                request = {'schema': SCHEMA, 'mode': 'update' if promote else 'test',
                           'identity': identity, 'source': str(source), 'policy_sha256': policy_sha,
                           'required_checks': sorted(REQUIRED_GATES | set(policy['required_checks']))}
                try:
                    with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                        receipt = operation(request)
                except Exception:
                    raise Blocked('qualification_adapter_failed') from None
                references = evidence(receipt, identity, policy, policy_sha)
                self.store.load('candidate', commit, identity)
                approval = {'identity': identity, 'policy_sha256': policy_sha,
                            'evidence': references}
                next_pointer = None
                if not promote:
                    self.probe('candidate', identity, source, policy)
                else:
                    pointer = self.store.selected()
                    if pointer['selected'] == approval:
                        self.load_approved(approval, policy_sha)
                    else:
                        stable, stable_source = self.store.prepare(self.root, 'stable', commit)
                        if stable != identity:
                            raise Blocked('promotion_snapshot_identity_changed')
                        self.probe('stable', stable, stable_source, policy)
                        previous = pointer['selected']
                        if previous and previous['identity']['commit'] == commit:
                            previous = pointer['previous']
                        next_pointer = {'schema': SCHEMA, 'selected': approval, 'previous': previous}
                require_candidate(self.root, commit)
                if load_policy(self.home)[1] != policy_sha:
                    raise Blocked('owner_policy_changed_during_qualification')
                atomic_json(record, {**approval, 'state': 'qualified'})
                if next_pointer:
                    atomic_json(self.store.pointer, next_pointer)
            except Blocked as error:
                atomic_json(record, {'state': 'blocked', 'reason': str(error)})
                self.event('promotion_blocked' if promote else 'qualification_blocked',
                           commit=commit, reason=str(error))
                raise
        action = 'promoted' if promote else 'qualified'
        self.event(action, commit=commit)
        print(f'{commit} {action}')

    def rollback(self):
        with self.state_lock():
            pointer = self.store.selected()
            previous = pointer['previous']
            if previous is None:
                raise Blocked('no_previous_approved_runtime')
            _, policy_sha = load_policy(self.home)
            identity, _ = self.load_approved(previous, policy_sha)
            atomic_json(self.store.pointer, {'schema': SCHEMA, 'selected': previous,
                                             'previous': pointer['selected']})
        self.event('rolled_back', commit=identity['commit'])
        print(f'{identity["commit"]} selected for next stable launch')

    def launch(self, channel, commit, profile_mode='production'):
        if profile_mode == 'candidate_read_only' and channel != 'candidate':
            raise Blocked('opencode_candidate_read_only_profile_unavailable')
        with ExitStack() as session:
            marker = self.running_path(channel)
            with self.state_lock():
                session.enter_context(self.session_lock(channel))
                if self.stale_session_marker(channel) is not None:
                    raise Blocked('stale_session_requires_reconciliation')
                identity, source, policy = self.select(channel, commit)
            commit = identity['commit']
            failure_stage = None
            failure_category = None
            try:
                workspace = self.home / 'workspaces' / channel / commit
                with self.open_session(channel, identity, source, policy, workspace, 'launch',
                                       profile_mode) as run:
                    atomic_json(marker, {'commit': commit})
                    self.event('started', commit=commit)
                    print(f'{channel} {commit} | OpenCode {OPENCODE} | {MODEL} | MCP verified',
                          flush=True)
                    self.launch_summary()
                    print('Cloud escalation: separate owner approval required', flush=True)
                    session_error = None
                    outcome = None
                    summary = None
                    summary_persisted = False
                    try:
                        try:
                            outcome = run()
                        except KeyboardInterrupt as error:
                            failure_stage = 'client_run'
                            failure_category = exception_category(error)
                            session_error = Blocked('managed_opencode_session_interrupted')
                        except Exception as error:
                            failure_stage = 'client_run'
                            failure_category = exception_category(error)
                            session_error = Blocked('managed_opencode_session_failed')
                        if session_error is None and (type(outcome) is not int or outcome != 0):
                            failure_stage = 'client_exit'
                            failure_category = 'nonzero_exit'
                            session_error = Blocked('managed_opencode_session_failed')
                    finally:
                        try:
                            summary = self.retry_summary(run)
                            self.event_required('invalid_call_retry_summary', commit=commit,
                                                summary=summary)
                            summary_persisted = True
                        except Blocked as audit_error:
                            if session_error is None:
                                failure_stage = 'retry_summary_persistence'
                                failure_category = exception_category(audit_error)
                                session_error = Blocked('retry_summary_persistence_failed')
                            else:
                                print('Retry summary persistence failed after session failure.',
                                      file=sys.stderr)
                                session_error.__cause__ = audit_error
                    if summary is not None and summary_persisted:
                        if session_error is None and (summary.get('terminal_reason')
                                                      or summary.get('uncertain')):
                            failure_stage = 'tool_execution'
                            failure_category = 'blocked'
                        report = self.session_outcome_report(
                            commit, outcome,
                            str(session_error) if session_error is not None else None,
                            summary, failure_stage, failure_category)
                        report_sha256 = digest(encode(report))
                        try:
                            self.event_required('managed_session_outcome', report=report,
                                                report_sha256=report_sha256)
                        except Blocked as audit_error:
                            if session_error is None:
                                failure_stage = 'outcome_persistence'
                                failure_category = exception_category(audit_error)
                                session_error = Blocked('managed_session_outcome_persistence_failed')
                            else:
                                print('Session outcome report persistence failed after session failure.',
                                      file=sys.stderr)
                                session_error.__cause__ = audit_error
                        else:
                            print(json.dumps({'managed_session_outcome': report,
                                              'report_sha256': report_sha256},
                                             sort_keys=True, separators=(',', ':')), flush=True)
                            if report['state'] == 'BLOCKED' and session_error is None:
                                session_error = Blocked(report['reason'])
                    if session_error is not None:
                        raise session_error
            except Blocked as error:
                # A later cleanup failure is its own lifecycle event, even when a
                # client failure was already recorded in the managed outcome.
                if str(error) == 'managed_session_cleanup_failed':
                    stage = 'session_cleanup'
                    category = 'blocked'
                else:
                    stage = failure_stage or blocked_failure_stage(error)
                    category = failure_category or exception_category(error)
                self.event('startup_or_session_blocked', commit=commit, reason=str(error),
                           failure_stage=stage, failure_category=category)
                raise
            finally:
                marker.unlink(missing_ok=True)

    def launch_summary(self):
        try:
            manifest = self.store.selected()
            promoted = {entry['identity']['commit'] for entry in
                        (manifest['selected'], manifest['previous']) if entry}
            changes = local_changes(self.root)
            pending = len(changes.keys() - promoted)
            dirty = sum('uncommitted' in states for states in changes.values())
            print(f'Pending local tips: {pending} | dirty tips: {dirty} | see windknot status', flush=True)
        except (Blocked, OSError, ValueError, KeyError, TypeError):
            print('Pending changes unavailable | see windknot status', flush=True)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'Invalid windknot arguments. Run windknot --help.\n')


def main():
    parser = Parser(prog='windknot')
    commands = parser.add_subparsers(dest='command', parser_class=Parser)
    status = commands.add_parser('status')
    status.add_argument('--headless', action='store_true')
    for command in ('rollback', 'logs'):
        commands.add_parser(command)
    for command in ('update', 'test', 'dev', 'candidate'):
        operation = commands.add_parser(command)
        operation.add_argument('commit')
        if command == 'candidate':
            operation.add_argument('--read-only', action='store_true')
    doctor = commands.add_parser('doctor')
    doctor.add_argument('--headless', action='store_true')
    doctor.add_argument('--read-only-candidate', action='store_true')
    choice = doctor.add_mutually_exclusive_group()
    choice.add_argument('--candidate', metavar='COMMIT')
    choice.add_argument('--dev', metavar='COMMIT')
    for command in ('run', 'resume', 'run-status', 'integrate', 'review-submit', 'resolve',
                    'reconcile-integration', 'hybrid-prepare', 'hybrid-continue', 'claude-review'):
        operation = commands.add_parser(command)
        operation.add_argument('issue_url')
        operation.add_argument('--candidate', metavar='COMMIT')
        operation.add_argument('--install-root', type=Path)
        if command == 'run-status':
            operation.add_argument('--mission-id')
            operation.add_argument('--continuation-sha256')
        if command == 'integrate':
            operation.add_argument('--execute-trusted-integration', action='store_true')
        if command in ('resume', 'review-submit'):
            operation.add_argument('--review-file', type=Path, required=command == 'review-submit')
        if command == 'resolve':
            operation.add_argument('--resolution', choices=('accepted', 'abandoned'), required=True)
        if command == 'reconcile-integration':
            operation.add_argument('--attempt-id', required=True)
        if command in ('resolve', 'reconcile-integration'):
            operation.add_argument('--continuation-sha256')
        if command == 'hybrid-continue':
            operation.add_argument('--request-sha256', required=True)
            operation.add_argument('--intervention', type=Path, required=True)
    for operation in ('enroll-propose', 'enroll-approve'):
        enroll = commands.add_parser(operation)
        enroll.add_argument('issue_url', nargs='?')
        enroll.add_argument('--local-requirement', type=Path)
        enroll.add_argument('--repository-root', required=True, type=Path)
        enroll.add_argument('--candidate', required=True, metavar='COMMIT')
        enroll.add_argument('--scope-file', type=Path)
        enroll.add_argument('--mission-id')
        enroll.add_argument('--runtime-dependency', action='append', default=[])
        enroll.add_argument('--python314-inventory', type=Path)
        enroll.add_argument('--allow-linux-windows-test-skips', action='store_true')
        enroll.add_argument('--scoped-verification', action='store_true')
        enroll.add_argument('--expected-tests', type=int)
        enroll.add_argument('--review-qualification', type=Path)
        enroll.add_argument('--cloud-review', action='store_true')
        enroll.add_argument('--cloud-reviewer', choices=('codex', 'claude'))
        enroll.add_argument('--engineer-model')
        enroll.add_argument('--fallback-model')
        enroll.add_argument('--reviewer-model')
        enroll.add_argument('--docker', type=Path)
        enroll.add_argument('--gitleaks', type=Path)
        enroll.add_argument('--author-name')
        enroll.add_argument('--author-email')
        for flag in ('scope-source', 'scope-symbol', 'scope-test', 'requirement',
                     'test-requirement', 'regression-args', 'regression-baseline',
                     'regression-expected', 'compatibility'):
            enroll.add_argument('--' + flag)
    api = commands.add_parser('api')
    api.add_argument('resource', choices=('runtime', 'models', 'missions', 'mission', 'decisions', 'events'))
    api.add_argument('mission', nargs='?')
    api.add_argument('--install-root', type=Path)
    tui = commands.add_parser('tui')
    tui.add_argument('--install-root', type=Path)
    standing = commands.add_parser('standing-policy-approve')
    standing.add_argument('--candidate', required=True, metavar='COMMIT')
    standing.add_argument('--standing-policy', required=True, type=Path)
    args = parser.parse_args()
    home = Path(__file__).resolve().parents[1]
    if args.command in ('api', 'tui'):
        # Read-only projections: no locks, no inference, no state changes.
        root = args.install_root or home
        if not root.is_absolute() or not (root / 'install.json').is_file():
            print('WindKnot blocked: install_root_invalid', file=sys.stderr)
            return 1
        if args.command == 'tui':
            from windknot_tui import main as tui
            return tui(root)
        from windknot_projection import Projection
        projection = Projection(root)
        value = (projection.mission(args.mission or '') if args.resource == 'mission'
                 else getattr(projection, args.resource)())
        if value is None:
            print('WindKnot blocked: mission_not_found', file=sys.stderr)
            return 1
        print(json.dumps(value, indent=2, allow_nan=False))
        return 0
    if args.command in ('run', 'resume', 'run-status', 'integrate', 'review-submit', 'resolve',
                        'reconcile-integration', 'hybrid-prepare', 'hybrid-continue',
                        'claude-review') and args.install_root is not None:
        if not args.install_root.is_absolute() or not args.candidate:
            print('WindKnot blocked: explicit_install_root_requires_candidate', file=sys.stderr)
            return 1
        home = args.install_root
    try:
        install = read_json(home / 'install.json')
        if install['schema'] != SCHEMA or not Path(install['source']).is_absolute():
            raise Blocked('launcher_installation_invalid')
        runtime = Runtime(home, Path(install['source']))
        command = args.command
        if command in ('enroll-propose', 'enroll-approve'):
            identity, source, _ = runtime.select('candidate', args.candidate, headless=True)
            arguments = [sys.executable, '-I', '-B',
                                     str(source / 'scripts/windknot_verification.py'),
                                     command, '--home', str(home),
                                     '--runtime', identity['source_sha256'], '--repository-root',
                                     str(args.repository_root)]
            if args.issue_url is not None:
                arguments.append(args.issue_url)
            if args.local_requirement is not None:
                arguments.extend(['--local-requirement', str(args.local_requirement)])
            if command == 'enroll-approve':
                arguments.extend(['--candidate', args.candidate])
            if args.scope_file is not None:
                arguments.extend(['--scope-file', str(args.scope_file)])
            if args.mission_id is not None:
                arguments.extend(['--mission-id', args.mission_id])
            for path in args.runtime_dependency:
                arguments.extend(['--runtime-dependency', path])
            if args.python314_inventory is not None:
                arguments.extend(['--python314-inventory', str(args.python314_inventory)])
            if args.allow_linux_windows_test_skips:
                arguments.append('--allow-linux-windows-test-skips')
            if args.scoped_verification:
                arguments.append('--scoped-verification')
            if args.cloud_review:
                arguments.append('--cloud-review')
            for flag, value in (('--cloud-reviewer', args.cloud_reviewer),
                                ('--engineer-model', args.engineer_model),
                                ('--fallback-model', args.fallback_model),
                                ('--reviewer-model', args.reviewer_model)):
                if value is not None:
                    arguments.extend([flag, value])
            for flag, value in (('--expected-tests', args.expected_tests),
                                ('--review-qualification', args.review_qualification),
                                ('--docker', args.docker), ('--gitleaks', args.gitleaks),
                                ('--author-name', args.author_name), ('--author-email', args.author_email)):
                if value is not None:
                    arguments.extend([flag, str(value)])
            for name in ('scope_source', 'scope_symbol', 'scope_test', 'requirement',
                         'test_requirement', 'regression_args', 'regression_baseline',
                         'regression_expected', 'compatibility'):
                value = getattr(args, name)
                if value is not None:
                    arguments.extend(['--' + name.replace('_', '-'), value])
            result = subprocess.run(arguments, cwd=source, timeout=60)
            return result.returncode
        elif command == 'standing-policy-approve':
            identity, source, _ = runtime.select('candidate', args.candidate, headless=True)
            result = subprocess.run([sys.executable, '-I', '-B',
                str(source / 'scripts/windknot_verification.py'), 'standing-policy-approve',
                '--home', str(home), '--runtime', identity['source_sha256'],
                '--candidate', args.candidate, '--standing-policy', str(args.standing_policy)],
                cwd=source, timeout=60)
            return result.returncode
        elif command in ('run', 'resume', 'run-status', 'integrate', 'review-submit', 'resolve',
                         'reconcile-integration', 'hybrid-prepare', 'hybrid-continue', 'claude-review'):
            if command == 'claude-review':
                # Ask Claude over the engine's own approved request, then submit the report
                # through review-submit, which validates every binding before recording it.
                from windknot_claude_review import review
                from windknot_projection import Projection
                summary = Projection(home).issue_for_url(args.issue_url)
                if summary is None or summary['status'] != 'AWAITING_CLOUD_REVIEW':
                    raise Blocked('cloud_review_not_pending')
                report_path = home / 'state' / 'cloud-reviews' / (summary['id'] + '.claude.json')
                print('Asking Claude to review the candidate (tools disabled, no saved session)...', flush=True)
                try:
                    report = review(home / 'state' / 'issues' / summary['id'], report_path)
                except ValueError as error:
                    raise Blocked(str(error)) from None
                print('Claude verdict: %s - %s' % (report['verdict'], report['summary']), flush=True)
                for finding in report['findings']:
                    print('  [%s] %s' % (finding['id'], finding['detail']), flush=True)
                command, args.review_file = 'review-submit', report_path
            selected_policy, _ = load_policy(home, headless=True)
            if not is_sha(selected_policy.get('consumer_sha256')):
                raise Blocked('consumer_capability_not_approved')
            channel = 'candidate' if args.candidate else 'stable'
            identity, source, policy = runtime.select(channel, args.candidate, headless=True)
            script = source / 'scripts/windknot_verification.py'
            if not script.is_file() or not is_sha(policy.get('consumer_sha256')):
                raise Blocked('consumer_capability_not_approved')
            # Source is a verified immutable snapshot; no OpenCode or planner dispatch.
            arguments = [sys.executable, '-I', '-B', str(script), command,
                         args.issue_url, '--home', str(home), '--runtime', identity['source_sha256']]
            if command == 'integrate' and args.execute_trusted_integration:
                arguments.append('--execute-trusted-integration')
            if command in ('resume', 'review-submit') and args.review_file is not None:
                arguments.extend(['--review-file', str(args.review_file)])
            if command == 'run-status' and args.mission_id is not None:
                arguments.extend(['--mission-id', args.mission_id])
            if command == 'resolve':
                arguments.extend(['--resolution', args.resolution])
            if command == 'reconcile-integration':
                arguments.extend(['--attempt-id', args.attempt_id])
            if command in ('run-status', 'resolve', 'reconcile-integration') and args.continuation_sha256 is not None:
                arguments.extend(['--continuation-sha256', args.continuation_sha256])
            if command == 'hybrid-continue':
                arguments.extend(['--request-sha256', args.request_sha256,
                                  '--intervention', str(args.intervention)])
            result = subprocess.run(arguments,
                                    cwd=source, timeout=7500 if command in ('resume', 'hybrid-continue') else 3600)
            return result.returncode
        elif command == 'status':
            runtime.status(headless=args.headless)
        elif command in ('rollback', 'logs'):
            getattr(runtime, 'log' if command == 'logs' else command)()
        elif command in ('update', 'test'):
            runtime.qualify(args.commit, promote=command == 'update')
        elif command == 'doctor':
            channel = 'candidate' if args.candidate else 'development' if args.dev else 'stable'
            if args.read_only_candidate and channel != 'candidate':
                raise Blocked('opencode_candidate_read_only_profile_unavailable')
            if args.headless:
                if args.read_only_candidate:
                    raise Blocked('opencode_candidate_read_only_profile_unavailable')
                identity, source, _ = runtime.select(channel, args.candidate or args.dev, headless=True)
                result = subprocess.run([sys.executable, '-I', '-B',
                                         str(source / 'scripts/windknot_verification.py'),
                                         'diagnose', '--home', str(home), '--runtime',
                                         identity['source_sha256']], cwd=source, timeout=60)
                return result.returncode
            runtime.doctor(channel, args.candidate or args.dev,
                           'candidate_read_only' if args.read_only_candidate else 'production')
        else:
            channel = {'dev': 'development', 'candidate': 'candidate'}.get(command, 'stable')
            profile_mode = ('candidate_read_only' if command == 'candidate' and args.read_only
                            else 'production')
            runtime.launch(channel, getattr(args, 'commit', None), profile_mode)
    except Blocked as error:
        print(f'WindKnot blocked: {error}', file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print('WindKnot blocked: local_state_or_profile_invalid', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('WindKnot interrupted.', file=sys.stderr)
        return 130
    return 0


if __name__ == '__main__':
    sys.exit(main())
