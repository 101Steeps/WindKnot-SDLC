"""Read-only projections of WindKnot state for Mission Control and `windknot api`.

Nothing here takes locks, writes files, dispatches inference or contacts the network,
apart from loopback GETs to Ollama's metadata endpoints. Every value is what the
engine recorded; projections never infer progress from agent claims.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.request

from windknot_store import encode

SCHEMA = 1
SHA = re.compile(r'[a-f0-9]{64}')
MAX_JSON = 4 * 1024 * 1024
MAX_TEXT = 256 * 1024
OLLAMA = os.environ.get('WINDKNOT_OLLAMA_URL', 'http://127.0.0.1:11434')

# Plain-language explanations for blocker and status codes the owner is likely to see.
EXPLAIN = {
    'owner_policy_missing': 'No owner policy exists in this installation yet.',
    'owner_policy_invalid': 'The owner policy is malformed or names no approved capability.',
    'consumer_capability_not_approved': 'No consumer capability has been approved; enroll an issue first.',
    'no_promoted_runtime_use_test_and_update': 'No runtime has been promoted to stable; runs use an explicit candidate.',
    'qualification_adapter_missing_or_unapproved_see_issues_5_and_8':
        'Stable promotion needs the trusted qualification adapter, which is blocked on issues #5 and #8.',
    'startup_adapter_missing_or_unapproved_see_issue_9': 'The OpenCode startup adapter is not approved (issue #9).',
    'focused_execution_blocked': 'The candidate failed its focused tests and repair did not recover it.',
    'no_change': 'The model returned no usable change.',
    'review_adjudication_required': 'The reviewer and the tests disagree; an owner decision is needed.',
    'interrupted_effect_completion_unknown': 'A run was interrupted mid-step; reconcile before continuing.',
    'cloud_review_rejected': 'The cloud reviewer rejected the candidate.',
    'internal_failure': 'WindKnot hit an internal error; see the events log.',
}


def read_json(path, default=None):
    try:
        if path.stat().st_size > MAX_JSON:
            return default
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeDecodeError):
        return default


def read_text(path):
    try:
        with path.open('rb') as stream:
            data = stream.read(MAX_TEXT + 1)
    except OSError:
        return None
    text = data[:MAX_TEXT].decode('utf-8', 'replace')
    return text + ('\n… truncated' if len(data) > MAX_TEXT else '')


class Redactor:
    """Hide private absolute paths in anything the projection returns (WK-25)."""

    def __init__(self, home):
        self.pairs = sorted({(str(Path(home)), '<install>'), (str(Path.home()), '~')},
                            key=lambda pair: -len(pair[0]))

    def __call__(self, value):
        if isinstance(value, str):
            for prefix, label in self.pairs:
                value = value.replace(prefix, label)
            return value
        if isinstance(value, dict):
            return {key: self(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self(item) for item in value]
        return value


def ollama(path, timeout=2):
    try:
        with urllib.request.urlopen(OLLAMA + path, timeout=timeout) as response:
            return json.loads(response.read(MAX_JSON))
    except (OSError, ValueError):
        return None


def model_names():
    tags = ollama('/api/tags') or {}
    return {item.get('digest'): item.get('name') for item in tags.get('models', [])
            if isinstance(item, dict)}


def installed_models():
    """Local (not remote-backed) Ollama tags with digest and size, for choosing a model."""
    tags = ollama('/api/tags') or {}
    return [{'name': item.get('name'), 'digest': item.get('digest'), 'size': item.get('size'),
             'parameters': (item.get('details') or {}).get('parameter_size'),
             'quantization': (item.get('details') or {}).get('quantization_level')}
            for item in tags.get('models', []) if isinstance(item, dict) and item.get('name')
            and not item.get('remote_host') and not item.get('remote_model')]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Projection:
    def __init__(self, home):
        self.home = Path(home)
        self.redact = Redactor(self.home)

    def active_capability(self):
        """The capability the owner policy currently pins; only its mission can act."""
        policy = read_json(self.home / 'policy.json') or {}
        try:
            data = (self.home / 'consumer.json').read_bytes()
        except OSError:
            return None
        if not read_json(self.home / 'consumer.json') or sha256(data) != policy.get('consumer_sha256'):
            return None
        return policy['consumer_sha256']

    def runtime_commits(self):
        """Map runtime snapshot identities (source_sha256) to channel and commit."""
        result = {}
        for inventory in sorted((self.home / 'releases').glob('*/*/inventory.json')):
            value = read_json(inventory)
            if isinstance(value, dict):
                result[sha256(encode(value))] = {'channel': inventory.parent.parent.name,
                                                   'commit': inventory.parent.name}
        return result

    # ---- runtime -------------------------------------------------------------------
    def runtime(self):
        install = read_json(self.home / 'install.json', {}) or {}
        policy = read_json(self.home / 'policy.json')
        stable = read_json(self.home / 'stable.json')
        # The installer pins an empty capability, which authorizes nothing.
        approved = (policy is not None and bool(SHA.fullmatch(str(policy.get('consumer_sha256', ''))))
                    and bool(read_json(self.home / 'consumer.json')))
        blockers = []
        if policy is None:
            blockers.append('owner_policy_missing')
        elif not approved:
            blockers.append('consumer_capability_not_approved')
        if not stable or not stable.get('selected'):
            blockers.append('no_promoted_runtime_use_test_and_update')
        if not (self.home / 'integrations' / 'qualification.py').is_file():
            blockers.append('qualification_adapter_missing_or_unapproved_see_issues_5_and_8')
        releases = {}
        for channel in ('stable', 'candidate', 'development'):
            directory = self.home / 'releases' / channel
            if directory.is_dir():
                # Oldest first, by when each release was prepared, so [-1] is the newest.
                releases[channel] = [path.name for path in sorted(
                    (path for path in directory.iterdir() if path.is_dir() and not path.name.startswith('.')),
                    key=lambda path: (path.stat().st_mtime, path.name))]
        sessions = {}
        for path in sorted((self.home / 'sessions').glob('*.json')):
            sessions[path.stem] = read_json(path, {'state': 'unreadable'})
        attempts = []
        for path in sorted((self.home / 'attempts').glob('*.json')):
            record = read_json(path, {}) or {}
            attempts.append({'commit': path.stem, 'state': record.get('state'), 'reason': record.get('reason')})
        source = install.get('source')
        return self.redact({
            'schema': SCHEMA,
            'install': {'source': source, 'source_name': Path(source).name if source else None},
            'policy': None if policy is None else {
                'consumer_approved': approved,
                'mission_approval': bool(policy.get('mission_approval_sha256')),
                'standing_policy': bool(policy.get('standing_policy_sha256')),
                'required_checks': policy.get('required_checks', [])},
            'stable': None if not stable else {
                'selected': (stable.get('selected') or {}).get('identity', {}).get('commit'),
                'previous': (stable.get('previous') or {}).get('identity', {}).get('commit')},
            'releases': releases,
            'sessions': sessions,
            'qualification_attempts': attempts,
            'blockers': [{'code': code, 'explanation': EXPLAIN.get(code, '')} for code in blockers],
            'cloud_escalation': 'separate owner approval required',
        })

    # ---- models --------------------------------------------------------------------
    def models(self):
        try:
            from lite_mission import FALLBACK_MODEL, MODEL
        except ImportError:
            MODEL, FALLBACK_MODEL = None, None
        names = model_names()
        consumer = read_json(self.home / 'consumer.json', {}) or {}
        review = consumer.get('review') or {}
        version = ollama('/api/version') or {}
        running = ollama('/api/ps') or {}

        def role(name, digest, configured, **extra):
            return {'role': name, 'digest': digest, 'model': names.get(digest) or configured,
                    'installed': digest in names if digest else None, **extra}

        roles = [role('engineer', consumer.get('engineer_digest'), MODEL),
                 role('fallback engineer', consumer.get('fallback_digest'), FALLBACK_MODEL,
                      enabled='fallback_digest' in consumer)]
        if review.get('kind') == 'cloud':
            roles.append({'role': 'reviewer', 'model': f"cloud ({review.get('provider', 'unknown')})",
                          'digest': None, 'installed': None, 'cloud': True})
        else:
            roles.append(role('reviewer', review.get('digest'), None,
                              qualified=bool(review.get('qualification_sha256'))))
        roles.append({'role': 'OpenCode planner', 'model': 'qwen3.5:4b', 'digest': None,
                      'installed': any((name or '').startswith('qwen3.5:4b') for name in names.values())})
        return {
            'schema': SCHEMA,
            'ollama': {'reachable': bool(version), 'version': version.get('version')},
            'roles': roles,
            'loaded': [{'model': item.get('name'), 'size_vram': item.get('size_vram'),
                        'context': item.get('context_length'), 'expires_at': item.get('expires_at')}
                       for item in running.get('models', [])],
        }

    # ---- missions ------------------------------------------------------------------
    def enrollments(self):
        result = {}
        for directory in sorted((self.home / 'state' / 'enrollments').glob('*')):
            approval = read_json(directory / 'approval.json')
            proposal = read_json(directory / 'proposal.json', {}) or {}
            if not isinstance(approval, dict):
                continue
            capability = approval.get('capability') or {}
            verification = capability.get('verification') or {}
            provenance = approval.get('approval_provenance') or {}
            discovery = read_json(directory / 'discovery.json', {}) or {}
            requirements = discovery.get('requirements') or {}
            spec = (discovery.get('proposed_scope') or {}).get('spec') or {}
            result[approval.get('capability_sha256')] = {
                'proposal_id': directory.name,
                'issue_url': proposal.get('issue_url'),
                'title': requirements.get('title') if isinstance(requirements, dict) else None,
                'symbol': spec.get('symbol') if isinstance(spec, dict) else None,
                'mission_id': capability.get('mission_id'),
                'source': verification.get('source'),
                'module': verification.get('module'),
                'kind': verification.get('kind'),
                'expected_tests': verification.get('expected_tests'),
                'review': capability.get('review'),
                'engineer_digest': capability.get('engineer_digest'),
                'fallback_digest': capability.get('fallback_digest'),
                'approved_at': approval.get('time') or approval.get('enrolled_at'),
                'approved_by': provenance.get('kind') or 'owner_terminal',
            }
        return result

    def lite_runs(self, state, enrollment):
        prefix = state.get('proposal')
        if not prefix:
            return []
        roots = []
        mission = (enrollment or {}).get('mission_id')
        if mission:
            roots.append(self.home / 'state' / 'missions' / mission / 'lite')
        roots.append(self.home / 'state' / 'lite')
        names = model_names()
        runs = []
        for root in roots:
            for directory in sorted(root.glob(prefix + '-*')):
                results = read_json(directory / 'results.json')
                if not isinstance(results, dict):
                    continue
                calls = []
                for call in results.get('calls', []):
                    usage = call.get('usage') or {}
                    identity = call.get('identity') or {}
                    calls.append({
                        'stage': call.get('stage'), 'model': call.get('model')
                        or names.get(identity.get('digest')), 'status': call.get('status'),
                        'prompt_tokens': usage.get('prompt_eval_count'),
                        'output_tokens': usage.get('eval_count'),
                        'elapsed_ms': call.get('elapsed_ms'), 'started': call.get('started_at_utc')})
                try:
                    finished = (directory / 'results.json').stat().st_mtime
                except OSError:
                    finished = 0
                runs.append({
                    'finished': finished,
                    'run': directory.name[len(prefix) + 1:], 'status': results.get('status'),
                    'execution': results.get('execution'), 'calls': calls,
                    'elapsed_seconds': results.get('elapsed_seconds'),
                    'candidate_sha256': results.get('candidate_sha256'),
                    'has_patch': (directory / 'candidate.patch').is_file()})
            if runs:
                break
        runs.sort(key=lambda run: run['finished'])
        return runs

    def issue_ids(self):
        return sorted(path.name for path in (self.home / 'state' / 'issues').glob('*')
                      if path.is_dir() and SHA.fullmatch(path.name))

    def summary(self, issue_id, enrollments=None, active=None, commits=None):
        directory = self.home / 'state' / 'issues' / issue_id
        state = read_json(directory / 'state.json', {}) or {}
        resolution = read_json(directory / 'resolution.json')
        enrollments = self.enrollments() if enrollments is None else enrollments
        active = self.active_capability() if active is None else active
        commits = self.runtime_commits() if commits is None else commits
        enrollment = enrollments.get(state.get('capability_sha256'))
        runs = self.lite_runs(state, enrollment)
        calls = [call for run in runs for call in run['calls']]
        review = state.get('review') if isinstance(state.get('review'), dict) else {}
        try:
            updated = max(path.stat().st_mtime for path in directory.iterdir())
        except (OSError, ValueError):
            updated = None
        run_status = {run['run'].rsplit('-', 1)[-1]: run.get('status') for run in runs}
        return {
            'id': issue_id, 'url': state.get('url') or (enrollment or {}).get('issue_url'),
            'title': (enrollment or {}).get('title'),
            'symbol': (enrollment or {}).get('symbol'),
            'written': {'tests': run_status.get('tests') == 'static_candidate',
                        'fix': any(run_status.get(name) == 'static_candidate'
                                   for name in ('impl', 'repair', 'fb', 'ifb'))},
            'review_provider': ((enrollment or {}).get('review') or {}).get('provider'),
            'status': state.get('status', 'pending'), 'stage': state.get('stage'),
            'reason': state.get('reason'), 'explanation': EXPLAIN.get(state.get('reason'), ''),
            'resolution': (resolution or {}).get('resolution'),
            'scope': {'source': (enrollment or {}).get('source'), 'module': (enrollment or {}).get('module')},
            'review_verdict': review.get('verdict'),
            'calls': {'engineering': state.get('engineering_calls')
                      if state.get('engineering_calls') is not None else len(calls), 'review': state.get('review_calls'),
                      'cloud': (state.get('cloud_calls') or 0) + (state.get('cloud_review_calls') or 0)},
            'tokens': {'prompt': sum(call['prompt_tokens'] or 0 for call in calls),
                       'output': sum(call['output_tokens'] or 0 for call in calls)},
            'models': sorted({call['model'] for call in calls if call['model']}),
            'branch': state.get('branch'), 'commit': state.get('commit'),
            'hybrid_eligible': state.get('hybrid_eligible') is True,
            'active': bool(active) and state.get('capability_sha256') == active,
            'runtime': commits.get(state.get('runtime')),
            'updated': updated,
        }

    def running(self):
        """Engine operations running right now, from the process table (Linux only, read-only)."""
        result = []
        for entry in Path('/proc').glob('[0-9]*/cmdline'):
            try:
                argv = entry.read_bytes().split(b'\0')
            except OSError:
                continue
            argv = [part.decode('utf-8', 'replace') for part in argv if part]
            script = next((i for i, part in enumerate(argv) if part.endswith('windknot_verification.py')), None)
            if script is None or '--home' not in argv or argv[argv.index('--home') + 1:][:1] != [str(self.home)]:
                continue
            rest = argv[script + 1:]
            try:
                started = entry.parent.stat().st_mtime
            except OSError:
                started = None
            result.append({'operation': rest[0] if rest else None,
                           'url': rest[1] if len(rest) > 1 and not rest[1].startswith('--') else None,
                           'pid': int(entry.parent.name), 'started': started})
        return result

    def issue_for_url(self, url):
        """The active mission for an issue URL, else its most recent one."""
        enrollments, active, commits = self.enrollments(), self.active_capability(), self.runtime_commits()
        matches = [self.summary(issue_id, enrollments, active, commits) for issue_id in self.issue_ids()]
        matches = [item for item in matches if item['url'] == url]
        matches.sort(key=lambda item: (bool(item['active']), item['updated'] or 0), reverse=True)
        return matches[0] if matches else None

    def missions(self):
        enrollments, active, commits = self.enrollments(), self.active_capability(), self.runtime_commits()
        items = [self.summary(issue_id, enrollments, active, commits) for issue_id in self.issue_ids()]
        items.sort(key=lambda item: item['updated'] or 0, reverse=True)
        return self.redact({'schema': SCHEMA, 'missions': items})

    def mission(self, issue_id):
        if not SHA.fullmatch(issue_id) or issue_id not in self.issue_ids():
            return None
        directory = self.home / 'state' / 'issues' / issue_id
        state = read_json(directory / 'state.json', {}) or {}
        enrollments = self.enrollments()
        enrollment = enrollments.get(state.get('capability_sha256'))
        runs = self.lite_runs(state, enrollment)
        patch = None
        for run in reversed(runs):
            if run['has_patch']:
                root = (self.home / 'state' / 'missions' / (enrollment or {}).get('mission_id', '') / 'lite'
                        if enrollment and enrollment.get('mission_id') else self.home / 'state' / 'lite')
                path = root / (state['proposal'] + '-' + run['run']) / 'candidate.patch'
                if not path.is_file():
                    path = self.home / 'state' / 'lite' / (state['proposal'] + '-' + run['run']) / 'candidate.patch'
                patch = read_text(path)
                break
        reviews = []
        for path in sorted(directory.glob('review-*.json')) + sorted(directory.glob('cloud-review-response.json')):
            value = read_json(path, {}) or {}
            body = value.get('response', value) if isinstance(value, dict) else {}
            reviews.append({'file': path.name, 'verdict': body.get('verdict') if isinstance(body, dict) else None,
                            'findings': body.get('findings', []) if isinstance(body, dict) else []})
        executable = [read_json(path) for path in sorted(directory.glob('*.executable-review.json'))]
        attempts = []
        for path in sorted((directory / 'integration-attempts').glob('*')):
            finished = read_json(path / 'finished.json', {}) or {}
            result = read_json(path / 'integration.json', {}) or {}
            started = read_json(path / 'started.json', {}) or {}
            attempts.append({'attempt': path.name, 'started': started.get('time'),
                             'status': finished.get('status') or 'unfinished', 'tests': result.get('tests')})
        verification = state.get('verification') if isinstance(state.get('verification'), dict) else {}
        security = state.get('security') if isinstance(state.get('security'), dict) else {}
        return self.redact({
            'schema': SCHEMA, **self.summary(issue_id, enrollments),
            'enrollment': enrollment,
            'runs': runs, 'patch': patch, 'reviews': reviews,
            'executable_review': [item for item in executable if item],
            'verification': {'checks': verification.get('checks'),
                             'qualification': verification.get('qualification')},
            'security': {'scan': security.get('scan'), 'history_scan': security.get('history_scan')},
            'integration_attempts': attempts,
            'resolution_record': read_json(directory / 'resolution.json'),
        })

    # ---- decisions -----------------------------------------------------------------
    def decisions(self):
        """Every pending owner decision, derived only from recorded engine state.

        The engine acts only on the mission whose capability the owner policy currently
        pins, so earlier missions are history and offer no actions.
        """
        items = []
        missions = self.missions()['missions']
        active = self.active_capability()
        commits = self.runtime_commits()
        current = [mission for mission in missions if mission['active']]
        if active and not current:
            enrollment = self.enrollments().get(active)
            capability = read_json(self.home / 'consumer.json') or {}
            runtime = commits.get(capability.get('runtime'))
            if enrollment and runtime:
                items.append({'kind': 'start', 'mission': None, 'url': enrollment['issue_url'],
                              'runtime': runtime, 'actions': ['run'],
                              'title': 'Start the approved mission',
                              'detail': f"Scope {enrollment['source']} is approved; no run has started."})
        for mission in current:
            status, stage, ref = mission['status'], mission['stage'], mission['id']
            base = {'mission': ref, 'url': mission['url'], 'runtime': mission['runtime']}
            if mission['resolution'] or not mission['runtime']:
                continue
            if status == 'READY_FOR_INTEGRATION' and stage == 'integration_qualified':
                items.append({**base, 'kind': 'resolve', 'actions': ['accept', 'abandon'],
                              'title': 'Accept or abandon the verified change',
                              'detail': f"Branch {mission['branch']} at {(mission['commit'] or '')[:12]} passed "
                                        'every gate, including trusted integration.'})
            elif status in ('READY_FOR_INTEGRATION', 'SCOPED_VERIFIED'):
                items.append({**base, 'kind': 'integrate', 'actions': ['integrate', 'abandon'],
                              'title': 'Run the trusted integration check',
                              'detail': 'The candidate passed review and focused verification; the full suite '
                                        'has not run yet.'})
            elif status in ('pending', 'approved'):
                items.append({**base, 'kind': 'start', 'actions': ['run'],
                              'title': 'Start the approved mission', 'detail': 'No run has started yet.'})
            elif status == 'AWAITING_CLOUD_REVIEW':
                provider = ((read_json(self.home / 'consumer.json') or {}).get('review') or {}).get('provider')
                if provider == 'claude':
                    items.append({**base, 'kind': 'cloud_review', 'actions': ['claude_review', 'abandon'],
                                  'title': 'Run the approved Claude review',
                                  'detail': 'Sends only the approved issue, scope, patch and verification to '
                                            'Claude (tools off, no saved session); the engine checks the report.'})
                else:
                    items.append({**base, 'kind': 'cloud_review', 'actions': ['abandon'],
                                  'title': 'Waiting for the Codex review',
                                  'detail': 'Submit the Codex report with `windknot review-submit`, or abandon.'})
            elif status == 'BLOCKED' and mission['hybrid_eligible']:
                items.append({**base, 'kind': 'hybrid', 'actions': ['abandon'],
                              'title': 'Local models are blocked',
                              'detail': 'A bounded cloud-assisted continuation is possible from the CLI '
                                        '(hybrid-prepare); otherwise abandon to free the slot.'})
            elif status == 'BLOCKED':
                items.append({**base, 'kind': 'blocked', 'actions': ['abandon'],
                              'title': 'Close the blocked mission',
                              'detail': (mission['explanation'] or mission['reason'] or 'Blocked.')
                                        + ' Abandon it to record the outcome and allow the next mission.'})
        return self.redact({'schema': SCHEMA, 'decisions': items})

    # ---- events --------------------------------------------------------------------
    def events(self, limit=50):
        paths = sorted((self.home / 'events').glob('*.json'))[-limit:]
        return self.redact({'schema': SCHEMA, 'events': [read_json(path, {'event': 'unreadable'})
                                                         for path in reversed(paths)]})

    def fingerprint(self):
        """Cheap change detector for live updates: latest modification time under state."""
        latest = 0.0
        for base in (self.home / 'state' / 'issues', self.home / 'events', self.home / 'sessions'):
            try:
                for path in base.rglob('*'):
                    latest = max(latest, path.stat().st_mtime)
            except OSError:
                continue
        return latest
