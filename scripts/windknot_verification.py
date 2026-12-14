"""Trusted deterministic intake for one explicitly approved consumer issue."""
import argparse
import ast
from contextlib import contextmanager
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import sys
import subprocess
import time
from tempfile import TemporaryDirectory
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))

import lite_mission as lite
import lite_opencode_consumer as consumer
import lite_opencode_github as github
import lite_opencode_policy as policy
from lite_profiles import require, link
from windknot_store import Blocked, Store, atomic_json, digest, encode, git, lock

EXTERNAL_REVIEW_CONTRACT = (
    b'WindKnot external review v1: independently inspect the exact candidate, approved issue and scope, '
    b'and bound verification evidence in a fresh read-only context. Do not run tests, edit, integrate, '
    b'publish, or claim actions not evidenced by the supplied records. Return only the strict v1 JSON report, '
    b'with no free-text summary or completion claim. Reviewer identity and fresh-context values are '
    b'unverified claims; do not present them as authenticated identity evidence.'
)


def document(path):
    path = Path(path)
    require(path.is_absolute() and not any(link(p) for p in (path, *path.parents)),
            'linked_configuration')
    with path.open('rb') as stream:
        raw = stream.read(65537)
    require(len(raw) <= 65536, 'configuration_too_large')
    return lite.strict_json(raw), digest(raw)


def local_requirement(path):
    """Read a local requirement contract without granting admission."""
    value, fingerprint = document(path)
    require(isinstance(value, dict) and value.keys() == {'title', 'body'}
            and isinstance(value['title'], str) and 0 < len(value['title'].strip()) <= 500
            and isinstance(value['body'], str) and 0 < len(value['body'].strip()) <= 60000,
            'invalid_local_requirement')
    return {'kind': 'local', 'path': str(path), 'sha256': fingerprint,
            'url': 'local:sha256:' + fingerprint,
            'requirements': value}


def validate_capability(value, runtime):
    require(isinstance(value, dict), 'invalid_consumer_capability')
    require(type(value.get('version')) is int and value['version'] == 1
            and value.get('runtime') == runtime,
            'consumer_runtime_mismatch')
    if 'mission_id' in value:
        require(isinstance(value['mission_id'], str)
                and re.fullmatch(r'[a-f0-9]{32}', value['mission_id']),
                'invalid_mission_identity')
    require(re.fullmatch(r'[a-f0-9]{64}', value.get('engineer_digest', '')) is not None,
            'engineer_identity_missing')
    require('fallback_digest' not in value
            or (isinstance(value['fallback_digest'], str)
                and re.fullmatch(r'[a-f0-9]{64}', value['fallback_digest']) is not None),
            'invalid_fallback_identity')
    # Optional local addresses for owner-chosen models; the digests stay the identity.
    require(all(name not in value or lite.model_tag(value[name]) for name in ('engineer_model', 'fallback_model'))
            and ('fallback_model' not in value or 'fallback_digest' in value),
            'invalid_model_identity')
    require(isinstance(value.get('registries'), dict)
            and set(value['registries']) == {'github', 'roots', 'policies'},
            'invalid_consumer_registries')
    for entry in value['registries'].values():
        require(isinstance(entry, dict) and set(entry) == {'path', 'sha256'},
                'invalid_consumer_registries')
        _, actual = document(entry['path'])
        require(actual == entry['sha256'], 'consumer_registry_changed')
    return value


def capability(home, runtime):
    """Only an owner policy pin authorizes executable consumer access."""
    owner, _ = document(home / 'policy.json')
    value, fingerprint = document(home / 'consumer.json')
    require(isinstance(owner, dict) and owner.get('consumer_sha256') == fingerprint,
            'consumer_capability_not_approved')
    validate_capability(value, runtime)
    if value.get('mission_id') is not None:
        approved, _, approval_hash = historical_capability(home, runtime, fingerprint, owner=owner)
        require(approved == value and owner.get('mission_approval_sha256') == approval_hash,
                'mission_approval_changed')
    return value, fingerprint


def historical_capability(home, runtime, expected, owner=None):
    """Resolve an approved receipt for inspection, never for dispatch."""
    require(isinstance(expected, str) and re.fullmatch(r'[a-f0-9]{64}', expected),
            'invalid_consumer_capability')
    directory = consumer.safe(home / 'state/enrollments')
    matches = []
    if directory.exists():
        for path in directory.iterdir():
            if not path.is_dir() or not re.fullmatch(r'[a-f0-9]{64}', path.name):
                continue
            receipt_path = path / 'approval.json'
            if not receipt_path.exists():
                continue
            receipt, receipt_hash = document(receipt_path)
            if receipt.get('capability_sha256') != expected:
                continue
            proposal, _ = document(path / 'proposal.json')
            value = receipt.get('capability')
            require(receipt.get('proposal_id') == path.name == proposal.get('proposal_id')
                    and receipt.get('proposal_sha256') == digest(encode(proposal))
                    and proposal.get('capability') == value
                    and proposal.get('capability_sha256') == expected
                    and digest(encode(value) + b'\n') == expected,
                    'historical_approval_changed')
            provenance = receipt.get('approval_provenance')
            previous_policy_path, previous_consumer_path = path / 'previous-policy.json', path / 'previous-consumer.json'
            previous_policy = None
            if previous_policy_path.is_file() and previous_consumer_path.is_file():
                previous_policy, previous_policy_hash = document(previous_policy_path)
                previous_consumer, previous_consumer_hash = document(previous_consumer_path)
                require(receipt.get('previous_policy_sha256') == previous_policy_hash
                        and previous_policy.get('consumer_sha256') == previous_consumer_hash,
                        'historical_approval_changed')
            else:
                require(provenance is None, 'historical_approval_changed')
            if provenance is not None:
                require(isinstance(provenance, dict) and provenance.get('kind') == 'standing_policy'
                        and provenance.get('mission_capability_sha256') == expected,
                        'historical_approval_changed')
                approved_policy, policy_hash = document(path / 'standing-policy.json')
                policy_receipt, policy_receipt_hash = document(path / 'standing-policy-approval.json')
                validate_standing_policy(approved_policy)
                validate_standing_approval(policy_receipt, policy_hash)
                require(policy_hash == provenance.get('policy_sha256')
                        and policy_receipt_hash == provenance.get('policy_approval_sha256')
                        and previous_policy is not None
                        and previous_policy.get('standing_policy_sha256') == policy_hash
                        and previous_policy.get('standing_policy_approval_sha256') == policy_receipt_hash,
                        'historical_approval_changed')
                if owner is not None:
                    try:
                        _, current_policy_hash, current_approval_hash = standing_policy(home)
                    except (OSError, ValueError):
                        raise ValueError('standing_authority_revoked') from None
                    require(current_policy_hash == provenance['policy_sha256']
                            and current_approval_hash == provenance['policy_approval_sha256'],
                            'standing_authority_revoked')
            if 'local_requirement' in value:
                discovery, _ = document(path / 'discovery.json')
                require(discovery.get('local_requirement') == value['local_requirement']
                        and digest(consumer.encode(discovery['requirements'])) == proposal['requirements_sha256'],
                        'historical_approval_changed')
            matches.append((validate_capability(value, runtime), receipt_hash))
    require(len(matches) == 1, 'historical_approval_missing_or_ambiguous')
    return matches[0][0], expected, matches[0][1]


@contextmanager
def configuration(home, value):
    """Reuse the existing registry schemas and receipt readers in private storage."""
    mission_id = value.get('mission_id')
    mission_root = home / 'state' / 'missions' / mission_id if mission_id else home / 'state'
    assignments = [
        (github, 'REGISTRY', Path(value['registries']['github']['path'])),
        (consumer, 'ROOTS', Path(value['registries']['roots']['path'])),
        (policy, 'POLICIES', Path(value['registries']['policies']['path'])),
        (policy, 'PROPOSALS', mission_root / 'admissions'),
        (consumer, 'WORK', mission_root / 'consumers'),
        (lite, 'STORE', mission_root / 'lite'),
        (consumer, 'DOCKER', value.get('tools', {}).get('docker', {}).get('path', 'docker')),
        (consumer, 'DOCKER_HOST', value.get('tools', {}).get('docker', {}).get('endpoint')),
        (consumer, 'DOCKER_CONFIG', home / 'state/docker-config'),
        (consumer, 'DOCKER_RECEIPTS', home / 'state/docker-receipts'),
        (consumer, 'RUNTIME_BASELINE', value.get('baseline')),
    ]
    if 'local_requirement' in value:
        reference = value['local_requirement']
        require(isinstance(reference, dict) and set(reference) == {'path', 'sha256'}
                and isinstance(reference['path'], str)
                and re.fullmatch(r'[a-f0-9]{64}', reference['sha256']),
                'invalid_local_requirement_binding')
        def fetch_local(url):
            current = local_requirement(Path(reference['path']))
            require(current['sha256'] == reference['sha256'] and url == current['url'],
                    'local_requirement_changed')
            return current['requirements']
        assignments.append((github, 'fetch_issue', fetch_local))
    old = [(module, name, getattr(module, name)) for module, name, _ in assignments]
    try:
        for module, name, replacement in assignments:
            setattr(module, name, replacement)
        yield
    finally:
        for module, name, original in old:
            setattr(module, name, original)


def admitted(url, value):
    """Read-only validation precedes admission records and any inference."""
    identity, number = github.issue_identity(url)
    canonical = github.canonical_issue_url(identity, number)
    require(url == canonical, 'noncanonical_issue_url')
    entry = github.registration(identity)
    approval = entry['issues'].get(str(number))
    require(isinstance(approval, dict) and len(approval.get('scopes', [])) == 1,
            'github_issue_scope_not_approved')
    requirement = github.fetch_issue(canonical)
    require(digest(consumer.encode(requirement)) == approval.get('requirements_sha256'),
            'github_issue_requirements_changed')
    repository = entry['repository']
    root = policy.repository_root(repository)
    require(Path(git(root, 'rev-parse', '--show-toplevel').decode().strip()).resolve() == root,
            'registered_root_mismatch')
    baseline = value.get('baseline')
    require(isinstance(baseline, str) and re.fullmatch(r'[a-f0-9]{40}', baseline),
            'baseline_not_pinned')
    require(git(root, 'rev-parse', 'HEAD').decode().strip() == baseline, 'baseline_changed')
    require(not git(root, 'status', '--porcelain=v1', '-z', '--untracked-files=all'),
            'consumer_baseline_dirty')
    scope = approval['scopes'][0]
    record, spec = policy.context(repository, scope)
    require(spec['selector'] == policy.LITERAL_SELECTOR, 'unsupported_slice_scope')
    profile = value.get('verification', {})
    if spec['import_root'] not in ('', '.') or profile.get('kind') == 'python314-unittest-scoped':
        require(profile.get('kind') in ('python311-unittest-nested', 'python314-unittest-nested',
                                        'python314-unittest-nested-linux-windows-skips',
                                        'python314-unittest-scoped')
                and all(profile.get(key) == spec[key] for key in ('import_root', 'module', 'source')),
                'nested_verifier_not_approved')
        if profile.get('kind') in ('python314-unittest-nested', 'python314-unittest-nested-linux-windows-skips', 'python314-unittest-scoped'):
            require(profile.get('regression_test_id') ==
                    Path(spec['test']).stem + '.ApprovedRegression.test_approved_behavior',
                    'regression_identity_not_approved')
    else:
        require(profile.get('kind') == 'python311-unittest', 'repository_verifier_unavailable_or_unapproved')
    files = repository_files(root, baseline)
    require(digest(consumer.encode({p: digest(b) for p, b in files.items()}))
            == value.get('baseline_inventory_sha256'), 'repository_inventory_changed')
    require('_check_consumer.py' not in files and '_verification.json' not in files,
            'reserved_verifier_path')
    return {'url': canonical, 'repository': repository, 'scope': scope,
            'baseline': baseline, 'requirements_sha256': approval['requirements_sha256'],
            'admission_sha256': digest(consumer.encode(record))}


class IssueRun:
    def __init__(self, home, url, runtime, mission_id=None, historical=False):
        self.home = Path(home)
        self.url = url
        self.runtime = runtime
        identity, number = github.issue_identity(url)
        require(url == github.canonical_issue_url(identity, number), 'noncanonical_issue_url')
        require(mission_id is None or isinstance(mission_id, str)
                and re.fullmatch(r'[a-f0-9]{32}', mission_id), 'invalid_mission_identity')
        self.mission_id = mission_id
        self.historical = historical
        self.continuation = None
        self.key = digest((url + ('\0' + mission_id if mission_id else '')).encode('ascii'))
        self.directory = consumer.safe(self.home / 'state/issues' / self.key)
        self.primary_directory = self.directory

    def require_active(self, value):
        require(not self.historical, 'historical_mission_read_only')
        require(value.get('mission_id') == self.mission_id, 'active_mission_changed')
        require(not (self.primary_directory / 'resolution.json').exists(), 'mission_already_resolved')

    def status_capability(self, state):
        if self.historical:
            value, fingerprint, approval_hash = historical_capability(self.home, self.runtime, state['capability_sha256'])
        else:
            value, fingerprint = capability(self.home, self.runtime)
            approval_hash = document(self.home / 'policy.json')[0].get('mission_approval_sha256')
        require(value.get('mission_id') == self.mission_id, 'mission_identity_changed')
        if self.mission_id is not None or state.get('approval_sha256') is not None:
            require(state.get('approval_sha256') == approval_hash, 'mission_approval_changed')
        return value, fingerprint

    def status(self):
        """No admission, network, tests or provider calls."""
        path = self.directory / 'state.json'
        if not path.exists():
            require(not self.historical, 'historical_mission_missing')
            return {'url': self.url, 'status': 'pending'}
        value, _ = document(path)
        require(value.get('url') == self.url and value.get('runtime') == self.runtime,
                'run_identity_changed')
        if self.historical or self.mission_id is not None:
            _, historical_hash = self.status_capability(value)
            require(historical_hash == value.get('capability_sha256'), 'delivery_approval_changed')
        if value['status'] in ('SCOPED_VERIFIED', 'READY_FOR_INTEGRATION'):
            candidate = value['candidate_sha256']
            require(value['review']['verdict'] == 'accept'
                    and value['review']['candidate_sha256'] == candidate
                    and value['verification']['candidate_sha256'] == candidate
                    and value['security']['scan'] == 'pass', 'delivery_evidence_changed')
            approved, capability_hash = self.status_capability(value)
            require(capability_hash == value['capability_sha256'], 'delivery_approval_changed')
            check_profile(approved)
            with configuration(self.home, approved):
                if 'local_requirement' in approved and not self.historical:
                    github.fetch_issue(self.url)
                if self.historical:
                    roots, _ = document(approved['registries']['roots']['path'])
                    original_root = Path(roots[value['admission']['repository']])
                    baseline = repository_files(original_root, approved['baseline'])
                    require(digest(consumer.encode({p: digest(b) for p, b in baseline.items()}))
                            == approved['baseline_inventory_sha256'], 'repository_inventory_changed')
                    from lite_profiles import snapshot
                    with TemporaryDirectory(prefix='windknot-history-') as temporary:
                        original = Path(temporary) / 'baseline'
                        snapshot(original, baseline)
                        receipt = lite.resume(value['provenance_run'], historical_root=original)
                else:
                    receipt = lite.resume(value['provenance_run'])
                require(receipt['candidate_sha256'] == candidate
                        and receipt['execution'] == 'executable_pass', 'delivery_focused_evidence_changed')
            with configuration(self.home, approved):
                check_delivery_review(self, value)
                if 'qualification_context_sha256' in value:
                    validate_qualification_context(self, value, approved, provenance=receipt)
            root = Path(value['worktree'])
            require(git(root, 'rev-parse', 'HEAD').decode().strip() == value['commit']
                    and git(root, 'rev-parse', 'HEAD^{tree}').decode().strip() == value['expected_tree']
                    and not git(root, 'status', '--porcelain=v1', '-z'),
                    'delivery_commit_changed')
            for name, expected in value['verified_inventory'].items():
                require(digest(git(root, 'show', value['commit'] + ':' + name)) == expected,
                        'delivery_inventory_changed')
            if approved['verification']['kind'] == 'python314-unittest-scoped' and value['status'] == 'READY_FOR_INTEGRATION':
                attempt = value.get('integration_attempt')
                require(attempt is None or isinstance(attempt, str) and re.fullmatch(r'[a-f0-9]{32}', attempt),
                        'integration_evidence_changed')
                location = self.directory / 'integration-attempts' / attempt if attempt else self.directory
                integration, fingerprint = document(location / 'integration.json')
                require(fingerprint == value.get('integration_sha256')
                        and integration.get('status') == 'pass'
                        and integration.get('commit') == value['commit']
                        and integration.get('tree') == value['expected_tree']
                        and integration.get('capability_sha256') == capability_hash
                        and integration.get('configuration_sha256') == digest(consumer.encode(approved['verification']))
                        and digest((location / 'integration.stdout').read_bytes()) == integration.get('stdout_sha256')
                        and digest((location / 'integration.stderr').read_bytes()) == integration.get('stderr_sha256'),
                        'integration_evidence_changed')
                if attempt:
                    require(value.get('integration_history_sha256') == digest(encode(integration_history(self))),
                            'integration_evidence_changed')
        if self.historical and self.mission_id is None and value.get('approval_sha256') is None:
            return {**value, 'approval_integrity': 'legacy_receipt_unverified'}
        return value

    def start(self):
        with lock(consumer.safe(self.home / 'state/consumer.lock'), 'consumer_busy'):
            return self._start_locked()

    def _start_locked(self):
        value, fingerprint = capability(self.home, self.runtime)
        self.require_active(value)
        with configuration(self.home, value):
            admission = admitted(self.url, value)
            self.directory.mkdir(parents=True, exist_ok=True)
            with lock(self.directory / 'state.lock', 'issue_busy'):
                state = self.status()
                if state['status'] != 'pending':
                    require(state.get('admission') == admission
                            and state.get('capability_sha256') == fingerprint,
                            'issue_approval_changed')
                    return state
                state = {'url': self.url, 'status': 'approved', 'runtime': self.runtime,
                         'admission': admission, 'capability_sha256': fingerprint,
                         'cloud_calls': 0, 'local_calls': 0}
                if self.mission_id is not None:
                    state['approval_sha256'] = document(self.home / 'policy.json')[0]['mission_approval_sha256']
                atomic_json(self.directory / 'state.json', state)
                return state


def active_issue(home, value):
    registry, _ = document(value['registries']['github']['path'])
    entries = [(identity, number) for identity, entry in registry['repositories'].items()
               for number in entry['issues']]
    require(len(entries) == 1 and entries[0][1].isdigit(), 'active_issue_ambiguous')
    return github.canonical_issue_url(entries[0][0], int(entries[0][1]))


def state_fingerprint(run):
    path = run.directory / 'state.json'
    return document(path)[1] if path.exists() else None


def unfinished_integrations(run):
    directory = run.directory / 'integration-attempts'
    if not directory.exists():
        return []
    unfinished = []
    for attempt in directory.iterdir():
        if attempt.name.startswith('.reserve-') and attempt.is_dir() and not link(attempt):
            continue  # An unpublished reservation never dispatched candidate code.
        require(attempt.is_dir() and re.fullmatch(r'[a-f0-9]{32}', attempt.name)
                and (attempt / 'started.json').is_file(), 'integration_attempt_changed')
        if not (attempt / 'finished.json').is_file() and not (attempt / 'reconciled.json').is_file():
            unfinished.append(attempt.name)
    return sorted(unfinished)


def integration_history(run):
    directory = consumer.safe(run.directory / 'integration-attempts')
    if not directory.exists():
        return {}
    result = {}
    allowed = {'started.json', 'finished.json', 'reconciled.json', 'integration.json',
               'integration.stdout', 'integration.stderr'}
    for attempt in sorted(directory.iterdir()):
        if attempt.name.startswith('.reserve-') and attempt.is_dir() and not link(attempt):
            continue
        require(attempt.is_dir() and not link(attempt) and re.fullmatch(r'[a-f0-9]{32}', attempt.name),
                'integration_evidence_changed')
        files = {}
        for path in attempt.iterdir():
            require(path.name in allowed and path.is_file() and not link(path), 'integration_evidence_changed')
            files[path.name] = digest(path.read_bytes())
        require('started.json' in files and ('finished.json' in files or 'reconciled.json' in files),
                'integration_evidence_changed')
        result[attempt.name] = files
    return result


def reconcile_integration(run, attempt_id, confirm):
    """Require an explicit owner decision before retrying an unknown attempt."""
    require(isinstance(attempt_id, str) and re.fullmatch(r'[a-f0-9]{32}', attempt_id),
            'invalid_integration_attempt')
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy'), \
            lock(run.directory / 'state.lock', 'issue_busy'):
        value, fingerprint = capability(run.home, run.runtime)
        run.require_active(value)
        reader = run
        if run.continuation is not None:
            reader = IssueRun(run.home, run.url, run.runtime, historical=True)
            external_run(reader, run.continuation)
        state = reader.status()
        require(state['status'] == 'SCOPED_VERIFIED', 'scoped_candidate_required')
        location = consumer.safe(run.directory / 'integration-attempts' / attempt_id)
        started, started_hash = document(location / 'started.json')
        require(started.get('attempt') == attempt_id and started.get('candidate_sha256') == state['candidate_sha256']
                and started.get('commit') == state['commit'] and started.get('capability_sha256') == fingerprint
                and not (location / 'reconciled.json').exists(),
                'integration_attempt_changed')
        def observed():
            return {name: digest((location / name).read_bytes()) if (location / name).exists() else None
                    for name in ('integration.stdout', 'integration.stderr', 'finished.json', 'integration.json')}
        decision = {'schema': 1, 'attempt': attempt_id, 'started_sha256': started_hash,
                    'capability_sha256': fingerprint, 'state_sha256': state_fingerprint(run),
                    'outputs': observed(), 'resolution': 'owner_authorized_retry'}
        print(json.dumps({'integration_reconciliation': decision, 'decision_sha256': digest(encode(decision))},
                         indent=2), flush=True)
        require(confirm(digest(encode(decision))), 'owner_approval_denied')
        _, fresh = capability(run.home, run.runtime)
        require(fresh == fingerprint and state_fingerprint(run) == decision['state_sha256']
                and document(location / 'started.json')[1] == started_hash and observed() == decision['outputs']
                and not (location / 'reconciled.json').exists(),
                'integration_attempt_changed')
        with (location / 'reconciled.json').open('xb') as stream:
            stream.write(encode(decision) + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
        return decision


def resolve_mission(run, resolution, confirm):
    """Record an owner decision without altering the mission's evidence."""
    require(resolution in ('accepted', 'abandoned'), 'invalid_mission_resolution')
    run.directory.mkdir(parents=True, exist_ok=True)
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy'), \
            lock(run.directory / 'state.lock', 'issue_busy'):
        value, fingerprint = capability(run.home, run.runtime)
        run.require_active(value)
        require(active_issue(run.home, value) == run.url, 'active_issue_changed')
        continuations = run.primary_directory / 'continuations'
        existing = sorted(p.name for p in continuations.iterdir() if p.is_dir() and (p / 'state.json').exists()) \
            if continuations.exists() else []
        require(not existing or existing == [run.continuation], 'continuation_requires_resolution')
        reader = run
        if run.continuation is not None:
            reader = IssueRun(run.home, run.url, run.runtime, historical=True)
            external_run(reader, run.continuation)
        state = reader.status()
        require(resolution != 'accepted' or state['status'] == 'READY_FOR_INTEGRATION',
                'mission_not_ready_for_acceptance')
        decision = {'schema': 1, 'url': run.url, 'mission_id': run.mission_id,
                    'capability_sha256': fingerprint, 'state_sha256': state_fingerprint(run),
                    'status': state['status'], 'resolution': resolution,
                    'continuation': run.continuation,
                    'unfinished_integration_attempts': unfinished_integrations(run)}
        print(json.dumps({'mission_resolution': decision, 'decision_sha256': digest(encode(decision))},
                         indent=2), flush=True)
        require(confirm(digest(encode(decision))), 'owner_approval_denied')
        fresh, current = capability(run.home, run.runtime)
        require(current == fingerprint and fresh == value and state_fingerprint(run) == decision['state_sha256']
                and reader.status() == state
                and unfinished_integrations(run) == decision['unfinished_integration_attempts'],
                'mission_resolution_changed')
        path = run.primary_directory / 'resolution.json'
        with path.open('xb') as stream:
            stream.write(encode(decision) + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
        return decision


def require_resolved(home, value, fingerprint):
    url = active_issue(home, value)
    run = IssueRun(home, url, value['runtime'], value.get('mission_id'), historical=True)
    require((run.directory / 'resolution.json').is_file(), 'active_mission_unresolved')
    record, _ = document(run.directory / 'resolution.json')
    continuation = record.get('continuation')
    if continuation is not None:
        require(run.mission_id is None, 'external_continuation_legacy_only')
        external_run(run, continuation)
    state = run.status() if (run.directory / 'state.json').exists() else {'status': 'pending'}
    require(record == {'schema': 1, 'url': url, 'mission_id': value.get('mission_id'),
                       'capability_sha256': fingerprint, 'state_sha256': state_fingerprint(run),
                       'status': state['status'], 'resolution': record.get('resolution'),
                       'continuation': continuation,
                       'unfinished_integration_attempts': unfinished_integrations(run)}
            and record.get('resolution') in ('accepted', 'abandoned')
            and (record['resolution'] != 'accepted' or state['status'] == 'READY_FOR_INTEGRATION')
            and (state['status'] != 'running' or record['resolution'] == 'abandoned'),
            'active_mission_unresolved')



# The one supported offline repository profile. Its source hash is approval-bound.
REPOSITORY_DRIVER = b'''import json,pathlib,sys,unittest
root=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(root))
config=json.loads((root/"_verification.json").read_bytes())
mode=sys.argv[1]
if mode=="repository":
 suite=unittest.defaultTestLoader.discover(str(root/"tests"))
 expected=config["expected_tests"]
else:
 suite=unittest.defaultTestLoader.discover(str(root/"tests"),pattern=pathlib.Path(config["test"]).name)
 expected=1
result=unittest.TextTestRunner(verbosity=2).run(suite)
valid=result.testsRun==expected and not result.errors and not result.skipped
if mode=="standalone-red":
 valid=valid and len(result.failures)==1
else:
 valid=valid and result.wasSuccessful()
print("verified_tests="+str(result.testsRun),flush=True)
print("verified_failures="+str(len(result.failures)),flush=True)
print("verified_errors="+str(len(result.errors)),flush=True)
print("verified_skips="+str(len(result.skipped)),flush=True)
sys.exit(0 if valid else 1)
'''

NESTED_REPOSITORY_DRIVER = REPOSITORY_DRIVER.replace(
    b'mode=sys.argv[1]',
    b'''import importlib.util
import_root=(root/config["import_root"]).resolve()
source=(root/config["source"]).resolve()
assert import_root.is_relative_to(root) and source==import_root/(config["module"]+".py")
sys.path.insert(0,str(import_root))
spec=importlib.util.find_spec(config["module"])
assert spec is not None and pathlib.Path(spec.origin).resolve()==source
mode=sys.argv[1]''')

# A separate, still-unwired Python 3.14 driver. It rejects every skip until
# independently verified exclusion receipts have a trusted integration path.
PY314_REPOSITORY_DRIVER = b'''import importlib.util,json,pathlib,sys,unittest
root=pathlib.Path(__file__).resolve().parent
assert sys.version_info[:2]==(3,14)
config=json.loads((root/"_verification.json").read_bytes())
import_root=(root/config["import_root"]).resolve()
source=(root/config["source"]).resolve()
assert import_root.is_relative_to(root) and source==import_root/(config["module"]+".py")
sys.path.insert(0,str(root))
sys.path.insert(0,str(import_root))
spec=importlib.util.find_spec(config["module"])
assert spec is not None and pathlib.Path(spec.origin).resolve()==source
mode=sys.argv[1]
assert mode in ("repository","standalone-red","standalone-green")
if mode=="repository":
 suite=unittest.defaultTestLoader.discover(str(root/"tests"))
 expected=config["test_ids"]
else:
 suite=unittest.defaultTestLoader.discover(str(root/"tests"),pattern=pathlib.Path(config["test"]).name)
 expected=[config["regression_test_id"]]
def flatten(node):
 for item in node:
  if isinstance(item,unittest.TestSuite):
   yield from flatten(item)
  else:
   yield item
tests=list(flatten(suite))
ids=[item.id() for item in tests]
assert isinstance(expected,list) and expected and len(ids)==len(set(ids))
assert all(isinstance(item,str) for item in expected) and len(expected)==len(set(expected))
assert sorted(ids)==sorted(expected)
result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(tests))
valid=result.testsRun==len(expected) and not result.errors and not result.skipped
if mode=="standalone-red":
 valid=valid and len(result.failures)==1
else:
 valid=valid and result.wasSuccessful()
print("verified_tests="+str(result.testsRun),flush=True)
print("verified_failures="+str(len(result.failures)),flush=True)
print("verified_errors="+str(len(result.errors)),flush=True)
print("verified_skips="+str(len(result.skipped)),flush=True)
sys.exit(0 if valid else 1)
'''

PY314_INVENTORY_DRIVER = b'''import importlib.util,json,pathlib,sys,unittest
root=pathlib.Path(__file__).resolve().parent
assert sys.version_info[:2]==(3,14)
config=json.loads((root/"_verification.json").read_bytes())
import_root=(root/config["import_root"]).resolve()
source=(root/config["source"]).resolve()
assert import_root.is_relative_to(root) and source==import_root/(config["module"]+".py")
sys.path.insert(0,str(root))
sys.path.insert(0,str(import_root))
spec=importlib.util.find_spec(config["module"])
assert spec is not None and pathlib.Path(spec.origin).resolve()==source
suite=unittest.defaultTestLoader.discover(str(root/"tests"))
def flatten(node):
 for item in node:
  if isinstance(item,unittest.TestSuite):
   yield from flatten(item)
  else:
   yield item
tests=list(flatten(suite))
ids=[item.id() for item in tests]
expected=[item for item in config["test_ids"] if item!=config["regression_test_id"]]
skipped=[]
for item in tests:
 method=getattr(item,item._testMethodName,None)
 if getattr(type(item),"__unittest_skip__",False) or getattr(method,"__unittest_skip__",False):
  skipped.append(item.id())
assert len(ids)==len(set(ids)) and sorted(ids)==sorted(expected)
print("inventory_skips="+str(len(skipped)),flush=True)
sys.exit(1 if skipped else 0)
'''

# These identities and reasons are the only Linux platform exclusions offered.
# A separate capability must opt in; Docker-dependent tests are never excluded.
LINUX_WINDOWS_SKIPS = {
    'test_windknot_opencode_v2.OpenCodeStartupTests.test_live_opencode_connects_to_its_lite_backend':
        'enable explicitly with WINDKNOT_LIVE_OPENCODE=1',
    'test_windknot_runtime.RuntimeTests.test_install_and_run_from_unrelated_powershell_directory':
        'Windows installer',
}

PY314_WINDOWS_REPOSITORY_DRIVER = PY314_REPOSITORY_DRIVER.replace(
    b'valid=result.testsRun==len(expected) and not result.errors and not result.skipped',
    b'''assert sys.platform.startswith("linux")
actual={test.id():reason for test,reason in result.skipped}
allowed=config["allowed_skips"] if mode=="repository" else {}
valid=result.testsRun==len(expected) and not result.errors and actual==allowed''')

PY314_WINDOWS_INVENTORY_DRIVER = PY314_INVENTORY_DRIVER.replace(
    b'skipped.append(item.id())',
    b'''skipped.append((item.id(),getattr(type(item),"__unittest_skip_why__","") or getattr(method,"__unittest_skip_why__","")))''').replace(
    b'print("inventory_skips="+str(len(skipped)),flush=True)\nsys.exit(1 if skipped else 0)',
    b'''assert sys.platform.startswith("linux")
allowed=config["allowed_skips"]
actual=dict(skipped)
unapproved={key:value for key,value in actual.items() if allowed.get(key)!=value}
missing={key:value for key,value in allowed.items() if actual.get(key)!=value}
print("inventory_skips="+str(len(skipped)),flush=True)
sys.exit(1 if unapproved or missing else 0)''')


CLOUD_REVIEWERS = ('codex', 'claude')


def check_profile(value):
    profile = value.get('verification', {})
    require(isinstance(profile, dict), 'invalid_verification_profile')
    kind = profile.get('kind')
    drivers = {'python311-unittest': REPOSITORY_DRIVER, 'python311-unittest-nested': NESTED_REPOSITORY_DRIVER,
               'python314-unittest-nested': PY314_REPOSITORY_DRIVER,
               'python314-unittest-nested-linux-windows-skips': PY314_WINDOWS_REPOSITORY_DRIVER,
               'python314-unittest-scoped': PY314_REPOSITORY_DRIVER}
    driver = drivers.get(kind)
    py314 = kind in ('python314-unittest-nested', 'python314-unittest-nested-linux-windows-skips', 'python314-unittest-scoped')
    expected_image = consumer.PY314_REPOSITORY_IMAGE if py314 else consumer.IMAGE
    require(driver is not None
            and profile.get('image') == expected_image
            and profile.get('driver_sha256') == digest(driver)
            and type(profile.get('expected_tests')) is int
            and 1 <= profile['expected_tests'] <= 500,
            'repository_verifier_unavailable_or_unapproved')
    if 'registry_fixtures' in profile:
        from lite_literal_acceptance import registry_fixture_files
        registry_fixture_files(profile['registry_fixtures'])
        require(kind in ('python311-unittest-nested', 'python314-unittest-nested',
                         'python314-unittest-nested-linux-windows-skips', 'python314-unittest-scoped'),
                'registry_fixtures_require_nested_profile')
    if kind in ('python311-unittest-nested', 'python314-unittest-nested',
                'python314-unittest-nested-linux-windows-skips', 'python314-unittest-scoped'):
        root = policy.validate_import_root(profile.get('import_root'))
        require((root not in ('', '.') or kind == 'python314-unittest-scoped')
                and isinstance(profile.get('module'), str)
                and profile['module'].isidentifier()
                and profile.get('source') == (Path(root) / (profile['module'] + '.py')).as_posix(),
                'nested_verifier_not_approved')
    if py314:
        ids = profile.get('test_ids')
        regression_id = profile.get('regression_test_id')
        windows_skips = kind == 'python314-unittest-nested-linux-windows-skips'
        inventory_driver = PY314_WINDOWS_INVENTORY_DRIVER if windows_skips else PY314_INVENTORY_DRIVER
        require(profile.get('inventory_driver_sha256') == digest(inventory_driver)
                and isinstance(ids, list) and len(ids) == profile['expected_tests']
                and all(isinstance(item, str) and 0 < len(item) <= 300 for item in ids)
                and ids == sorted(set(ids)) and regression_id in ids,
                'test_inventory_not_approved')
        if windows_skips:
            allowed = profile.get('allowed_skips')
            require(isinstance(allowed, dict) and allowed and
                    all(key in LINUX_WINDOWS_SKIPS and LINUX_WINDOWS_SKIPS[key] == reason and key in ids
                        for key, reason in allowed.items()), 'test_exclusions_not_approved')
        if kind == 'python314-unittest-scoped':
            require(profile.get('allowed_skips') == LINUX_WINDOWS_SKIPS
                    and set(LINUX_WINDOWS_SKIPS) <= set(ids), 'test_exclusions_not_approved')
            require(profile.get('integration_authority') == 'trusted-local-operator-host-docker',
                    'trusted_integration_not_approved')
            require('symbol_replacement' not in profile or profile['symbol_replacement'] is True,
                    'invalid_symbol_replacement')
            require('review_on_reject' not in profile or profile['review_on_reject'] == 'stop',
                    'invalid_review_policy')
    require(value.get('allow_local_commit') is True, 'local_commit_not_approved')
    review = value.get('review', {})
    require(isinstance(review, dict), 'invalid_review_profile')
    if review.get('kind') == 'cloud':
        require(review.get('provider') in CLOUD_REVIEWERS
                and review == {'kind': 'cloud', 'provider': review['provider'], 'fresh_context': True,
                               'disclosure': 'approved_issue_scope_candidate_and_verification'},
                'independent_reviewer_not_approved')
    else:
        require(review.get('fresh_context') is True
                and isinstance(review.get('digest'), str)
                and re.fullmatch(r'[a-f0-9]{64}', review['digest'])
                and ('model' not in review or lite.model_tag(review['model'])),
                'independent_reviewer_not_approved')
        qualification, actual = document(review['qualification'])
        require(actual == review.get('qualification_sha256')
                and qualification == {'digest': review['digest'], 'role': 'independent-review',
                                      'seeded_defects': 'pass', 'false_positives': 'pass'},
                'reviewer_not_qualified')
    author = value.get('author', {})
    require(isinstance(author, dict), 'commit_author_not_approved')
    require(isinstance(author.get('name'), str) and 0 < len(author['name']) <= 80
            and not any(ord(character) < 32 or ord(character) == 127
                        for character in author['name'])
            and isinstance(author.get('email'), str)
            and re.fullmatch(r'[A-Za-z0-9_.+-]+@(?:users\.noreply\.github\.com|example\.test)',
                             author['email']),
            'commit_author_not_approved')
    return profile


def preflight(value):
    import subprocess
    for name in ('docker', 'gitleaks'):
        tool = value.get('tools', {}).get(name, {})
        path = Path(tool.get('path', ''))
        require(path.is_absolute() and not any(link(p) for p in (path, *path.parents))
                and path.is_file() and digest(path.read_bytes()) == tool.get('sha256'),
                'trusted_tool_missing_or_changed')
    endpoint = value['tools']['docker'].get('endpoint')
    require(endpoint in ('npipe:////./pipe/dockerDesktopLinuxEngine', 'unix:///var/run/docker.sock'),
            'docker_endpoint_not_local')
    config = consumer.safe(consumer.DOCKER_CONFIG)
    config.mkdir(parents=True, exist_ok=True)
    configuration_path = config / 'config.json'
    expected = {'auths': {}, 'proxies': {}}
    if configuration_path.exists():
        current, _ = document(configuration_path)
        require(current == expected, 'docker_configuration_changed')
    else:
        atomic_json(configuration_path, expected)
    require({p.name for p in config.iterdir()} == {'config.json'}, 'docker_configuration_changed')
    images = [consumer.IMAGE]
    if value.get('verification', {}).get('kind') in ('python314-unittest-nested',
                                                       'python314-unittest-nested-linux-windows-skips',
                                                       'python314-unittest-scoped'):
        images.append(consumer.PY314_REPOSITORY_IMAGE)
    for image in images:
        response = subprocess.run([value['tools']['docker']['path'], '--host', endpoint,
                                   '--config', str(config), 'image', 'inspect',
                                   image, '--format', '{{.Id}} {{.Os}}/{{.Architecture}}'],
                                  capture_output=True, timeout=10)
        require(response.returncode == 0 and response.stdout.decode().strip()
                == image + ' linux/amd64', 'offline_image_unavailable_or_changed')


def repository_files(root, baseline):
    """Read Git blobs, never private untracked evidence or Git configuration."""
    files = {}
    names = {}
    for row in git(root, 'ls-tree', '-r', '-z', baseline).split(b'\0'):
        if not row:
            continue
        meta, name = row.split(b'\t', 1)
        mode, kind, oid = meta.split()
        path = name.decode('utf-8')
        require(mode == b'100644' and kind == b'blob'
                and not path.startswith(('.local/', '.git/')), 'unsupported_repository_entry')
        from windknot_store import portable
        require(portable(path), 'unsupported_repository_path')
        for component in (Path(path), *Path(path).parents):
            spelling = component.as_posix()
            folded = spelling.casefold()
            require(names.get(folded, spelling) == spelling, 'repository_case_collision')
            names[folded] = spelling
        size = int(git(root, 'cat-file', '-s', oid.decode('ascii')))
        require(len(files) < 200 and size <= 4 * 1024 * 1024
                and sum(map(len, files.values())) + size <= 16 * 1024 * 1024,
                'repository_snapshot_too_large')
        files[path] = git(root, 'cat-file', 'blob', oid.decode('ascii'))
    require(len(files) <= 200 and sum(map(len, files.values())) <= 16 * 1024 * 1024, 'repository_snapshot_too_large')
    return files


def ordinary_checks(task, receipt, value, baseline):
    from tempfile import TemporaryDirectory
    from lite_profiles import snapshot
    profile = check_profile(value)
    files = repository_files(task.root, baseline)
    require(digest(consumer.encode({p: digest(b) for p, b in files.items()}))
            == value.get('baseline_inventory_sha256'), 'repository_inventory_changed')
    original = dict(files)
    for name, expected in receipt['candidate_inventory'].items():
        if expected is not None:
            content = (lite.STORE / receipt['run_id'] / 'scratch' / name).read_bytes()
            require(digest(content) == expected, 'candidate_changed')
            files[name] = content
    results = []
    scoped = profile['kind'] == 'python314-unittest-scoped'
    for mode in (('standalone-red', 'standalone-green') if scoped else
                 ('standalone-red', 'standalone-green', 'repository')):
        selected = dict(files)
        if mode == 'standalone-red':
            selected[task.spec['source']] = original[task.spec['source']]
        require('_check_consumer.py' not in selected and '_verification.json' not in selected,
                'reserved_verifier_path')
        windows_skips = profile['kind'] == 'python314-unittest-nested-linux-windows-skips'
        py314 = profile['kind'] in ('python314-unittest-nested', 'python314-unittest-nested-linux-windows-skips', 'python314-unittest-scoped')
        nested = profile['kind'] in ('python311-unittest-nested', 'python314-unittest-nested',
                                     'python314-unittest-nested-linux-windows-skips', 'python314-unittest-scoped')
        selected['_check_consumer.py'] = (PY314_WINDOWS_REPOSITORY_DRIVER if windows_skips else
                                          PY314_REPOSITORY_DRIVER if py314 else
                                          NESTED_REPOSITORY_DRIVER if nested else REPOSITORY_DRIVER)
        config = {'test': task.spec['test'], 'expected_tests': profile['expected_tests']}
        if nested:
            config.update({key: profile[key] for key in ('import_root', 'module', 'source')})
        if py314:
            config.update({key: profile[key] for key in ('test_ids', 'regression_test_id')})
        if windows_skips:
            config['allowed_skips'] = profile['allowed_skips']
        selected['_verification.json'] = consumer.encode(config)
        with TemporaryDirectory(dir=task.directory) as tmp:
            location = Path(tmp) / 'snapshot'
            snapshot(location, selected)
            options = {'isolated': True}
            if py314:
                options['repository_image'] = True
            code, stdout, stderr = consumer.offline(location, mode, profile['image'], **options)
        consumer.save_log(task.directory, 'ordinary-' + mode, 'stdout', stdout)
        consumer.save_log(task.directory, 'ordinary-' + mode, 'stderr', stderr)
        expected = profile['expected_tests'] if mode == 'repository' else 1
        completed = re.search(
            rb'^verified_tests=' + str(expected).encode() + rb'\r?$', stdout, re.M)
        observation = {'check': mode, 'exit_code': code, 'tests': expected,
                       'stdout_sha256': digest(stdout), 'stderr_sha256': digest(stderr)}
        if code != 0:
            assertion = (mode != 'standalone-red' and completed
                         and re.search(rb'^verified_failures=[1-9][0-9]*\r?$', stdout, re.M)
                         and re.search(rb'^verified_errors=0\r?$', stdout, re.M)
                         and re.search(rb'^verified_skips=' + str(len(profile['allowed_skips']) if windows_skips and mode == 'repository' else 0).encode() + rb'\r?$', stdout, re.M))
            require(assertion, 'ordinary_repository_check_failed')
            return files, {'candidate_sha256': receipt['candidate_sha256'],
                           'failure': observation, 'configuration_sha256':
                           digest(consumer.encode(profile))}
        require(completed, 'ordinary_repository_check_failed')
        results.append(observation)
    return files, {'candidate_sha256': receipt['candidate_sha256'],
                   'qualification': 'scoped' if scoped else 'repository',
                   'configuration_sha256': digest(consumer.encode(profile)),
                   'snapshot_sha256': digest(consumer.encode({p: digest(b) for p, b in files.items()})),
                   'checks': results}


def repository_repair(task, receipt, verification, client, run_id=None, attempts_per_task=None):
    require(verification['candidate_sha256'] == receipt['candidate_sha256'],
            'repository_repair_evidence_changed')
    proof = {'candidate_sha256': receipt['candidate_sha256'], 'run_id': receipt['run_id'],
             'selector_id': task.proposal + '-repository', 'exit_code': 1,
             'verification': verification}
    evidence = task.directory / 'repository-failure.json'
    atomic_json(evidence, proof)
    registered = consumer.register_evidence(evidence)
    contract = task.policy('implementation', None)
    if attempts_per_task is not None:
        require(type(attempts_per_task) is int and attempts_per_task == 1,
                'invalid_hybrid_local_budget')
        contract['attempts_per_task'] = attempts_per_task
    contract['parent'] = {key: receipt[key] for key in ('run_id', 'candidate_sha256')}
    run_id = run_id or task.proposal + '-repository-repair'
    task.last_run_id = run_id
    edit = contract['tasks'][0]
    edit.update(id=run_id, stage='executable_repair',
                parent_task_id=receipt['tasks'][0]['id'],
                failure='The approved standalone or repository unittest check failed an assertion. '
                        'Repair the admitted function while retaining the approved regression.',
                evidence={**{key: proof[key] for key in
                             ('candidate_sha256', 'run_id', 'selector_id', 'exit_code')},
                          'sha256': registered['evidence_sha256']})
    edit['allowed_edits'][task.spec['source']]['base_sha256'] = (
        receipt['candidate_inventory'][task.spec['source']])
    path = task.directory / 'repository-repair-contract.json'
    atomic_json(path, contract)
    repaired = lite.run(path, run_id, client)
    require(repaired['status'] == 'static_candidate', 'repository_repair_failed')
    task.directory = task.directory / 'repository-repair-checks'
    task.directory.mkdir()
    task.last_check_directory = str(task.directory)
    task.evaluate('repair', repaired)
    require(lite.resume(run_id)['execution'] == 'executable_pass', 'repository_repair_failed')
    return repaired


def reviewer_response_schema(task, receipt):
    return {
        'type': 'object',
        'additionalProperties': False,
        'required': [
            'candidate_sha256', 'verdict', 'findings'
        ],
        'properties': {
            'candidate_sha256': {
                'type': 'string',
                'enum': [receipt['candidate_sha256']],
            },
            'verdict': {
                'type': 'string',
                'enum': ['accept', 'reject'],
            },
            'findings': {
                'type': 'array',
                'maxItems': 4,
                'items': {
                    'type': 'object',
                    'additionalProperties': False,
                    'required': [
                        'id', 'path', 'symbol', 'detail', 'counterexample'
                    ],
                    'properties': {
                        'id': {
                            'type': 'string',
                            'enum': [
                                'req-001', 'req-002',
                                'req-003', 'req-004'
                            ],
                        },
                        'path': {
                            'type': 'string',
                            'enum': [task.spec['source']],
                        },
                        'symbol': {
                            'type': 'string',
                            'enum': [task.spec['symbol']],
                        },
                        # Every finding carries one executable counterexample.
                        'counterexample': {
                            'type': 'object', 'additionalProperties': False,
                            # Typed JSON, not JSON-in-a-string, so the literal is always well formed.
                            'required': ['args', 'expected'],
                            'properties': {'args': {'type': 'array', 'maxItems': 8}, 'expected': {}},
                        },
                        'detail': {
                            'type': 'string',
                            'minLength': 1,
                            'maxLength': 1000,
                        },
                    },
                },
            },
        },
    }


def local_model_digest(name):
    """Resolve a locally installed Ollama tag to its digest; remote-backed tags are refused."""
    require(lite.model_tag(name), 'invalid_model_identity')
    tags = lite.Ollama().request('GET', '/api/tags', timeout=3)['models']
    models = [entry for entry in tags if entry.get('name') == name
              and not entry.get('remote_host') and not entry.get('remote_model')]
    require(len(models) == 1 and re.fullmatch(r'[a-f0-9]{64}', models[0].get('digest', '')),
            'local_model_unavailable')
    return models[0]['digest']


def engineer_client(value):
    """The owner-approved engineer: its tag addresses Ollama, its digest is the identity."""
    return lite.Ollama(expected_digest=value['engineer_digest'], model=value.get('engineer_model'))


def review_candidate(task, receipt, verification, value, client=None):
    review = value['review']
    # This opaque handle is generated by the trusted coordinator for this one
    # stateless, no-tools request. It is invocation provenance, not identity.
    review_context_id = uuid4().hex
    client = client or lite.Ollama(
        expected_digest=review['digest'], model=review.get('model'),
        structured_schema=reviewer_response_schema(task, receipt),
    )
    patch = (lite.STORE / receipt['run_id'] / 'candidate.patch').read_bytes()
    require(digest(patch) == receipt['candidate_sha256'], 'review_candidate_changed')
    prompt = consumer.encode({
        'instruction': 'Independent read-only review. Return JSON with candidate_sha256, verdict '
                       '(accept or reject), findings. Each finding has exactly id, path, symbol, detail, counterexample. '
                       'The counterexample is one call that exposes the defect: args is the array of positional '
                       'arguments (a single list argument is written [[1, 2]]) and expected is the value the '
                       'requirement demands. It is executed offline against the candidate; a finding whose '
                       'counterexample the candidate already satisfies is discarded. '
'Finding IDs must contain only lowercase ASCII letters, digits and hyphens, '
'with 1 to 60 characters, for example req-001. '
'Use the exact approved source path and symbol supplied below. '
'Provide at most four findings, each with a nonempty detail of at most 1000 characters. '
'An accept verdict requires an empty findings list; reject requires findings. '
                       'Reject material requirement defects. Never amend scope or execute tools.',
        'source': task.spec['source'], 'symbol': task.spec['symbol'],
        'requirement': task.spec['requirement'], 'candidate_sha256': receipt['candidate_sha256'],
        'diff': patch.decode('utf-8'), 'verification': verification,
        'compatibility': task.selector['compatibility']})
    from lite_profiles import CHAT_TEMPLATE_RESERVE
    budget = lite.OPTIONS['num_ctx'] - lite.OPTIONS['num_predict'] - CHAT_TEMPLATE_RESERVE
    require(len(prompt) <= budget, 'review_context_too_large')
    artifacts = consumer.safe(lite.STORE / '_reviews')
    artifacts.mkdir(parents=True, exist_ok=True)
    prompt_path = artifacts / (digest(prompt) + '.prompt.json')
    if prompt_path.exists():
        require(prompt_path.read_bytes() == prompt, 'review_prompt_changed')
    else:
        consumer.save_new(prompt_path, prompt)
    response = client.generate_structured(prompt.decode('ascii'), 120)
    require(response.get('model') == getattr(client, 'model', lite.MODEL) and response.get('done') is True
            and response.get('done_reason') == 'stop'
            and client.identity.get('digest') == review['digest'], 'invalid_reviewer_response')
    content = response.get('message', {}).get('content')
    require(isinstance(content, str), 'invalid_reviewer_response')
    raw = content.encode('utf-8')
    response_path = artifacts / (digest(raw) + '.response.json')
    if response_path.exists():
        require(response_path.read_bytes() == raw, 'review_response_changed')
    else:
        consumer.save_new(response_path, raw)
    verdict = lite.strict_json(content)
    require(isinstance(verdict, dict)
            and set(verdict) == {'candidate_sha256', 'verdict', 'findings'}
            and verdict['candidate_sha256'] == receipt['candidate_sha256']
            and verdict['verdict'] in ('accept', 'reject')
            and isinstance(verdict['findings'], list) and len(verdict['findings']) <= 4,
            'invalid_review')
    for finding in verdict['findings']:
        require(isinstance(finding, dict) and set(finding) == {'id', 'path', 'symbol', 'detail', 'counterexample'}
                and isinstance(finding['id'], str) and re.fullmatch(r'[a-z0-9-]{1,60}', finding['id'])
                and finding['path'] == task.spec['source']
                and finding['symbol'] == task.spec['symbol']
                and isinstance(finding['detail'], str) and 0 < len(finding['detail']) <= 1000
                and isinstance(finding['counterexample'], dict)
                and set(finding['counterexample']) == {'args', 'expected'}
                and isinstance(finding['counterexample']['args'], list)
                and len(finding['counterexample']['args']) <= 8,
                'invalid_review_finding')
    require((verdict['verdict'] == 'accept') == (not verdict['findings']),
            'inconsistent_review')
    checked = executable_review(task, receipt, verdict, artifacts)
    if checked != verdict:
        # The executed verdict is stored as a derived response; the model's raw response stays bound beside it.
        verdict = checked
        raw = json.dumps(verdict, sort_keys=True).encode('utf-8')
        derived = artifacts / (digest(raw) + '.response.json')
        if not derived.exists():
            consumer.save_new(derived, raw)
    return verdict, {'review_context_id': review_context_id,
                     'response_sha256': digest(raw), 'prompt_sha256': digest(prompt),
                     'model_digest': review['digest'], 'observed_identity': client.identity,
                     'input_tokens': response.get('prompt_eval_count'),
                     'output_tokens': response.get('eval_count')}


# Runs inside the offline consumer container as _check_consumer.py beside _cases.json and the two trees. Each tree (candidate, original) is run in
# a fresh isolated interpreter; each case has a one-second alarm. Output: one JSON line on stdout.
EXECUTABLE_REVIEW_JUDGE = r"""
import importlib, json, os, signal, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))

def same(left, right, typed):
    if not typed:
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(same(a, b, typed) for a, b in zip(left, right))
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same(left[k], right[k], typed) for k in left)
    return left == right

def tree(name):
    with open(os.path.join(ROOT, '_cases.json')) as stream:
        config = json.load(stream)
    sys.path.insert(0, os.path.join(ROOT, name, config['import_root']))
    try:
        function = getattr(importlib.import_module(config['module']), config['symbol'])
    except BaseException as error:
        return [[False, None, 'load:' + type(error).__name__]] * len(config['cases'])
    def alarm(*_):
        raise TimeoutError()
    signal.signal(signal.SIGALRM, alarm)
    rows = []
    for case in config['cases']:
        try:
            signal.alarm(1)
            try:
                value = function(*case['args'])
            finally:
                signal.alarm(0)
            try:
                actual = json.loads(json.dumps(value, allow_nan=False))
            except (TypeError, ValueError):
                rows.append([False, None, 'unserialisable']); continue
            rows.append([same(value, case['expected'], config['typed']), actual, None])
        except BaseException as error:
            rows.append([False, None, type(error).__name__])
    return rows

if sys.argv[1] == 'tree':
    print(json.dumps(tree(sys.argv[2])))
else:
    result = {}
    for name in ('candidate', 'original'):
        run = subprocess.run([sys.executable, '-I', '-B', __file__, 'tree', name], capture_output=True, timeout=12)
        result[name] = json.loads(run.stdout.decode('utf-8').strip().splitlines()[-1])
    print(json.dumps(result))
"""

MAX_REVIEW_EXAMPLES = 8


def requirement_examples(requirement, symbol, parameters):
    """Literal examples stated in the requirement text: `f(args) => value`, `f(args) == value`, `>>> f(args)` with
    the value on the next line, and `f(args) returns X but ... expected Y` (Y is the example; X describes the bug)."""
    def literal(text):
        try:
            return True, ast.literal_eval(text.strip().rstrip('.,;'))
        except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
            return False, None
    found, lines = [], requirement.splitlines()
    for number, line in enumerate(lines):
        for match in re.finditer(r'(?<![\w.])%s\s*\(' % re.escape(symbol), line):
            depth = 0
            for end in range(match.end() - 1, len(line)):
                depth += line[end] == '('
                depth -= line[end] == ')'
                if depth == 0:
                    break
            else:
                continue
            call, rest = line[match.start():end + 1], line[end + 1:]
            stated = re.match(r'\s*`?\s*(?:=>|==|->|returns|should return|should be|gives)\s*`?(.+?)`?\s*'
                              r'(?:$|;|\s(?:but|and|because|so)\b)', rest)
            value = (stated.group(1) if stated else
                     lines[number + 1] if line.lstrip().startswith('>>>') and number + 1 < len(lines) else None)
            if value is None:
                continue
            ok, expected = literal(value)
            if re.match(r'\s*`?\s*returns', rest) and re.search(r'\b(but|instead|should|expected|must)\b', rest):
                fixed = re.search(r'(?:expected|should (?:return|be)|must (?:return|be))\s*:?\s*`?([^`;]+?)`?\s*'
                                  r'(?:$|;|\.\s|\.$|\s(?:and|because|since)\b)', rest)
                ok, expected = literal(fixed.group(1)) if fixed else (False, None)
            if not ok:
                continue
            try:
                node = ast.parse(call, mode='eval').body
                args = [ast.literal_eval(item) for item in node.args]
                keywords = {item.arg: ast.literal_eval(item.value) for item in node.keywords}
            except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
                continue
            if any(isinstance(item, ast.Starred) for item in node.args):
                continue
            if keywords:
                names = parameters[len(args):len(args) + len(keywords)]
                if None in keywords or sorted(names) != sorted(keywords):
                    continue
                args += [keywords[name] for name in names]
            case = {'args': args, 'expected': expected}
            if json.loads(json.dumps(case)) == case and case not in found:
                found.append(case)
    return found[:MAX_REVIEW_EXAMPLES]


def run_review_cases(task, receipt, cases, artifacts):
    """Run cases against the candidate and the approved original in the offline consumer container."""
    base = consumer.read_inputs(task.policy('implementation', None))
    candidate = dict(base)
    for path, expected in receipt['candidate_inventory'].items():
        if expected is not None:
            data = consumer.safe(lite.STORE / receipt['run_id'] / 'scratch' / path).read_bytes()
            require(lite.sha(data) == expected, 'stale_execution_evidence')
            candidate[path] = data
    files = {'_check_consumer.py': EXECUTABLE_REVIEW_JUDGE.encode('utf-8'),
             '_cases.json': encode({'import_root': task.selector['import_root'], 'module': task.selector['module'],
                                    'symbol': task.selector['symbol'], 'cases': cases,
                                    'typed': task.spec.get('comparison') == 'type_sensitive'})}
    files.update({'original/' + path: data for path, data in base.items() if data is not None})
    files.update({'candidate/' + path: data for path, data in candidate.items() if data is not None})
    with TemporaryDirectory(dir=task.directory) as temporary:
        target = Path(temporary) / 'snapshot'
        consumer.snapshot(target, files)
        outcome, stdout, stderr = consumer.offline(target, 'review', task.image, isolated=True)
    require(outcome == 0, 'executable_review_failed')
    result = lite.strict_json(stdout.decode('utf-8').strip().splitlines()[-1])
    require(isinstance(result, dict) and set(result) == {'candidate', 'original'}
            and all(isinstance(result[name], list) and len(result[name]) == len(cases) for name in result),
            'executable_review_failed')
    return result


def executable_review(task, receipt, verdict, artifacts):
    """Run each finding's counterexample, and the requirement's own literal examples, against the candidate offline.

    A finding whose counterexample the candidate already satisfies is refuted and dropped. A confirmed finding gains
    the observed result. A finding that cannot be executed stands. A requirement example that both the original
    and the candidate fail becomes a finding, because the visible regression cases did not cover it. Any judge
    failure leaves the model's verdict unchanged."""
    selector = getattr(task, 'selector', None)
    if getattr(task, 'git_selector', False) or not isinstance(selector, dict) \
            or not {'import_root', 'module', 'symbol'} <= set(selector):
        return verdict
    try:
        original = consumer.read_inputs(task.policy('implementation', None)).get(task.spec['source'])
        tree = ast.parse(original or b'')
        parameters = next(item for item in tree.body if isinstance(item, ast.FunctionDef)
                          and item.name == task.selector['symbol']).args
        parameters = [item.arg for item in parameters.posonlyargs + parameters.args]
    except Exception:
        # Without the approved original there is nothing to execute against; the model's verdict stands.
        return verdict
    cases, plan = [], []
    for finding in verdict['findings']:
        args = finding['counterexample']['args']
        expected = finding['counterexample']['expected']
        shapes = [args] + ([[args]] if len(args) > 1 else [])
        plan.append([finding, len(cases), len(shapes)])
        cases += [{'args': shape, 'expected': expected} for shape in shapes]
    examples = requirement_examples(task.spec['requirement'], task.selector['symbol'], parameters)
    example_start = len(cases)
    cases += examples
    if not cases:
        return verdict
    try:
        result = run_review_cases(task, receipt, cases, artifacts)
    except Exception:
        # The judge only ever narrows or sharpens findings; without its evidence the model's verdict stands.
        return verdict
    kept, log = [], []
    for finding, index, count in plan:
        row, call = result['candidate'][index], cases[index]
        if row[2] == 'TypeError' and count == 2 and result['candidate'][index + 1][2] != 'TypeError':
            row, call = result['candidate'][index + 1], cases[index + 1]
        if row[2] is not None and (row[2] == 'TypeError' or row[2].startswith('load:')):
            log.append([finding['id'], 'unexecutable_kept'])
            kept.append(finding)
        elif row[0]:
            log.append([finding['id'], 'refuted'])
        else:
            log.append([finding['id'], 'confirmed'])
            observed = json.dumps(row[1]) if row[2] is None else row[2]
            kept.append({**finding, 'detail': (finding['detail'] + ' Counterexample confirmed: args='
                                               + json.dumps(call['args']) + ' expected=' + json.dumps(call['expected'])
                                               + ' actual=' + observed)[:1000]})
    for number, example in enumerate(examples):
        row = result['candidate'][example_start + number]
        before = result['original'][example_start + number]
        if row[0] or before[0] or (before[2] or '').startswith('load:'):
            continue
        observed = json.dumps(row[1]) if row[2] is None else row[2]
        log.append(['requirement-example-%d' % (number + 1), 'unmet'])
        if len(kept) < 4:
            kept.append({'id': 'requirement-example-%d' % (number + 1), 'path': task.spec['source'],
                         'symbol': task.selector['symbol'],
                         'counterexample': example,
                         'detail': ('The requirement states ' + task.selector['symbol'] + '(*'
                                    + json.dumps(example['args']) + ') == ' + json.dumps(example['expected'])
                                    + ', but the candidate gives ' + observed + '.')[:1000]})
    evidence = encode({'candidate_sha256': receipt['candidate_sha256'], 'cases': cases, 'result': result,
                       'decisions': log})
    path = artifacts / (digest(evidence) + '.executable-review.json')
    if not path.exists():
        consumer.save_new(path, evidence)
    if not kept:
        return {**verdict, 'verdict': 'accept', 'findings': []}
    return {**verdict, 'verdict': 'reject', 'findings': kept}


def qualification_scope_sha256(repository, scope):
    """Hash the owner policy scope, excluding runtime-only task overlays."""
    _, scope_spec = policy.context(repository, scope)
    return digest(consumer.encode(scope_spec))


def qualification_admission_scope(run, state, value, issue_approval, repository, scope):
    """Recheck live admission; historical reads use the bound pre-integration snapshot."""
    admission = state.get('admission')
    require(isinstance(admission, dict), 'qualification_context_changed')
    if getattr(run, 'historical', False):
        # The registered root may contain the delivered creation-path files now.
        # Historical status separately revalidates the original baseline and receipt.
        scope_spec = policy.scope_policy(policy.repository_policy(repository), scope)
        admission_sha256 = admission.get('admission_sha256')
        require(isinstance(admission_sha256, str)
                and re.fullmatch(r'[a-f0-9]{64}', admission_sha256),
                'qualification_context_changed')
    else:
        scope_record, scope_spec = policy.context(repository, scope)
        admission_sha256 = digest(consumer.encode(scope_record))
    expected_admission = {
        'url': run.url, 'repository': repository, 'scope': scope,
        'baseline': value['baseline'],
        'requirements_sha256': issue_approval['requirements_sha256'],
        'admission_sha256': admission_sha256,
    }
    return expected_admission, scope_spec


def qualification_context(run, state, value, task, receipt, usage):
    """Bind trusted coordinator-observed engineering and review invocations."""
    require(isinstance(usage, dict)
            and re.fullmatch(r'[a-f0-9]{32}', usage.get('review_context_id', ''))
            and re.fullmatch(r'[a-f0-9]{64}', usage.get('prompt_sha256', ''))
            and re.fullmatch(r'[a-f0-9]{64}', usage.get('response_sha256', '')),
            'qualification_context_missing')
    require(isinstance(receipt, dict) and isinstance(receipt.get('run_id'), str)
            and receipt['run_id'] and receipt.get('candidate_sha256') == state.get('candidate_sha256'),
            'qualification_context_missing')
    review_name = state.get('review_record')
    require(isinstance(review_name, str) and re.fullmatch(r'review-[0-9]+\.json', review_name),
            'qualification_context_missing')
    review_path = run.directory / review_name
    review, review_hash = document(review_path)
    require(review.get('verdict') == state.get('review')
            and review.get('usage') == usage
            and usage.get('model_digest') == value['review'].get('digest')
            and isinstance(usage.get('observed_identity'), dict)
            and usage['observed_identity'].get('digest') == value['review'].get('digest')
            and review.get('implementation_context_id') == receipt['run_id']
            and review.get('review_profile_sha256') == digest(consumer.encode(value['review'])),
            'qualification_context_changed')
    binding = {
        'schema': 1,
        'issue_url': run.url,
        'mission_id': run.mission_id,
        'runtime': state['runtime'],
        'capability_sha256': state['capability_sha256'],
        'admission_sha256': digest(consumer.encode(state['admission'])),
        'requirements_sha256': state['admission']['requirements_sha256'],
        'scope_sha256': qualification_scope_sha256(
            state['admission']['repository'], state['admission']['scope']),
        'candidate_sha256': state['candidate_sha256'],
        'commit': state['commit'],
        'tree': state['expected_tree'],
        'verification_sha256': digest(consumer.encode(state['verification'])),
        'security_sha256': digest(consumer.encode(state['security'])),
        'provenance_run': receipt['run_id'],
        'provenance_sha256': digest(consumer.encode(lite.resume(receipt['run_id']))),
        'review_profile_sha256': digest(consumer.encode(value['review'])),
        'implementer_context': receipt['run_id'],
        'reviewer_context': usage['review_context_id'],
        'review_prompt_sha256': usage['prompt_sha256'],
        'review_response_sha256': usage['response_sha256'],
        'review_evidence_sha256': review_hash,
    }
    require(binding['implementer_context'] != binding['reviewer_context'],
            'independent_review_required')
    path = run.directory / 'qualification-context.json'
    encoded = consumer.encode(binding) + b'\n'
    if path.exists():
        _, existing_hash = document(path)
        require(existing_hash == digest(encoded) and path.read_bytes() == encoded,
                'qualification_context_changed')
    else:
        consumer.save_new(consumer.safe(path), encoded)
    return digest(encoded)


def validate_qualification_context(run, state, value, *, provenance=None):
    """Recheck the coordinator binding without trusting model-authored fields."""
    path = run.directory / 'qualification-context.json'
    require(path.is_file(), 'qualification_context_changed')
    binding, fingerprint = document(path)
    require(fingerprint == state.get('qualification_context_sha256')
            and isinstance(binding, dict)
            and binding.keys() == {
                'schema', 'issue_url', 'mission_id', 'runtime', 'capability_sha256',
                'admission_sha256', 'requirements_sha256', 'scope_sha256',
                'candidate_sha256', 'commit', 'tree', 'verification_sha256',
                'security_sha256', 'provenance_run', 'provenance_sha256',
                'review_profile_sha256', 'implementer_context', 'reviewer_context',
                'review_prompt_sha256', 'review_response_sha256', 'review_evidence_sha256'},
            'qualification_context_changed')
    require(binding['schema'] == 1 and binding['issue_url'] == run.url
            and binding['mission_id'] == run.mission_id
            and binding['runtime'] == state['runtime']
            and binding['capability_sha256'] == state['capability_sha256']
            and binding['admission_sha256'] == digest(consumer.encode(state['admission']))
            and binding['requirements_sha256'] == state['admission']['requirements_sha256']
            and binding['candidate_sha256'] == state['candidate_sha256']
            and binding['commit'] == state['commit']
            and binding['tree'] == state['expected_tree']
            and binding['verification_sha256'] == digest(consumer.encode(state['verification']))
            and binding['security_sha256'] == digest(consumer.encode(state['security']))
            and binding['provenance_run'] == state['provenance_run']
            and binding['review_profile_sha256'] == digest(consumer.encode(value['review']))
            and binding['implementer_context'] == state['provenance_run']
            and binding['reviewer_context'] != binding['implementer_context'],
            'qualification_context_changed')
    for field in ('admission_sha256', 'requirements_sha256', 'scope_sha256',
                  'candidate_sha256', 'verification_sha256', 'security_sha256',
                  'provenance_sha256', 'review_profile_sha256', 'review_prompt_sha256',
                  'review_response_sha256', 'review_evidence_sha256'):
        require(isinstance(binding[field], str) and re.fullmatch(r'[a-f0-9]{64}', binding[field]),
                'qualification_context_changed')
    identity, number = github.issue_identity(run.url)
    require(run.url == github.canonical_issue_url(identity, number), 'qualification_context_changed')
    registration = github.registration(identity)
    issue_approval = registration['issues'].get(str(number))
    require(isinstance(issue_approval, dict) and len(issue_approval.get('scopes', [])) == 1,
            'qualification_context_changed')
    repository = registration['repository']
    scope = issue_approval['scopes'][0]
    expected_admission, scope_spec = qualification_admission_scope(
        run, state, value, issue_approval, repository, scope)
    require(state['admission'] == expected_admission
            and binding['scope_sha256'] == digest(consumer.encode(scope_spec)),
            'qualification_context_changed')
    if provenance is None:
        provenance = lite.resume(state['provenance_run'])
    require(provenance.get('execution') == 'executable_pass'
            and provenance.get('candidate_sha256') == state['candidate_sha256']
            and binding['provenance_sha256'] == digest(consumer.encode(provenance)),
            'qualification_context_changed')
    review_name = state.get('review_record')
    require(isinstance(review_name, str) and re.fullmatch(r'review-[0-9]+\.json', review_name),
            'qualification_context_changed')
    review, review_hash = document(run.directory / review_name)
    usage = review.get('usage') if isinstance(review, dict) else None
    require(isinstance(usage, dict)
            and all(isinstance(usage.get(field), str)
                    and re.fullmatch(r'[a-f0-9]{64}', usage[field])
                    for field in ('prompt_sha256', 'response_sha256', 'model_digest'))
            and usage.get('model_digest') == value['review'].get('digest')
            and isinstance(usage.get('observed_identity'), dict)
            and usage['observed_identity'].get('digest') == value['review'].get('digest'),
            'qualification_context_changed')
    prompt_path = lite.STORE / '_reviews' / (binding['review_prompt_sha256'] + '.prompt.json')
    response_path = lite.STORE / '_reviews' / (binding['review_response_sha256'] + '.response.json')
    _, prompt_hash = document(prompt_path)
    _, response_hash = document(response_path)
    require(review_hash == binding['review_evidence_sha256']
            and review.get('verdict') == state.get('review')
            and isinstance(usage, dict)
            and usage.get('review_context_id') == binding['reviewer_context']
            and re.fullmatch(r'[a-f0-9]{32}', binding['reviewer_context'])
            and usage.get('prompt_sha256') == binding['review_prompt_sha256']
            and usage.get('response_sha256') == binding['review_response_sha256']
            and usage.get('model_digest') == value['review'].get('digest')
            and isinstance(usage.get('observed_identity'), dict)
            and usage['observed_identity'].get('digest') == value['review'].get('digest')
            and review.get('implementation_context_id') == binding['implementer_context']
            and review.get('review_profile_sha256') == binding['review_profile_sha256']
            and review.get('verification') == state.get('verification')
            and prompt_hash == binding['review_prompt_sha256']
            and response_hash == binding['review_response_sha256'],
            'qualification_context_changed')
    return binding


def cloud_review_request(run, task, receipt, verification, admission, capability_hash, provider='codex'):
    """Build the exact evidence package the owner authorized for cloud review."""
    patch = (lite.STORE / receipt['run_id'] / 'candidate.patch').read_bytes()
    require(digest(patch) == receipt['candidate_sha256'] == verification['candidate_sha256'],
            'review_candidate_changed')
    issue = github.fetch_issue(run.url)
    require(digest(consumer.encode(issue)) == admission['requirements_sha256'],
            'github_issue_requirements_changed')
    return {'schema': 1, 'url': run.url, 'baseline': admission['baseline'],
            'candidate_sha256': receipt['candidate_sha256'], 'capability_sha256': capability_hash,
            'requirements_sha256': admission['requirements_sha256'], 'issue': issue,
            'approved_scope': task.spec, 'candidate_patch': patch.decode('utf-8'),
            'verification': verification, 'focused_execution': {
                'run_id': receipt['run_id'], 'candidate_sha256': receipt['candidate_sha256'],
                'execution': receipt['execution']},
            # Codex requests keep their original shape; any other approved provider is bound here.
            **({} if provider == 'codex' else {'reviewer_provider': provider})}


def validate_cloud_report(report, request, request_hash):
    require(isinstance(report, dict) and set(report) == {
        'schema', 'request_sha256', 'candidate_sha256', 'capability_sha256',
        'requirements_sha256', 'verification_sha256', 'reviewer', 'usage', 'verdict', 'summary', 'findings'},
        'invalid_cloud_review')
    require(report['schema'] == 1 and report['request_sha256'] == request_hash
            and report['candidate_sha256'] == request['candidate_sha256']
            and report['capability_sha256'] == request['capability_sha256']
            and report['requirements_sha256'] == request['requirements_sha256']
            and report['verification_sha256'] == digest(encode(request['verification'])),
            'cloud_review_binding_changed')
    reviewer = report['reviewer']
    require(isinstance(reviewer, dict) and set(reviewer) == {
        'provider', 'identity', 'model_identifier', 'fresh_context'}
        and reviewer['provider'] == request.get('reviewer_provider', 'codex') and reviewer['fresh_context'] is True
        and isinstance(reviewer['identity'], str) and len(reviewer['identity']) <= 200
        and re.fullmatch(r'/[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)+', reviewer['identity'])
        and (reviewer['model_identifier'] is None or
             isinstance(reviewer['model_identifier'], str) and 0 < len(reviewer['model_identifier'].strip()) <= 200),
        'invalid_cloud_reviewer')
    require(isinstance(report['usage'], dict) and set(report['usage']) == {'input_tokens', 'output_tokens'}
            and all(value is None or type(value) is int and value >= 0 for value in report['usage'].values()),
            'invalid_cloud_review_usage')
    require(isinstance(report['summary'], str) and 0 < len(report['summary'].strip()) <= 10000
            and report['verdict'] in ('accept', 'reject') and isinstance(report['findings'], list)
            and len(report['findings']) <= 20
            and all(isinstance(f, dict) and set(f) == {'id', 'detail'}
                    and isinstance(f['id'], str) and re.fullmatch(r'[a-z0-9-]{1,60}', f['id'])
                    and isinstance(f['detail'], str) and 0 < len(f['detail'].strip()) <= 3000
                    for f in report['findings'])
            and len({f['id'] for f in report['findings']}) == len(report['findings'])
            and ((report['verdict'] == 'accept') == (not report['findings'])), 'invalid_cloud_review')
    return report


def external_review_expectations(issue_url, state, task):
    """Derive review bindings only from the current validated mission evidence."""
    _, issue_number = github.issue_identity(issue_url)
    admission = state['admission']
    return {
        'issue_url': issue_url,
        'issue_number': issue_number,
        'requirements_sha256': admission['requirements_sha256'],
        'admission_sha256': admission['admission_sha256'],
        'scope_sha256': digest(encode(task.spec)),
        'candidate_sha256': state['candidate_sha256'],
        'verification_sha256': digest(encode(state['verification'])),
        'reviewer_contract_sha256': digest(EXTERNAL_REVIEW_CONTRACT),
    }


def parse_external_review_report(raw):
    try:
        return lite.strict_json(raw)
    except (ValueError, UnicodeError):
        if raw.lstrip().startswith((b'{', b'[')):
            raise ValueError('external_review_invalid') from None
        raise ValueError('legacy_review_evidence_read_only') from None


def validate_external_review_report(report, expected, allowed_paths):
    """Validate a structured external review against trusted, current mission evidence."""
    fields = {'schema_version', 'issue_url', 'issue_number', 'requirements_sha256',
              'admission_sha256', 'scope_sha256', 'candidate_sha256', 'verification_sha256',
              'reviewer_contract_sha256', 'reviewer_claim', 'verdict', 'findings'}
    require(type(report) is dict and report.keys() == fields, 'external_review_invalid')
    require(type(report['schema_version']) is int and report['schema_version'] == 1,
            'external_review_invalid')
    for name in ('issue_url', 'issue_number', 'requirements_sha256', 'admission_sha256',
                 'scope_sha256', 'candidate_sha256', 'verification_sha256',
                 'reviewer_contract_sha256'):
        require(report[name] == expected[name], 'external_review_binding_changed')
    require(type(report['issue_number']) is int and report['issue_number'] > 0,
            'external_review_invalid')
    for name in ('requirements_sha256', 'admission_sha256', 'scope_sha256', 'candidate_sha256',
                 'verification_sha256', 'reviewer_contract_sha256'):
        require(isinstance(report[name], str) and re.fullmatch(r'[a-f0-9]{64}', report[name]),
                'external_review_invalid')
    reviewer = report['reviewer_claim']
    require(type(reviewer) is dict and reviewer.keys() == {
                'provider', 'identity', 'model_identifier', 'fresh_context'}
            and reviewer['provider'] in CLOUD_REVIEWERS
            and isinstance(reviewer['identity'], str) and len(reviewer['identity']) <= 200
            and re.fullmatch(r'/[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)+', reviewer['identity'])
            and (reviewer['model_identifier'] is None or
                 isinstance(reviewer['model_identifier'], str)
                 and 0 < len(reviewer['model_identifier'].strip()) <= 200)
            and reviewer['fresh_context'] is True, 'external_review_invalid')
    require(type(report['verdict']) is str and report['verdict'] in ('accept', 'reject'),
            'external_review_invalid')
    findings = report['findings']
    require(type(findings) is list and len(findings) <= 20, 'external_review_invalid')
    permitted = set(allowed_paths)
    ids = set()
    for finding in findings:
        require(type(finding) is dict and finding.keys() == {'id', 'paths', 'detail'}
                and isinstance(finding['id'], str) and re.fullmatch(r'[a-z0-9-]{1,60}', finding['id'])
                and finding['id'] not in ids, 'external_review_invalid')
        ids.add(finding['id'])
        paths = finding['paths']
        require(type(paths) is list and paths and all(isinstance(path, str) and path in permitted
                for path in paths) and len(paths) == len(set(paths)), 'external_review_invalid')
        require(isinstance(finding['detail'], str)
                and 0 < len(finding['detail'].strip()) <= 3000, 'external_review_invalid')
    require((report['verdict'] == 'accept') == (not findings), 'external_review_invalid')
    return report


def check_cloud_review(run, state):
    request, request_hash = document(run.directory / 'cloud-review-request.json')
    report, report_hash = document(run.directory / 'cloud-review-response.json')
    require(request_hash == state['cloud_request_sha256']
            and report_hash == state['review_evidence_sha256']
            and request['candidate_sha256'] == state['candidate_sha256']
            and request['capability_sha256'] == state['capability_sha256']
            and request['requirements_sha256'] == state['admission']['requirements_sha256']
            and request['verification'] == state['verification'], 'cloud_review_binding_changed')
    validate_cloud_report(report, request, request_hash)
    require(report['verdict'] == 'accept' and state.get('cloud_review_calls') == 1
            and state.get('cloud_review_usage') == report['usage'] and state['review'] == {
        'candidate_sha256': report['candidate_sha256'], 'verdict': 'accept',
        'origin': 'cloud', 'reviewer': report['reviewer']}, 'cloud_review_binding_changed')


def check_delivery_review(run, state):
    """Validate local review or a separately approved external continuation."""
    require(state['review']['candidate_sha256'] == state['candidate_sha256']
            and state['review']['verdict'] == 'accept', 'delivery_review_changed')
    if state.get('cloud_request_sha256'):
        approved, fingerprint = run.status_capability(state)
        require(fingerprint == state['capability_sha256'] and approved['review'].get('kind') == 'cloud',
                'cloud_review_not_approved')
        check_cloud_review(run, state)
        return
    if state.get('external_continuation'):
        proposal, proposal_hash = document(run.directory / 'proposal.json')
        approval, _ = document(run.directory / 'approval.json')
        require(proposal_hash == state['external_continuation']
                and approval.get('proposal_sha256') == proposal_hash
                and approval.get('candidate_sha256') == state['candidate_sha256']
                and proposal['candidate_sha256'] == state['candidate_sha256']
                and proposal['original_capability_sha256'] == state['capability_sha256']
                and proposal['admission'] == state['admission']
                and proposal['verification'] == state['verification']
                and state['review'] == {'candidate_sha256': proposal['candidate_sha256'], 'verdict': 'accept',
                    'origin': 'owner-approved external review report',
                    'reviewer_claim': proposal['review']['reviewer_claim'],
                    'reviewer_identity_authenticated': False,
                    'review_schema_version': proposal['review']['schema_version'],
                    'reviewer_contract_sha256': proposal['review']['reviewer_contract_sha256']},
                'external_approval_changed')
        identity, source = Store(run.home).load('candidate', proposal['delivery_runtime']['commit'],
                                                proposal['delivery_runtime'])
        require(run.historical or Path(__file__).resolve() == (source / 'scripts/windknot_verification.py').resolve(),
                'external_runtime_changed')
        report = Path(proposal['review']['path'])
        require(report.is_absolute() and not any(link(p) for p in (report, *report.parents))
                and report.is_file() and digest(report.read_bytes()) == proposal['review']['sha256'],
                'external_review_changed')
        original = IssueRun(run.home, run.url, run.runtime)
        _, original_hash = document(original.directory / 'state.json')
        _, review_hash = document(original.directory / proposal['original_review_record'])
        require(original_hash == proposal['original_state_sha256']
                and review_hash == proposal['original_review_sha256'], 'original_review_changed')
        return
    require(re.fullmatch(r'review-[01]\.json', state.get('review_record', '')),
            'delivery_evidence_changed')
    review, review_hash = document(run.directory / state['review_record'])
    require(review_hash == state.get('review_evidence_sha256')
            and review.get('verdict') == state['review']
            and review.get('verification') == state['verification'], 'delivery_evidence_changed')
    response = (lite.STORE / '_reviews' /
                (review['usage']['response_sha256'] + '.response.json')).read_bytes()
    require(digest(response) == review['usage']['response_sha256']
            and lite.strict_json(response) == state['review'], 'delivery_review_response_changed')


def commit_prepared(run, value, state):
    path = consumer.safe(Path(state['worktree']))
    expected_path = run.home / 'worktrees' / ('issue-' + run.key[:24])
    require(path == expected_path and state['branch'] == 'windknot/issue-' + run.key[:24]
            and git(path, 'branch', '--show-current').decode().strip() == state['branch'],
            'commit_worktree_identity_changed')
    check_delivery_review(run, state)
    receipt = lite.resume(state['provenance_run'])
    require(receipt['candidate_sha256'] == state['candidate_sha256']
            and receipt['execution'] == 'executable_pass', 'commit_evidence_changed')
    head = git(path, 'rev-parse', 'HEAD').decode().strip()
    if head == state['admission']['baseline']:
        require(not git(path, 'diff', '--name-only')
                and not git(path, 'ls-files', '--others', '--exclude-standard')
                and set(git(path, 'diff', '--cached', '--name-only').decode().splitlines())
                == set(state['verified_inventory'])
                and git(path, 'write-tree').decode().strip() == state['expected_tree'],
                'commit_index_changed')
        for name, expected in state['verified_inventory'].items():
            require(digest(git(path, 'show', ':' + name)) == expected, 'commit_index_changed')
        author = value['author']
        git(path, '-c', 'core.hooksPath=NUL', '-c', 'commit.gpgSign=false',
            '-c', 'user.name=' + author['name'], '-c', 'user.email=' + author['email'],
            'commit', '-m', 'Resolve approved issue ' + state['admission']['url'])
        head = git(path, 'rev-parse', 'HEAD').decode().strip()
    require(git(path, 'rev-parse', 'HEAD^').decode().strip() == state['admission']['baseline']
            and git(path, 'rev-parse', 'HEAD^{tree}').decode().strip() == state['expected_tree']
            and not git(path, 'status', '--porcelain=v1', '-z'), 'unverified_delivery_commit')
    return head


def materialize_and_commit(task, receipt, files, run, value, state):
    from lite_profiles import scoped_path
    import subprocess
    require(git(task.root, 'rev-parse', 'HEAD').decode().strip() == state['admission']['baseline'],
            'consumer_baseline_changed')
    path = consumer.safe(run.home / 'worktrees' / ('issue-' + run.key[:24]))
    branch = 'windknot/issue-' + run.key[:24]
    require(not path.exists()
            and not git(task.root, 'branch', '--list', branch).strip(),
            'issue_worktree_collision')
    path.parent.mkdir(parents=True, exist_ok=True)
    for name in files:
        require(git(task.root, 'check-attr', 'filter', '--', name).decode().strip()
                == name + ': filter: unspecified', 'unapproved_git_filter')
    git(task.root, '-c', 'core.hooksPath=NUL', 'worktree', 'add', '-b', branch,
        str(path), state['admission']['baseline'])
    require(git(path, 'rev-parse', 'HEAD').decode().strip() == state['admission']['baseline'],
            'issue_worktree_baseline_changed')
    changed = (task.spec['source'], task.spec['test'])
    for name in changed:
        candidate = scoped_path(path, name, test=name == task.spec['test'],
                                absent=name == task.spec['test'])
        candidate.parent.mkdir(parents=True, exist_ok=True)
        candidate.write_bytes(files[name])
    require(set(git(path, 'diff', '--name-only').decode().splitlines())
            | set(git(path, 'ls-files', '--others', '--exclude-standard').decode().splitlines())
            == set(changed), 'unexpected_candidate_path')
    for name in changed:
        require(git(path, 'check-attr', 'filter', '--', name).decode().strip()
                == name + ': filter: unspecified', 'unapproved_git_filter')
    scan_config = consumer.safe(run.directory / 'gitleaks.toml')
    scan_config.write_text('[extend]\nuseDefault = true\n', encoding='ascii')
    ignore = consumer.safe(run.directory / 'empty-gitleaksignore')
    ignore.write_bytes(b'')
    scan_flags = ['--redact=100', '--no-banner', '--config', str(scan_config),
                  '--gitleaks-ignore-path', str(ignore), '--ignore-gitleaks-allow']
    import os
    environment = {key: item for key, item in os.environ.items()
                   if not key.upper().startswith(('GITLEAKS_', 'GIT_'))}
    environment.update(GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0')
    history = subprocess.run([value['tools']['gitleaks']['path'], 'git', *scan_flags,
                              '--log-opts=' + state['admission']['baseline'], str(task.root)],
                             capture_output=True, timeout=30, env=environment)
    require(history.returncode == 0, 'baseline_history_security_scan_failed')
    diff = git(path, 'diff', '--binary') + files[task.spec['test']]
    scan = subprocess.run([value['tools']['gitleaks']['path'], 'stdin', *scan_flags],
                          input=diff, capture_output=True, timeout=30, env=environment)
    require(scan.returncode == 0, 'candidate_security_scan_failed')
    git(path, '-c', 'core.hooksPath=NUL', 'add', '--', *changed)
    require(set(git(path, 'diff', '--cached', '--name-only').decode().splitlines()) == set(changed),
            'unexpected_staged_path')
    for name in changed:
        require(git(path, 'show', ':' + name) == files[name], 'staged_bytes_changed')
    tree = git(path, 'write-tree').decode().strip()
    state.update(status='commit_prepared', expected_tree=tree, worktree=str(path), branch=branch,
                 verified_inventory={name: digest(files[name]) for name in changed},
                 security={'diff_sha256': digest(diff), 'rules_sha256': digest(scan_config.read_bytes()),
                           'scan': 'pass', 'history_scan': 'pass',
                           'stdout_sha256': digest(scan.stdout), 'stderr_sha256': digest(scan.stderr)})
    atomic_json(run.directory / 'state.json', state)
    return commit_prepared(run, value, state)


def delivery_report(run, state):
    atomic_json(run.directory / 'report.json', state)
    (run.directory / 'pr-description.txt').write_text(
        'Addresses the approved scope from ' + run.url + '\n'
        'Candidate ' + state['candidate_sha256'] + '\n'
        'Local commit ' + state['commit'] + '\n' +
        ('Focused, standalone, review and security checks passed; full integration pending.\n'
         if state['status'] == 'SCOPED_VERIFIED' else
         'Focused, standalone, repository, review and security checks passed.\n'),
        encoding='utf-8')


def revalidate_scoped_candidate(run, value, state):
    """Reconstruct the exact candidate and validate retained deterministic results."""
    require(admitted(run.url, value) == state['admission'], 'original_admission_changed')
    _, task = github.resolve(run.url)
    require(isinstance(task, consumer.ConsumerTask), 'issue_not_admitted')
    task.selector['comparison'] = 'type_sensitive'
    phase, receipt = task.current()
    require(phase is not None and receipt['run_id'] == state['provenance_run']
            and receipt['candidate_sha256'] == state['candidate_sha256']
            and receipt['execution'] == 'executable_pass', 'original_candidate_changed')
    task.verify_acceptance(phase, receipt)
    verification = state['verification']
    scoped = value['verification']['kind'] == 'python314-unittest-scoped'
    expected_checks = ['standalone-red', 'standalone-green'] + ([] if scoped else ['repository'])
    require(verification['candidate_sha256'] == receipt['candidate_sha256']
            and verification.get('qualification') == ('scoped' if scoped else 'repository')
            and verification['configuration_sha256'] == digest(consumer.encode(value['verification']))
            and [x['check'] for x in verification['checks']] == expected_checks,
            'original_verification_changed')
    for observation in verification['checks']:
        count = value['verification']['expected_tests'] if observation['check'] == 'repository' else 1
        require(observation['exit_code'] == 0 and observation['tests'] == count,
                'original_verification_changed')
        for stream in ('stdout', 'stderr'):
            fingerprint = observation[stream + '_sha256']
            require(re.fullmatch(r'[a-f0-9]{64}', fingerprint), 'original_verification_changed')
            path = task.directory / ('ordinary-' + observation['check'] + '.' + fingerprint + '.' + stream + '.txt')
            data = path.read_bytes()
            require(digest(data) == fingerprint, 'original_verification_changed')
            if stream == 'stdout':
                require(re.search(rb'^verified_tests=' + str(count).encode() + rb'\r?$', data, re.M),
                        'original_verification_changed')
    files = repository_files(task.root, state['admission']['baseline'])
    for name, expected in receipt['candidate_inventory'].items():
        if expected is not None:
            content = (lite.STORE / receipt['run_id'] / 'scratch' / name).read_bytes()
            require(digest(content) == expected, 'original_candidate_changed')
            files[name] = content
    require(digest(consumer.encode({p: digest(b) for p, b in files.items()}))
            == verification['snapshot_sha256'], 'original_candidate_changed')
    return task, receipt, files


def finish_cloud_delivery(run, value, state):
    """Resume accepted cloud review without another model dispatch."""
    require(value['review'].get('kind') == 'cloud' and state['status'] == 'cloud_review_accepted',
            'cloud_review_not_accepted')
    check_delivery_review(run, state)
    task, receipt, files = revalidate_scoped_candidate(run, value, state)
    request = cloud_review_request(run, task, receipt, state['verification'],
                                   state['admission'], state['capability_sha256'], value['review']['provider'])
    current, fingerprint = document(run.directory / 'cloud-review-request.json')
    require(fingerprint == state['cloud_request_sha256'] and current == request,
            'cloud_review_binding_changed')
    preflight(value)
    commit = materialize_and_commit(task, receipt, files, run, value, state)
    status = ('SCOPED_VERIFIED' if value['verification']['kind'] == 'python314-unittest-scoped'
              else 'READY_FOR_INTEGRATION')
    state.update(status=status, stage='delivered', commit=commit)
    atomic_json(run.directory / 'state.json', state)
    delivery_report(run, state)
    return state


def submit_cloud_review(run, report_path):
    """Admit a fresh-context review under the existing owner-approved capability."""
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy'), \
            lock(run.directory / 'state.lock', 'issue_busy'):
        value, fingerprint = capability(run.home, run.runtime)
        run.require_active(value)
        check_profile(value)
        require(value['review'].get('kind') == 'cloud', 'cloud_review_not_approved')
        with configuration(run.home, value):
            state = run.status()
            require(state['status'] == 'AWAITING_CLOUD_REVIEW'
                    and state['capability_sha256'] == fingerprint, 'cloud_review_not_pending')
            task, receipt, _ = revalidate_scoped_candidate(run, value, state)
            expected = cloud_review_request(run, task, receipt, state['verification'], state['admission'], fingerprint,
                                            value['review']['provider'])
            request, request_hash = document(run.directory / 'cloud-review-request.json')
            require(request_hash == state['cloud_request_sha256'] and request == expected,
                    'cloud_review_binding_changed')
            report, report_hash = document(report_path)
            validate_cloud_report(report, request, request_hash)
            response_path = run.directory / 'cloud-review-response.json'
            raw = report_path.read_bytes()
            require(digest(raw) == report_hash, 'cloud_review_binding_changed')
            if response_path.exists():
                require(response_path.read_bytes() == raw, 'cloud_review_already_recorded')
            else:
                consumer.save_new(response_path, raw)
            state.update(review_evidence_sha256=report_hash, review_record='cloud-review-response.json',
                         cloud_review_calls=1, cloud_review_usage=report['usage'],
                         cloud_review_received_at_utc=datetime.now(timezone.utc).isoformat(),
                         review={'candidate_sha256': report['candidate_sha256'], 'verdict': report['verdict'],
                                 'origin': 'cloud', 'reviewer': report['reviewer']})
            if report['verdict'] == 'reject':
                state.update(status='BLOCKED', stage='review', reason='cloud_review_rejected')
                atomic_json(run.directory / 'state.json', state)
                return state
            state.update(status='cloud_review_accepted', stage='review')
            atomic_json(run.directory / 'state.json', state)
            return finish_cloud_delivery(run, value, state)


def external_proposal(run, delivery_commit, report_path):
    """Prepare a non-authorizing continuation from retained evidence only."""
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy'):
        return _external_proposal_locked(run, delivery_commit, report_path)


def _external_proposal_locked(run, delivery_commit, report_path):
    require(run.mission_id is None, 'external_continuation_legacy_only')
    identity, source = Store(run.home).load('candidate', delivery_commit)
    require(Path(__file__).resolve() == (source / 'scripts/windknot_verification.py').resolve(),
            'external_runtime_changed')
    value, capability_hash = capability(run.home, run.runtime)
    run.require_active(value)
    check_profile(value)
    state, state_hash = document(run.directory / 'state.json')
    require(state.get('status') == 'BLOCKED' and state.get('reason') == 'review_adjudication_required'
            and state.get('runtime') == run.runtime and state.get('url') == run.url
            and state.get('capability_sha256') == capability_hash, 'external_original_state_invalid')
    local_review, local_review_hash = document(run.directory / state['review_record'])
    require(local_review_hash == state['review_evidence_sha256']
            and local_review['verdict'] == state['review'] and state['review']['verdict'] == 'reject'
            and state['review']['candidate_sha256'] == state['candidate_sha256']
            and local_review['verification'] == state['verification'], 'original_review_changed')
    require(report_path.is_absolute() and not any(link(p) for p in (report_path, *report_path.parents))
            and report_path.is_file() and report_path.stat().st_size <= 65536, 'external_review_invalid')
    report = report_path.read_bytes()
    review_report = parse_external_review_report(report)
    with configuration(run.home, value):
        require(admitted(run.url, value) == state['admission'], 'original_admission_changed')
        _, task = github.resolve(run.url)
        require(isinstance(task, consumer.ConsumerTask), 'issue_not_admitted')
        task.selector['comparison'] = 'type_sensitive'
        phase, receipt = task.current()
        require(phase is not None and receipt['run_id'] == state['provenance_run']
                and receipt['candidate_sha256'] == state['candidate_sha256']
                and receipt['execution'] == 'executable_pass', 'original_candidate_changed')
        task.verify_acceptance(phase, receipt)
        original_response = (lite.STORE / '_reviews' /
                             (local_review['usage']['response_sha256'] + '.response.json')).read_bytes()
        original_prompt = (lite.STORE / '_reviews' /
                           (local_review['usage']['prompt_sha256'] + '.prompt.json')).read_bytes()
        require(digest(original_response) == local_review['usage']['response_sha256']
                and lite.strict_json(original_response) == state['review']
                and digest(original_prompt) == local_review['usage']['prompt_sha256'], 'original_review_changed')
        verification = state['verification']
        require(verification['candidate_sha256'] == receipt['candidate_sha256']
                and verification.get('qualification') == 'scoped'
                and verification['configuration_sha256'] == digest(consumer.encode(value['verification']))
                and [x['check'] for x in verification['checks']] == ['standalone-red', 'standalone-green'],
                'original_verification_changed')
        for observation in verification['checks']:
            require(observation['exit_code'] == 0 and observation['tests'] == 1,
                    'original_verification_changed')
            for stream in ('stdout', 'stderr'):
                fingerprint = observation[stream + '_sha256']
                require(re.fullmatch(r'[a-f0-9]{64}', fingerprint), 'original_verification_changed')
                path = task.directory / ('ordinary-' + observation['check'] + '.' + fingerprint + '.' + stream + '.txt')
                data = path.read_bytes()
                require(digest(data) == fingerprint, 'original_verification_changed')
                if stream == 'stdout':
                    require(re.search(rb'^verified_tests=1\r?$', data, re.M), 'original_verification_changed')
        files = repository_files(task.root, state['admission']['baseline'])
        for name, expected in receipt['candidate_inventory'].items():
            if expected is not None:
                content = (lite.STORE / receipt['run_id'] / 'scratch' / name).read_bytes()
                require(digest(content) == expected, 'original_candidate_changed')
                files[name] = content
        require(digest(consumer.encode({p: digest(b) for p, b in files.items()}))
                == verification['snapshot_sha256'], 'original_candidate_changed')
        expected_review = external_review_expectations(run.url, state, task)
        allowed_paths = [task.spec['source'], task.spec['test'], *task.spec['context']]
        review_report = validate_external_review_report(review_report, expected_review, allowed_paths)
        require(review_report['verdict'] == 'accept', 'external_review_rejected')
    return {'version': 1, 'url': run.url, 'original_runtime': run.runtime,
            'delivery_runtime': identity, 'original_capability_sha256': capability_hash,
            'original_state_sha256': state_hash, 'original_review_record': state['review_record'],
            'original_review_sha256': local_review_hash, 'admission': state['admission'],
            'approved_scope': task.spec,
            'candidate_sha256': state['candidate_sha256'], 'provenance_run': state['provenance_run'],
            'verification': state['verification'],
            'review': {'schema_version': 1, 'path': str(report_path), 'sha256': digest(report),
                       'verdict': review_report['verdict'], 'reviewer_claim': review_report['reviewer_claim'],
                       'reviewer_identity_authenticated': False,
                       'reviewer_contract_sha256': review_report['reviewer_contract_sha256'],
                       'findings': review_report['findings'], 'report': review_report},
            'integration_profile': value['verification'],
            'authority': 'trusted local operator; host Docker daemon accessible during integration'}


def external_run(run, proposal_hash):
    require(re.fullmatch(r'[a-f0-9]{64}', proposal_hash), 'external_proposal_invalid')
    run.directory = consumer.safe(run.directory / 'continuations' / proposal_hash)
    run.continuation = proposal_hash
    return run


def retained_external_review(review):
    require(isinstance(review, dict) and review.get('schema_version') == 1
            and isinstance(review.get('path'), str)
            and re.fullmatch(r'[a-f0-9]{64}', review.get('sha256', '')),
            'legacy_review_evidence_read_only')
    path = Path(review['path'])
    require(path.is_absolute() and not any(link(part) for part in (path, *path.parents))
            and path.is_file() and path.stat().st_size <= 65536, 'external_review_invalid')
    raw = path.read_bytes()
    require(digest(raw) == review['sha256'], 'external_proposal_changed')
    return raw


def external_approve(run, proposal, confirm):
    require(isinstance(proposal, dict) and isinstance(proposal.get('review'), dict)
            and proposal['review'].get('schema_version') == 1, 'legacy_review_evidence_read_only')
    raw = encode(proposal) + b'\n'
    fingerprint = digest(raw)
    print(json.dumps({'status': 'proposal_only', 'proposal_sha256': fingerprint,
                      'proposal': proposal}, indent=2), flush=True)
    require(confirm(fingerprint), 'owner_approval_denied')
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy'):
        return _external_approve_locked(run, proposal, fingerprint)


def _external_approve_locked(run, proposal, fingerprint):
    retained_external_review(proposal['review'])
    fresh = _external_proposal_locked(run, proposal['delivery_runtime']['commit'], Path(proposal['review']['path']))
    require(fresh == proposal, 'external_proposal_changed')
    external_run(run, fingerprint)
    run.directory.mkdir(parents=True, exist_ok=False)
    atomic_json(run.directory / 'proposal.json', proposal)
    import pwd
    require(os.getuid() == os.geteuid(), 'operator_identity_mismatch')
    atomic_json(run.directory / 'approval.json', {'proposal_sha256': fingerprint,
                'candidate_sha256': proposal['candidate_sha256'],
                'operator': {'uid': os.getuid(), 'name': pwd.getpwuid(os.getuid()).pw_name},
                'time': datetime.now(timezone.utc).isoformat()})
    return fingerprint


def external_resume(run, fingerprint):
    require(run.mission_id is None, 'external_continuation_legacy_only')
    original = IssueRun(run.home, run.url, run.runtime)
    external_run(run, fingerprint)
    proposal, actual = document(run.directory / 'proposal.json')
    require(actual == fingerprint, 'external_proposal_changed')
    if not isinstance(proposal.get('review'), dict) or proposal['review'].get('schema_version') != 1:
        return {'status': 'BLOCKED', 'reason': 'legacy_review_evidence_read_only',
                'proposal_sha256': actual}
    retained_external_review(proposal['review'])
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy'), \
            lock(run.directory / 'state.lock', 'issue_busy'):
        value, capability_hash = capability(run.home, run.runtime)
        original.require_active(value)
        with configuration(run.home, value):
            state = run.status()
            if state['status'] == 'commit_prepared':
                head = commit_prepared(run, value, state)
                state.update(status='SCOPED_VERIFIED', stage='delivered', commit=head)
                atomic_json(run.directory / 'state.json', state)
                delivery_report(run, state)
                return state
            if state['status'] != 'pending':
                return state
            fresh = _external_proposal_locked(original, proposal['delivery_runtime']['commit'],
                                      Path(proposal['review']['path']))
            require(fresh == proposal, 'external_proposal_changed')
            state = {'url': run.url, 'runtime': run.runtime, 'admission': proposal['admission'],
                     'capability_sha256': capability_hash, 'candidate_sha256': proposal['candidate_sha256'],
                     'verification': proposal['verification'], 'provenance_run': proposal['provenance_run'],
                     'external_continuation': fingerprint,
                     'review': {'candidate_sha256': proposal['candidate_sha256'], 'verdict': 'accept',
                                'origin': 'owner-approved external review report',
                                'reviewer_claim': proposal['review']['reviewer_claim'],
                                'reviewer_identity_authenticated': False,
                                'review_schema_version': proposal['review']['schema_version'],
                                'reviewer_contract_sha256': proposal['review']['reviewer_contract_sha256']}}
            check_delivery_review(run, state)
            preflight(value)
            _, task = github.resolve(run.url)
            phase, receipt = task.current()
            require(receipt['candidate_sha256'] == state['candidate_sha256'], 'original_candidate_changed')
            files = repository_files(task.root, state['admission']['baseline'])
            for name, expected in receipt['candidate_inventory'].items():
                if expected is not None:
                    data = (lite.STORE / receipt['run_id'] / 'scratch' / name).read_bytes()
                    require(digest(data) == expected, 'original_candidate_changed')
                    files[name] = data
            commit = materialize_and_commit(task, receipt, files, run, value, state)
            state.update(status='SCOPED_VERIFIED', stage='delivered', commit=commit)
            atomic_json(run.directory / 'state.json', state)
            delivery_report(run, state)
            return state


TRUSTED_INTEGRATION_DRIVER = r'''import json,os,pathlib,sys,unittest
assert sys.version_info[:2] == (3, 14)
root = pathlib.Path.cwd().resolve()
sys.path.insert(0, str(root))
config = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
import_root = (root / config['import_root']).resolve()
assert import_root.is_relative_to(root)
sys.path.insert(0, str(import_root))
suite = unittest.defaultTestLoader.discover(str(root / 'tests'))
def flatten(node):
    for item in node:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item
tests = list(flatten(suite))
ids = [test.id() for test in tests]
assert len(ids) == len(set(ids)) and sorted(ids) == config['test_ids'], 'test inventory mismatch'
result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(tests))
skipped = {test.id(): reason for test, reason in result.skipped}
assert len(skipped) == len(result.skipped), 'duplicate skipped tests'
assert result.testsRun == len(ids) and result.wasSuccessful() and not result.expectedFailures, 'suite failed'
assert skipped == config['allowed_skips'], 'unexpected or missing skips'
print('windknot_integration_tests=' + str(result.testsRun), flush=True)
print('windknot_integration_skips=' + str(len(skipped)), flush=True)
'''


def integration_environment(value, inherited):
    """Make the approved tools available by name to trusted integration tests."""
    environment = inherited.copy()
    directories = []
    approved = {}
    for name in ('docker', 'gitleaks'):
        tool = value['tools'][name]
        path = Path(tool['path'])
        require(path.is_absolute() and not any(link(p) for p in (path, *path.parents))
                and path.is_file() and digest(path.read_bytes()) == tool['sha256'],
                'trusted_tool_missing_or_changed')
        approved[name] = path.resolve()
        directory = str(path.parent)
        if directory not in directories:
            directories.append(directory)
    environment['PATH'] = os.pathsep.join([*directories, inherited.get('PATH', '')])
    for name, expected in approved.items():
        selected = shutil.which(name, path=environment['PATH'])
        require(selected is not None and Path(selected).resolve() == expected,
                'trusted_tool_resolution_changed')
    return environment


def trusted_integration(run, *, automatic=False):
    """Run candidate tests with operator authority; this is not a sandbox."""
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy') as consumer_lock, \
            lock(run.directory / 'state.lock', 'issue_busy'):
        value, fingerprint = capability(run.home, run.runtime)
        run.require_active(value)
        state = run.status()
        require(state['status'] == 'SCOPED_VERIFIED', 'scoped_candidate_required')
        profile = check_profile(value)
        require(profile['kind'] == 'python314-unittest-scoped', 'scoped_profile_required')
        require(sys.version_info[:2] == (3, 14), 'trusted_python314_required')
        source = Path(state['worktree'])
        attempts = consumer.safe(run.directory / 'integration-attempts')
        attempts.mkdir(parents=True, exist_ok=True)
        completed = []
        previous_attempts = False
        for previous in attempts.iterdir():
            if previous.name.startswith('.reserve-') and previous.is_dir() and not link(previous):
                continue
            previous_attempts = True
            require(previous.is_dir() and re.fullmatch(r'[a-f0-9]{32}', previous.name)
                    and (previous / 'started.json').is_file()
                    and ((previous / 'finished.json').is_file() or (previous / 'reconciled.json').is_file()),
                    'integration_interrupted_requires_resolution')
            started, started_hash = document(previous / 'started.json')
            require(started.get('attempt') == previous.name and started.get('candidate_sha256') == state['candidate_sha256']
                    and started.get('commit') == state['commit'] and started.get('capability_sha256') == fingerprint,
                    'integration_attempt_changed')
            if (previous / 'reconciled.json').exists():
                reconciled, _ = document(previous / 'reconciled.json')
                outputs = {name: digest((previous / name).read_bytes()) if (previous / name).exists() else None
                           for name in ('integration.stdout', 'integration.stderr', 'finished.json', 'integration.json')}
                if set(reconciled.get('outputs', {})) == {'integration.stdout', 'integration.stderr'}:
                    outputs = {key: outputs[key] for key in reconciled['outputs']}
                require(reconciled == {'schema': 1, 'attempt': previous.name, 'started_sha256': started_hash,
                        'capability_sha256': fingerprint, 'state_sha256': state_fingerprint(run),
                        'outputs': outputs, 'resolution': 'owner_authorized_retry'}, 'integration_attempt_changed')
            else:
                try:
                    finished, _ = document(previous / 'finished.json')
                    require(isinstance(finished, dict)
                            and set(started) == {'schema', 'attempt', 'candidate_sha256', 'commit',
                                'capability_sha256', 'tree', 'state_sha256', 'time'}
                            and type(started['schema']) is int and started['schema'] == 1
                            and isinstance(started['time'], str) and bool(started['time'])
                            and started['tree'] == state['expected_tree']
                            and started['state_sha256'] == state_fingerprint(run)
                            and type(finished.get('exit_code')) is int
                            and finished.get('started_sha256') == started_hash,
                            'integration_completion_invalid')
                    stdout, stderr = previous / 'integration.stdout', previous / 'integration.stderr'
                    require(not link(stdout) and not link(stderr)
                            and digest(stdout.read_bytes()) == finished.get('stdout_sha256')
                            and digest(stderr.read_bytes()) == finished.get('stderr_sha256'),
                            'integration_completion_invalid')
                    if finished.get('status') == 'failed':
                        require(set(finished) == {'status', 'exit_code', 'started_sha256',
                                    'stdout_sha256', 'stderr_sha256'}
                                and finished['exit_code'] != 0
                                and {p.name for p in previous.iterdir()} == {
                                    'started.json', 'finished.json', 'integration.stdout', 'integration.stderr'},
                                'integration_completion_invalid')
                    else:
                        require(finished.get('status') == 'pass' and finished['exit_code'] == 0
                                and set(finished) == {'status', 'exit_code', 'started_sha256',
                                    'integration_sha256', 'stdout_sha256', 'stderr_sha256'}
                                and {p.name for p in previous.iterdir()} == {
                                    'started.json', 'finished.json', 'integration.stdout', 'integration.stderr',
                                    'integration.json'},
                                'integration_completion_invalid')
                except (ValueError, OSError, KeyError, TypeError):
                    raise ValueError('integration_completion_invalid') from None
                if finished['status'] == 'pass':
                    completed.append((previous, started, finished))
        if completed:
            require(len(completed) == 1, 'integration_interrupted_requires_resolution')
            previous, started, finished = completed[0]
            try:
                evidence, evidence_hash = document(previous / 'integration.json')
                require(started.get('state_sha256') == state_fingerprint(run)
                        and started.get('tree') == state['expected_tree']
                        and finished == {'status': 'pass', 'exit_code': 0,
                                         'started_sha256': document(previous / 'started.json')[1],
                                         'integration_sha256': evidence_hash,
                                         'stdout_sha256': evidence['stdout_sha256'],
                                         'stderr_sha256': evidence['stderr_sha256']}
                        and evidence == {'status': 'pass', 'commit': state['commit'],
                            'tree': state['expected_tree'], 'capability_sha256': fingerprint,
                            'configuration_sha256': digest(consumer.encode(profile)),
                            'driver_sha256': digest(TRUSTED_INTEGRATION_DRIVER.encode()),
                            'python': sys.version, 'tests': len(profile['test_ids']),
                            'allowed_skips': profile['allowed_skips'],
                            'authority': 'trusted local operator; host Docker daemon accessible',
                            'stdout_sha256': finished['stdout_sha256'],
                            'stderr_sha256': finished['stderr_sha256']},
                        'integration_interrupted_requires_resolution')
                history_hash = digest(encode(integration_history(run)))
            except (ValueError, OSError, KeyError, TypeError):
                raise ValueError('integration_interrupted_requires_resolution') from None
            state.update(status='READY_FOR_INTEGRATION', stage='integration_qualified',
                         integration_attempt=previous.name, integration_history_sha256=history_hash,
                         integration_sha256=evidence_hash)
            atomic_json(run.directory / 'state.json', state)
            delivery_report(run, state)
            return state
        require(not automatic or not previous_attempts, 'integration_requires_explicit_recovery')
        attempt_id = uuid4().hex
        attempt = attempts / attempt_id
        with TemporaryDirectory(prefix='.reserve-', dir=attempts) as temporary:
            staging = Path(temporary) / 'attempt'
            staging.mkdir(mode=0o700)
            atomic_json(staging / 'started.json', {'schema': 1, 'attempt': attempt_id,
                        'candidate_sha256': state['candidate_sha256'], 'commit': state['commit'],
                        'capability_sha256': fingerprint, 'tree': state['expected_tree'],
                        'state_sha256': state_fingerprint(run),
                        'time': datetime.now(timezone.utc).isoformat()})
            staging.rename(attempt)
        with TemporaryDirectory(prefix='windknot-integration-') as tmp:
            base = Path(tmp)
            checkout = base / 'candidate'
            clone = subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', 'clone',
                                    '--no-local', '--no-checkout', str(source), str(checkout)],
                                   capture_output=True, timeout=120)
            require(clone.returncode == 0, 'integration_checkout_failed')
            git(checkout, '-c', 'core.hooksPath=/dev/null', 'checkout', '--detach', state['commit'])
            require(git(checkout, 'rev-parse', 'HEAD^{tree}').decode().strip() == state['expected_tree']
                    and not git(checkout, 'status', '--porcelain=v1', '-z'), 'integration_checkout_changed')
            config = base / 'integration-config.json'
            config.write_bytes(consumer.encode({'import_root': profile['import_root'],
                                                'test_ids': profile['test_ids'],
                                                'allowed_skips': profile['allowed_skips']}))
            environment = integration_environment(value, os.environ)
            environment['WINDKNOT_DOCKER_SLICE'] = '1'
            environment.pop('WINDKNOT_LIVE_OPENCODE', None)
            environment.pop('WINDKNOT_SLICE_EVIDENCE', None)
            # Stream directly to the reserved attempt so interrupted output survives.
            with (attempt / 'integration.stdout').open('xb') as stdout, \
                    (attempt / 'integration.stderr').open('xb') as stderr:
                require(os.name == 'posix', 'trusted_integration_host_unsupported')
                result = subprocess.run([sys.executable, '-I', '-B', '-c', TRUSTED_INTEGRATION_DRIVER, str(config)],
                                        cwd=checkout, env=environment, stdout=stdout, stderr=stderr,
                                        pass_fds=(consumer_lock.fileno(),), timeout=3600)
            output = (attempt / 'integration.stdout').read_bytes()
            errors = (attempt / 'integration.stderr').read_bytes()
            if result.returncode != 0:
                atomic_json(attempt / 'finished.json', {'status': 'failed', 'exit_code': result.returncode,
                            'started_sha256': document(attempt / 'started.json')[1],
                            'stdout_sha256': digest(output), 'stderr_sha256': digest(errors)})
            require(result.returncode == 0, 'trusted_integration_failed')
            require(git(checkout, 'rev-parse', 'HEAD').decode().strip() == state['commit']
                    and git(checkout, 'rev-parse', 'HEAD^{tree}').decode().strip() == state['expected_tree']
                    and not git(checkout, 'status', '--porcelain=v1', '-z'), 'integration_checkout_changed')
            require(run.status() == state, 'integration_candidate_changed')
            evidence = {'status': 'pass', 'commit': state['commit'], 'tree': state['expected_tree'],
                        'capability_sha256': fingerprint,
                        'configuration_sha256': digest(consumer.encode(profile)),
                        'driver_sha256': digest(TRUSTED_INTEGRATION_DRIVER.encode()),
                        'python': sys.version, 'tests': len(profile['test_ids']),
                        'allowed_skips': profile['allowed_skips'],
                        'authority': 'trusted local operator; host Docker daemon accessible',
                        'stdout_sha256': digest(output), 'stderr_sha256': digest(errors)}
            atomic_json(attempt / 'integration.json', evidence)
            atomic_json(attempt / 'finished.json', {'status': 'pass', 'exit_code': 0,
                        'started_sha256': document(attempt / 'started.json')[1],
                        'integration_sha256': document(attempt / 'integration.json')[1],
                        'stdout_sha256': digest(output), 'stderr_sha256': digest(errors)})
            state.update(status='READY_FOR_INTEGRATION', stage='integration_qualified',
                         integration_attempt=attempt_id,
                         integration_history_sha256=digest(encode(integration_history(run))),
                         integration_sha256=digest((attempt / 'integration.json').read_bytes()))
            atomic_json(run.directory / 'state.json', state)
            delivery_report(run, state)
            return state


def advance_issue(run, review_file=None):
    """Advance an approved mission to its next owner or reviewer boundary."""
    state = submit_cloud_review(run, review_file) if review_file is not None else progress_issue(run)
    if state['status'] != 'SCOPED_VERIFIED':
        return state
    # The existing integration lock protects both recovery and the no-retry check.
    return trusted_integration(run, automatic=True)


def python314_inventory_preflight(run, value, admission):
    """Fail before inference when the exact approved baseline suite cannot run."""
    from lite_profiles import snapshot
    profile = value['verification']
    files = repository_files(policy.repository_root(admission['repository']), admission['baseline'])
    require(digest(consumer.encode({p: digest(b) for p, b in files.items()}))
            == value['baseline_inventory_sha256'], 'repository_inventory_changed')
    require('_check_consumer.py' not in files and '_verification.json' not in files,
            'reserved_verifier_path')
    windows_skips = profile['kind'] == 'python314-unittest-nested-linux-windows-skips'
    files['_check_consumer.py'] = PY314_WINDOWS_INVENTORY_DRIVER if windows_skips else PY314_INVENTORY_DRIVER
    config = {key: profile[key] for key in ('import_root', 'module', 'source', 'test_ids', 'regression_test_id')}
    if windows_skips:
        config['allowed_skips'] = profile['allowed_skips']
    files['_verification.json'] = consumer.encode(config)
    with TemporaryDirectory(dir=run.directory) as tmp:
        location = Path(tmp) / 'snapshot'
        snapshot(location, files)
        code, stdout, stderr = consumer.offline(location, 'inventory', profile['image'],
                                                isolated=True, repository_image=True)
    consumer.save_log(run.directory, 'inventory-preflight', 'stdout', stdout)
    consumer.save_log(run.directory, 'inventory-preflight', 'stderr', stderr)
    skipped = re.search(rb'^inventory_skips=([0-9]+)\r?$', stdout, re.M)
    require(skipped is not None, 'test_inventory_preflight_failed')
    expected_skips = len(profile['allowed_skips']) if windows_skips else 0
    require(int(skipped.group(1)) == expected_skips, 'required_tests_skipped_before_inference')
    require(code == 0, 'test_inventory_preflight_failed')


def progress_issue(run, implementation_client=None, reviewer_client=None, fallback_client=None):
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy'):
        return _progress_issue_locked(run, implementation_client, reviewer_client, fallback_client)


def _progress_issue_locked(run, implementation_client=None, reviewer_client=None, fallback_client=None):
    """Finite deterministic issue driver. Dependency injection is used only by tests."""
    value, fingerprint = capability(run.home, run.runtime)
    run.require_active(value)
    with configuration(run.home, value):
        admission = admitted(run.url, value)
        check_profile(value)  # No model dispatch when a required verifier is unavailable.
        preflight(value)
        run.directory.mkdir(parents=True, exist_ok=True)
        with lock(run.directory / 'state.lock', 'issue_busy'):
            if value['verification']['kind'] in ('python314-unittest-nested',
                                                  'python314-unittest-nested-linux-windows-skips'):
                python314_inventory_preflight(run, value, admission)
            state = run.status()
            if state['status'] == 'approved':
                require(state.get('admission') == admission
                        and state.get('capability_sha256') == fingerprint, 'issue_approval_changed')
            if state['status'] not in ('pending', 'approved'):
                require(state.get('admission') == admission
                        and state.get('capability_sha256') == fingerprint, 'issue_approval_changed')
                if state['status'] == 'commit_prepared':
                    head = commit_prepared(run, value, state)
                    status = ('SCOPED_VERIFIED' if value['verification']['kind'] == 'python314-unittest-scoped'
                              else 'READY_FOR_INTEGRATION')
                    state.update(status=status, stage='delivered', commit=head)
                    delivery_report(run, state)
                    atomic_json(run.directory / 'state.json', state)
                if state['status'] == 'cloud_review_accepted':
                    return finish_cloud_delivery(run, value, state)
                if state['status'] == 'running':
                    state.update(status='BLOCKED', reason='interrupted_effect_completion_unknown')
                    atomic_json(run.directory / 'state.json', state)
                return state
            state = {'url': run.url, 'status': 'running', 'runtime': run.runtime,
                     'admission': admission, 'capability_sha256': fingerprint,
                     'cloud_calls': 0, 'review_calls': 0, 'review_usage': [],
                     'dispatch_mode': 'scripted' if implementation_client is not None else 'local'}
            if run.mission_id is not None:
                state['approval_sha256'] = document(run.home / 'policy.json')[0]['mission_approval_sha256']
            atomic_json(run.directory / 'state.json', state)
            task = None
            receipt = None
            verification = None
            try:
                _, task = github.resolve(run.url)
                require(isinstance(task, consumer.ConsumerTask), 'issue_not_admitted')
                task.deterministic_tests = True
                task.symbol_replacement = value['verification'].get('symbol_replacement') is True
                task.engineer_digest = value['engineer_digest']
                task.engineer_model = value.get('engineer_model')
                task.fallback_model = value.get('fallback_model')
                task.client = implementation_client
                # The owner-pinned fallback engineer serves local dispatch only, never scripted clients.
                task.fallback_digest = value.get('fallback_digest') if implementation_client is None else None
                task.fallback_client = fallback_client if 'fallback_digest' in value else None
                task.selector['comparison'] = 'type_sensitive'
                state.update(stage='focused', proposal=task.proposal)
                atomic_json(run.directory / 'state.json', state)
                outcome = task.progress()
                state['initial_focused'] = outcome
                if outcome['next_action'] != 'complete':
                    reasons = [row.get('reason') for row in outcome.get('tasks', [])
                               if isinstance(row.get('reason'), str)
                               and row['reason'].isidentifier()]
                    require(not reasons, reasons[0] if reasons else 'focused_execution_blocked')
                require(outcome['next_action'] == 'complete', 'focused_execution_blocked')
                phase, receipt = task.current()
                state['stage'] = 'repository'
                files, verification = ordinary_checks(task, receipt, value, admission['baseline'])
                if 'failure' in verification:
                    require(phase not in ('repair', 'fallback'), 'executable_repair_exhausted')
                    receipt = repository_repair(
                        task, receipt, verification, implementation_client or
                        engineer_client(value))
                    files, verification = ordinary_checks(task, receipt, value, admission['baseline'])
                    require('failure' not in verification, 'executable_repair_exhausted')
                if value['review'].get('kind') == 'cloud':
                    request = cloud_review_request(run, task, receipt, verification, admission, fingerprint,
                                                   value['review']['provider'])
                    require(len(encode(request)) + 1 <= 65536, 'cloud_review_request_too_large')
                    path = run.directory / 'cloud-review-request.json'
                    require(not path.exists(), 'cloud_review_request_exists')
                    atomic_json(path, request)
                    state.update(status='AWAITING_CLOUD_REVIEW', stage='review',
                                 candidate_sha256=receipt['candidate_sha256'], verification=verification,
                                 provenance_run=receipt['run_id'], cloud_request_sha256=digest(path.read_bytes()),
                                 cloud_review_request=str(path),
                                 cloud_review_requested_at_utc=datetime.now(timezone.utc).isoformat(),
                                 engineering_calls=receipt['consumed_calls'],
                                 reserved_generation=receipt['reserved_generation'])
                    atomic_json(run.directory / 'state.json', state)
                    return state
                for attempt in range(2):
                    _, fresh = capability(run.home, run.runtime)
                    require(fresh == fingerprint, 'issue_approval_changed')
                    state['stage'] = 'review'
                    state['review_calls'] += 1
                    state['candidate_sha256'] = receipt['candidate_sha256']
                    atomic_json(run.directory / 'state.json', state)  # Reserve before dispatch.
                    verdict, usage = review_candidate(task, receipt, verification, value, reviewer_client)
                    atomic_json(run.directory / ('review-' + str(attempt) + '.json'),
                                {'verdict': verdict, 'usage': usage, 'verification': verification,
                                 'implementation_context_id': receipt['run_id'],
                                 'review_profile_sha256': digest(consumer.encode(value['review']))})
                    state['review_usage'].append(usage)
                    state['review_record'] = 'review-' + str(attempt) + '.json'
                    state['review_evidence_sha256'] = digest(
                        (run.directory / state['review_record']).read_bytes())
                    if verdict['verdict'] == 'accept':
                        break
                    if value['verification'].get('review_on_reject') == 'stop':
                        state.update(verification=verification, review=verdict,
                                     provenance_run=receipt['run_id'])
                        raise ValueError('review_adjudication_required')
                    require(attempt == 0 and len(verdict['findings']) == 1,
                            'review_repair_exhausted')
                    finding = verdict['findings'][0]
                    proof = {'review_id': task.proposal + '-review', 'finding_id': finding['id'],
                             'candidate_sha256': receipt['candidate_sha256']}
                    evidence_path = run.directory / 'review-repair-evidence.json'
                    atomic_json(evidence_path, proof)
                    reference = consumer.register_evidence(evidence_path)
                    repair = task.policy('implementation', None)
                    repair['parent'] = {key: receipt[key] for key in ('run_id', 'candidate_sha256')}
                    repair['tasks'][0]['allowed_edits'][task.spec['source']]['base_sha256'] = (
                        receipt['candidate_inventory'][task.spec['source']])
                    run_id = task.proposal + '-review-repair'
                    repair['tasks'][0].update(
                        id=run_id, stage='review_repair',
                        parent_task_id=receipt['tasks'][0]['id'],
                        failure=finding['detail'], evidence={**proof,
                                                          'sha256': reference['evidence_sha256']})
                    repair_path = run.directory / 'review-repair-contract.json'
                    atomic_json(repair_path, repair)
                    receipt = lite.run(repair_path, run_id,
                                       implementation_client or engineer_client(value))
                    require(receipt['status'] == 'static_candidate', 'review_repair_failed')
                    # New evidence location prevents reuse of an earlier executable repair.
                    task.directory = run.directory / 'review-repair-checks'
                    task.directory.mkdir()
                    task.evaluate('repair', receipt)
                    require(lite.resume(run_id)['execution'] == 'executable_pass',
                            'review_repair_focused_failure')
                    files, verification = ordinary_checks(task, receipt, value, admission['baseline'])
                    require('failure' not in verification, 'review_repair_repository_failure')
                require(verdict['verdict'] == 'accept'
                        and verdict['candidate_sha256'] == receipt['candidate_sha256'],
                        'review_not_accepted')
                state.update(candidate_sha256=receipt['candidate_sha256'],
                             verification=verification, review=verdict,
                             provenance_run=receipt['run_id'],
                             engineering_calls=receipt['consumed_calls'],
                             reserved_generation=receipt['reserved_generation'])
                _, fresh = capability(run.home, run.runtime)
                require(fresh == fingerprint and admitted(run.url, value) == admission,
                        'issue_approval_changed')
                state['stage'] = 'commit'
                commit = materialize_and_commit(task, receipt, files, run, value, state)
                status = ('SCOPED_VERIFIED' if value['verification']['kind'] == 'python314-unittest-scoped'
                          else 'READY_FOR_INTEGRATION')
                state.update(status=status, stage='delivered', commit=commit)
                state['qualification_context_sha256'] = qualification_context(
                    run, state, value, task, receipt, usage)
                delivery_report(run, state)
            except (ValueError, OSError, KeyError, TypeError, AttributeError, Blocked,
                    subprocess.SubprocessError) as exc:
                reason = str(exc) if isinstance(exc, (ValueError, Blocked)) and str(exc).isidentifier() else 'issue_execution_failed'
                state.update(status='BLOCKED', reason=reason)
                if task is not None:
                    try:
                        parent_run = getattr(task, 'last_run_id', None)
                        if parent_run is None:
                            _, latest = task.current()
                            parent_run = latest.get('run_id') if latest else None
                        if parent_run:
                            latest = lite.resume(parent_run)
                            if latest.get('execution') == 'executable_fail':
                                proof, _ = document(lite.STORE / parent_run / 'execution.json')
                                checks_dir = getattr(task, 'last_check_directory', str(task.directory))
                                state.update(proposal=task.proposal, hybrid_eligible=True,
                                    hybrid_parent_run_id=parent_run,
                                    hybrid_parent_candidate_sha256=latest['candidate_sha256'],
                                    hybrid_failure_directory=checks_dir,
                                    hybrid_failure={'candidate_sha256': latest['candidate_sha256'],
                                        'exit_code': proof['exit_code'], 'selector_id': proof['selector_id'],
                                        'driver_sha256': proof['driver_sha256'], 'image': proof['image'],
                                        'stderr_sha256': proof['stderr_sha256'],
                                        'execution': 'executable_fail',
                                        'verification': verification if isinstance(verification, dict) else {}})
                    except (ValueError, OSError, KeyError, TypeError):
                        state['hybrid_eligible'] = False
            except Exception:
                state.update(status='BLOCKED', reason='internal_failure')
            atomic_json(run.directory / 'state.json', state)
            return state


def _hybrid_task(value, proposal_id, failure_directory):
    _, task = github.resolve(active_issue_from_capability(value))
    require(isinstance(task, consumer.ConsumerTask) and task.proposal == proposal_id,
            'hybrid_admission_changed')
    task.deterministic_tests = True
    task.symbol_replacement = value['verification'].get('symbol_replacement') is True
    task.engineer_digest = value['engineer_digest']
    task.engineer_model = value.get('engineer_model')
    task.selector['comparison'] = 'type_sensitive'
    task.directory = Path(failure_directory)
    return task


def active_issue_from_capability(value):
    registry, _ = document(value['registries']['github']['path'])
    entries = [(identity, number) for identity, entry in registry['repositories'].items()
               for number in entry['issues']]
    require(len(entries) == 1 and entries[0][1].isdigit(), 'active_issue_ambiguous')
    return github.canonical_issue_url(entries[0][0], int(entries[0][1]))


def prepare_hybrid_handoff(run):
    """Prepare a one-candidate, one-handoff package without invoking Codex."""
    from lite_hybrid import prepare
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy'), \
            lock(run.directory / 'state.lock', 'issue_busy'):
        value, fingerprint = capability(run.home, run.runtime)
        run.require_active(value)
        state, state_hash = document(run.directory / 'state.json')
        require(state.get('status') == 'BLOCKED' and state.get('hybrid_eligible') is True
                and state.get('hybrid_parent_run_id') and state.get('hybrid_parent_candidate_sha256')
                and state.get('capability_sha256') == fingerprint, 'hybrid_mission_not_eligible')
        if state.get('hybrid_request_sha256'):
            from lite_hybrid import validate_package
            existing, _ = document(run.directory / 'hybrid-handoff.json')
            require(existing.get('request_sha256') == state['hybrid_request_sha256']
                    and existing.get('capability_sha256') == fingerprint, 'hybrid_request_changed')
            package = validate_package(existing['request_sha256'])
            return {'status': 'HANDOFF_PREPARED', 'authority': 'none',
                    'request_sha256': existing['request_sha256'], 'package': package}
        with configuration(run.home, value):
            require(admitted(run.url, value) == state['admission'], 'hybrid_admission_changed')
            require(state['hybrid_failure'].get('candidate_sha256') == state['hybrid_parent_candidate_sha256'],
                    'hybrid_parent_changed')
            owner, _ = document(run.home / 'policy.json')
            authority = {'mission_id': value['mission_id'], 'capability_sha256': fingerprint,
                         'approval_sha256': owner['mission_approval_sha256'],
                         'standing_policy_sha256': owner.get('standing_policy_sha256')}
            task = _hybrid_task(value, state['proposal'], state['hybrid_failure_directory'])
            result = prepare(state['hybrid_parent_run_id'], authority, state['hybrid_failure'],
                             task.directory, task.selector['compatibility'])
            path = consumer.safe(run.directory / 'hybrid-handoff.json')
            record = {'request_sha256': result['request_sha256'],
                      'request_path': result['package_path'], 'state_sha256': state_hash,
                      'capability_sha256': fingerprint}
            raw = encode(record) + b'\n'
            if path.exists():
                require(path.read_bytes() == raw, 'hybrid_request_conflict')
            else:
                consumer.save_new(path, raw)
            origin = consumer.safe(run.directory / 'hybrid-origin-state.json')
            origin_raw = encode(state) + b'\n'
            if origin.exists():
                require(origin.read_bytes() == origin_raw, 'hybrid_request_conflict')
            else:
                consumer.save_new(origin, origin_raw)
            state.update(hybrid_request_sha256=result['request_sha256'],
                         hybrid_request_path=str(path), hybrid_request_state_sha256=state_hash)
            atomic_json(run.directory / 'state.json', state)
            return {'status': 'HANDOFF_PREPARED', 'authority': 'none',
                    'request_sha256': result['request_sha256'], 'package': result['package']}


def continue_hybrid(run, request_sha256, intervention_path, confirm=None,
                    implementation_client=None, reviewer_client=None):
    """Validate, explicitly approve, apply and reverify one Codex intervention."""
    from lite_hybrid import (approve as approve_handoff, run_intervention,
                             validate_package, validate_response)
    confirm = confirm or interactive_confirmation
    started = time.monotonic()
    with lock(consumer.safe(run.home / 'state/consumer.lock'), 'consumer_busy'), \
            lock(run.directory / 'state.lock', 'issue_busy'):
        value, fingerprint = capability(run.home, run.runtime)
        run.require_active(value)
        state, state_hash = document(run.directory / 'state.json')
        resuming = state.get('status') == 'HYBRID_APPLYING'
        require(state.get('status') in {'BLOCKED', 'HYBRID_APPLYING'}
                and state.get('hybrid_eligible') is True
                and state.get('hybrid_request_sha256') == request_sha256
                and state.get('capability_sha256') == fingerprint
                and state.get('hybrid_parent_candidate_sha256'), 'hybrid_mission_not_eligible')
        handoff_record, _ = document(run.directory / 'hybrid-handoff.json')
        require(handoff_record == {'request_sha256': request_sha256,
                    'request_path': handoff_record.get('request_path'),
                    'state_sha256': state.get('hybrid_request_state_sha256'),
                    'capability_sha256': fingerprint}, 'hybrid_request_changed')
        origin_raw = consumer.safe(run.directory / 'hybrid-origin-state.json').read_bytes()
        origin_state = lite.strict_json(origin_raw.decode('utf-8'))
        require(digest(origin_raw) == handoff_record['state_sha256']
                and origin_state.get('status') == 'BLOCKED'
                and origin_state.get('hybrid_parent_candidate_sha256') == state['hybrid_parent_candidate_sha256'],
                'hybrid_parent_state_changed')
        if not resuming:
            original_state = {key: item for key, item in state.items() if key not in {
                'hybrid_request_sha256', 'hybrid_request_path', 'hybrid_request_state_sha256'}}
            require(digest(encode(original_state) + b'\n') == handoff_record['state_sha256'],
                    'hybrid_parent_state_changed')
        package = validate_package(request_sha256)
        owner, _ = document(run.home / 'policy.json')
        require(package['authority'] == {'mission_id': value['mission_id'],
                'capability_sha256': fingerprint,
                'approval_sha256': owner['mission_approval_sha256'],
                'standing_policy_sha256': owner.get('standing_policy_sha256')}
                and package['parent']['run_id'] == state['hybrid_parent_run_id']
                and package['parent']['candidate_sha256'] == state['hybrid_parent_candidate_sha256'],
                'hybrid_authority_changed')
        with configuration(run.home, value):
            admission = admitted(run.url, value)
            require(admission == state['admission'], 'hybrid_admission_changed')
            task = _hybrid_task(value, state['proposal'], state['hybrid_failure_directory'])
            focused = validate_response(request_sha256, intervention_path)
            require(focused['intervention_sha256'] == lite.sha(Path(intervention_path).read_bytes()),
                    'hybrid_intervention_changed')
            from lite_hybrid import _approval_path, _read, validate_approval
            saved_approval = _approval_path(request_sha256)
            if saved_approval.exists():
                approval_raw = _read(saved_approval, 16384)
                approval = lite.strict_json(approval_raw.decode('utf-8'))
                if resuming:
                    require(approval.get('approval_sha256') == state.get('hybrid_approval_sha256')
                            and focused['intervention_sha256'] == state.get('hybrid_intervention_sha256'),
                            'hybrid_approval_changed')
                validate_approval(request_sha256, approval, focused['intervention_sha256'])
            else:
                require(not resuming, 'hybrid_approval_missing')
                approval = approve_handoff(request_sha256, intervention_path, confirm)
            # A policy revocation or mission replacement after the prompt denies
            # application; the already recorded approval remains inert evidence.
            fresh, current = capability(run.home, run.runtime)
            require(current == fingerprint and fresh == value and state_fingerprint(run) == state_hash
                    and admitted(run.url, value) == admission, 'hybrid_authority_changed')
            continuation_id = package['continuation_task_id']
            attempt = consumer.safe(run.directory / 'hybrid-attempts' / request_sha256[:32])
            attempt.mkdir(parents=True, exist_ok=True)
            contract_path = consumer.safe(attempt / 'continuation-contract.json')
            state.update(status='HYBRID_APPLYING', stage='hybrid',
                         hybrid_approval_sha256=approval['approval_sha256'],
                         hybrid_intervention_sha256=focused['intervention_sha256'],
                         hybrid_run_id=continuation_id,
                         hybrid_started_at_utc=datetime.now(timezone.utc).isoformat())
            atomic_json(run.directory / 'state.json', state)
            candidate_path = lite.STORE / continuation_id
            if candidate_path.exists():
                require((candidate_path / 'results.json').is_file()
                        and (candidate_path / 'candidate.patch').is_file(),
                        'hybrid_interrupted_effect_unknown')
                receipt = lite.resume(continuation_id)
            else:
                require(not resuming, 'hybrid_interrupted_effect_unknown')
                receipt = run_intervention(state['hybrid_parent_run_id'], request_sha256,
                    intervention_path, approval, continuation_id, task.directory, contract_path)
            require(receipt['status'] == 'static_candidate', 'hybrid_intervention_not_applied')
            checks = consumer.safe(attempt / 'focused-checks')
            checks.mkdir(exist_ok=True)
            task.directory = checks
            task.evaluate('repair', receipt)
            receipt = lite.resume(continuation_id)
            files, verification = ordinary_checks(task, receipt, value, admission['baseline'])
            local_run_id = None
            if 'failure' in verification:
                local_run_id = state['proposal'][:40] + '-hybrid-local-01'
                local_attempt = lite.STORE / local_run_id
                if local_attempt.exists():
                    state.update(status='HYBRID_INTERRUPTED', hybrid_eligible=False,
                                 reason='hybrid_local_effect_unknown')
                    atomic_json(run.directory / 'state.json', state)
                    raise ValueError('hybrid_local_effect_unknown')
                try:
                    receipt = repository_repair(task, receipt, verification,
                        implementation_client or engineer_client(value),
                        run_id=local_run_id, attempts_per_task=1)
                except Exception:
                    state.update(status='HYBRID_INTERRUPTED', hybrid_eligible=False,
                                 reason='hybrid_local_effect_unknown')
                    atomic_json(run.directory / 'state.json', state)
                    raise
                files, verification = ordinary_checks(task, receipt, value, admission['baseline'])
                require('failure' not in verification, 'hybrid_local_followup_failed')
            if value['review'].get('kind') == 'cloud':
                request = cloud_review_request(run, task, receipt, verification, admission, fingerprint,
                                                   value['review']['provider'])
                require(len(encode(request)) + 1 <= 65536, 'cloud_review_request_too_large')
                path = consumer.safe(run.directory / 'cloud-review-request.json')
                require(not path.exists(), 'cloud_review_request_exists')
                atomic_json(path, request)
                state.update(status='AWAITING_CLOUD_REVIEW', stage='review',
                    candidate_sha256=receipt['candidate_sha256'], verification=verification,
                    provenance_run=receipt['run_id'], cloud_request_sha256=digest(path.read_bytes()),
                    cloud_review_request=str(path), hybrid_local_resume_run_id=local_run_id)
                atomic_json(run.directory / 'state.json', state)
                return state
            _, fresh = capability(run.home, run.runtime)
            require(fresh == fingerprint, 'hybrid_authority_changed')
            verdict, usage = review_candidate(task, receipt, verification, value, reviewer_client)
            atomic_json(consumer.safe(run.directory / 'hybrid-review.json'),
                        {'verdict': verdict, 'usage': usage, 'candidate_sha256': receipt['candidate_sha256']})
            require(verdict['verdict'] == 'accept'
                    and verdict['candidate_sha256'] == receipt['candidate_sha256'],
                    'hybrid_independent_review_rejected')
            state.update(candidate_sha256=receipt['candidate_sha256'], verification=verification,
                review=verdict, review_record='hybrid-review.json',
                review_evidence_sha256=digest((run.directory / 'hybrid-review.json').read_bytes()),
                provenance_run=receipt['run_id'], engineering_calls=receipt['consumed_calls'],
                reserved_generation=receipt['reserved_generation'],
                hybrid_handoff={'request_sha256': request_sha256,
                    'approval_sha256': approval['approval_sha256'],
                    'intervention_sha256': focused['intervention_sha256'],
                    'candidate_sha256': receipt['candidate_sha256'],
                    'codex_input_tokens': None, 'codex_output_tokens': None,
                    'codex_usage': 'unavailable', 'local_followup_run_id': local_run_id,
                    'elapsed_seconds': round(time.monotonic() - started, 3)})
            _, fresh = capability(run.home, run.runtime)
            require(fresh == fingerprint and admitted(run.url, value) == admission,
                    'hybrid_authority_changed')
            state['stage'] = 'commit'
            commit = materialize_and_commit(task, receipt, files, run, value, state)
            status = ('SCOPED_VERIFIED' if value['verification']['kind'] == 'python314-unittest-scoped'
                      else 'READY_FOR_INTEGRATION')
            state.update(status=status, stage='delivered', commit=commit)
            delivery_report(run, state)
            atomic_json(run.directory / 'state.json', state)
            return state

def diagnose(home, runtime):
    """Check approved dependencies without inference or changing persistent state."""
    failures = []
    def check(name, operation):
        try:
            operation()
            print(name + ': OK')
        except (ValueError, OSError, KeyError, TypeError, AttributeError,
                Blocked, subprocess.SubprocessError) as error:
            reason = str(error) if isinstance(error, (ValueError, Blocked)) and str(error).isidentifier() else 'unavailable'
            failures.append(name)
            print(name + ': BLOCKED ' + reason)

    value = None
    def approval():
        nonlocal value
        value, _ = capability(home, runtime)
    check('capability', approval)
    if value is not None:
        check('verification profile and review approval', lambda: check_profile(value))
        def tools():
            with TemporaryDirectory(prefix='windknot-doctor-') as tmp:
                previous = consumer.DOCKER_CONFIG
                try:
                    consumer.DOCKER_CONFIG = Path(tmp) / 'docker'
                    preflight(value)
                finally:
                    consumer.DOCKER_CONFIG = previous
        check('trusted tools and verifier image', tools)
    else:
        print('trusted tools and verifier image: BLOCKED approve a consumer capability first')

    def model():
        tags = lite.Ollama().request('GET', '/api/tags', timeout=3)['models']
        engineer = (value or {}).get('engineer_model', lite.MODEL)
        matches = [m for m in tags if m.get('name') == engineer
                   and not m.get('remote_host') and not m.get('remote_model')]
        require(len(matches) == 1 and re.fullmatch(r'[a-f0-9]{64}', matches[0].get('digest', '')),
                'local_model_unavailable')
        require(value is not None, 'model_identity_not_approved')
        review = value.get('review', {})
        require(matches[0]['digest'] == value.get('engineer_digest')
                and (review.get('kind') == 'cloud'
                     or local_model_digest(review.get('model', engineer)) == review.get('digest'))
                and ('fallback_digest' not in value or local_model_digest(
                    value.get('fallback_model', lite.FALLBACK_MODEL)) == value['fallback_digest']),
                'model_identity_mismatch')
    check('Ollama and model identity', model)
    if failures:
        print('Review the approved capability, local Ollama service, trusted tool hashes and pinned image before running an issue.')
    return 1 if failures else 0


def enrollment_proposal(root, url, runtime, scope=None, local_path=None, python314_inventory=None,
                        allow_linux_windows_skips=False, scoped_verification=False, engineer_model=None):
    """Discover immutable inputs only; this result grants no authority."""
    require(root.is_absolute() and not any(link(p) for p in (root, *root.parents)),
            'linked_or_relative_repository_root')
    root = root.resolve(strict=True)
    engine = lite.ROOT.resolve()
    require(not root.is_relative_to(engine) and not engine.is_relative_to(root),
            'trusted_engine_overlaps_target')
    require(Path(git(root, 'rev-parse', '--show-toplevel').decode().strip()).resolve() == root,
            'repository_root_mismatch')
    require(not git(root, 'status', '--porcelain=v1', '-z', '--untracked-files=all'),
            'consumer_baseline_dirty')
    local = local_requirement(local_path) if local_path is not None else None
    if local is not None:
        require(url in (None, local['url']), 'local_requirement_identity_mismatch')
        canonical = local['url']
        identity, number = github.issue_identity(canonical)
        remote = None
    else:
        identity, number = github.issue_identity(url)
        require(not identity.startswith('local:'), 'local_requirement_not_bound')
        canonical = github.canonical_issue_url(identity, number)
        require(url == canonical, 'noncanonical_issue_url')
        remote = git(root, 'remote', 'get-url', 'origin').decode().strip()
        allowed = (f'https://github.com/{identity}', f'https://github.com/{identity}.git',
                   f'git@github.com:{identity}', f'git@github.com:{identity}.git')
        require(remote.lower() in allowed, 'repository_remote_issue_mismatch')
    baseline = git(root, 'rev-parse', 'HEAD').decode().strip()
    require(re.fullmatch(r'[a-f0-9]{40}', baseline) is not None, 'baseline_not_pinned')
    files = repository_files(root, baseline)
    issue = local['requirements'] if local is not None else github.fetch_issue(canonical)
    engineer_model = engineer_model or lite.MODEL
    model_digest = local_model_digest(engineer_model)
    inventory = {path: digest(data) for path, data in files.items()}
    scope_options = []
    for path, data in sorted(files.items()):
        name = Path(path)
        if (len(name.parts) != 1 or name.suffix != '.py' or not name.stem.isidentifier()
                or name.stem in sys.stdlib_module_names or len(data) > 32768):
            continue
        try:
            from lite_profiles import checked_source
            _, tree = checked_source(path, data)
        except (ValueError, SyntaxError, UnicodeError):
            continue
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and not node.decorator_list:
                signature = ast.unparse(node.args)
                if len(scope_options) >= 200 or len(signature) > 1000:
                    continue
                scope_options.append({'source': path, 'source_sha256': inventory[path],
                                      'module': name.stem, 'symbol': node.name,
                                      'signature': signature,
                                      'selector': policy.LITERAL_SELECTOR, 'import_root': '.',
                                      'status': 'requires_owner_scope_and_cases'})
    require(git(root, 'rev-parse', 'HEAD').decode().strip() == baseline
            and not git(root, 'status', '--porcelain=v1', '-z', '--untracked-files=all')
            and (remote is None or git(root, 'remote', 'get-url', 'origin').decode().strip() == remote),
            'repository_changed_during_enrollment')
    if local is not None:
        require(local_requirement(local_path) == local, 'local_requirement_changed')
    proposed_scope = None
    if scope is not None:
        require(isinstance(scope, dict), 'invalid_scope_policy')
        spec = policy.scope_policy({'scopes': {'proposed': scope}}, 'proposed')
        require(spec['selector'] == policy.LITERAL_SELECTOR, 'unsupported_slice_scope')
        from lite_profiles import checked_source, scoped_path
        for path in (spec['source'], *spec['context']):
            source = scoped_path(root, path)
            require(source.stat().st_size <= 32768, 'input_too_large')
            data = source.read_bytes()
            require(path in inventory and digest(data) == inventory[path], 'repository_changed_during_enrollment')
            _, tree = checked_source(path, data)
            if path == spec['source']:
                require(sum(isinstance(node, ast.FunctionDef) and node.name == spec['symbol']
                            and not node.decorator_list for node in tree.body) == 1,
                        'approved_symbol_missing')
        total = 0
        for name in spec.get('runtime_dependencies', []):
            source = scoped_path(root, name)
            require(source.stat().st_size <= 4 * 1024 * 1024, 'runtime_dependency_too_large')
            with source.open('rb') as stream:
                data = stream.read(4 * 1024 * 1024 + 1)
            total += len(data)
            require(len(data) <= 4 * 1024 * 1024 and total <= 16 * 1024 * 1024 and name in inventory
                    and digest(data) == inventory[name], 'runtime_dependency_changed')
        scoped_path(root, spec['test'], test=True, absent=True)
        proposed_scope = {'spec': spec, 'sha256': digest(consumer.encode(spec)),
                          'status': 'validated_proposal_not_approved'}
        require(git(root, 'rev-parse', 'HEAD').decode().strip() == baseline
                and not git(root, 'status', '--porcelain=v1', '-z', '--untracked-files=all'),
                'repository_changed_during_enrollment')
    verification = {'kind': 'python311-unittest', 'image': consumer.IMAGE,
                    'driver_sha256': digest(REPOSITORY_DRIVER), 'expected_tests': None}
    if proposed_scope is not None and spec['import_root'] not in ('', '.'):
        verification.update(kind='python311-unittest-nested', driver_sha256=digest(NESTED_REPOSITORY_DRIVER),
                            **{key: spec[key] for key in ('import_root', 'module', 'source')})
    if python314_inventory is not None:
        # A repository-root module is admitted only through the scoped profile.
        require(proposed_scope is not None
                and (spec['import_root'] not in ('', '.') or scoped_verification)
                and isinstance(python314_inventory, dict)
                and set(python314_inventory) == {'baseline', 'test_ids'}
                and python314_inventory['baseline'] == baseline, 'test_inventory_not_approved')
        if spec['import_root'] in ('', '.'):
            verification.update({key: spec[key] for key in ('import_root', 'module', 'source')})
        ids = python314_inventory['test_ids']
        require(isinstance(ids, list) and ids and all(isinstance(item, str) and 0 < len(item) <= 300 for item in ids)
                and ids == sorted(set(ids)), 'test_inventory_not_approved')
        regression_id = Path(spec['test']).stem + '.ApprovedRegression.test_approved_behavior'
        require(regression_id not in ids and len(ids) < 500, 'test_inventory_not_approved')
        verification.update(kind='python314-unittest-nested', image=consumer.PY314_REPOSITORY_IMAGE,
                            driver_sha256=digest(PY314_REPOSITORY_DRIVER),
                            inventory_driver_sha256=digest(PY314_INVENTORY_DRIVER),
                            test_ids=sorted([*ids, regression_id]), regression_test_id=regression_id)
        if allow_linux_windows_skips:
            require(set(LINUX_WINDOWS_SKIPS) <= set(ids), 'test_exclusions_not_approved')
            verification.update(kind='python314-unittest-nested-linux-windows-skips',
                driver_sha256=digest(PY314_WINDOWS_REPOSITORY_DRIVER),
                inventory_driver_sha256=digest(PY314_WINDOWS_INVENTORY_DRIVER),
                allowed_skips=dict(LINUX_WINDOWS_SKIPS))
        if scoped_verification:
            require(allow_linux_windows_skips, 'scoped_integration_exclusions_required')
            verification.update(kind='python314-unittest-scoped',
                                driver_sha256=digest(PY314_REPOSITORY_DRIVER),
                                inventory_driver_sha256=digest(PY314_INVENTORY_DRIVER),
                                integration_authority='trusted-local-operator-host-docker',
                                symbol_replacement=True, review_on_reject='stop')
    else:
        require(not allow_linux_windows_skips and not scoped_verification, 'test_exclusions_not_approved')
    if proposed_scope is not None and 'registry_fixtures' in spec:
        from lite_literal_acceptance import registry_fixture_files
        registry_fixture_files(spec['registry_fixtures'])
        verification['registry_fixtures'] = spec['registry_fixtures']
    result = {'status': 'proposal_only', 'authority': 'none', 'repository': identity,
            'root': str(root), 'issue_url': canonical, 'issue_number': number,
            'requirements': issue, 'requirements_sha256': digest(consumer.encode(issue)),
            'baseline': baseline, 'inventory': inventory,
            'scope_options': scope_options,
            'proposed_scope': proposed_scope,
            'baseline_inventory_sha256': digest(consumer.encode(inventory)),
            'runtime': runtime, 'model': engineer_model, 'model_digest': model_digest,
            'verification': verification,
            'remaining_owner_inputs': ['scope and literal cases', 'expected test count',
                'review qualification', 'trusted tool paths and hashes', 'commit author',
                'authenticated capability approval']}
    if local is not None:
        result['local_requirement'] = {'path': local['path'], 'sha256': local['sha256']}
    return result


def capability_proposal(discovery, home, expected_tests, qualification_path,
                        docker_path, gitleaks_path, author_name, author_email, cloud_review=False,
                        mission_id=None, models=None):
    """Assemble exact proposed bytes without writing or approving them."""
    require(discovery.get('status') == 'proposal_only' and discovery.get('authority') == 'none'
            and isinstance(discovery.get('proposed_scope'), dict), 'validated_scope_required')
    spec = discovery['proposed_scope']['spec']
    require(discovery['proposed_scope']['sha256'] == digest(consumer.encode(spec)),
            'proposed_scope_changed')
    model = discovery['model_digest']
    engineer = discovery.get('model', lite.MODEL)
    # Owner model choices: {'fallback': tag, 'reviewer': tag}. Each is resolved to its local digest
    # here and the digest, not the tag, is what the owner approves.
    models = dict(models or {})
    require(set(models) <= {'fallback', 'reviewer'} and all(lite.model_tag(v) for v in models.values()),
            'invalid_model_identity')
    if cloud_review:
        require(qualification_path is None and 'reviewer' not in models, 'conflicting_review_profiles')
        provider = 'codex' if cloud_review is True else cloud_review
        require(provider in CLOUD_REVIEWERS, 'independent_reviewer_not_approved')
        qualification_hash = None
        review_profile = {'kind': 'cloud', 'provider': provider, 'fresh_context': True,
                          'disclosure': 'approved_issue_scope_candidate_and_verification'}
    else:
        reviewer = models.get('reviewer', engineer)
        reviewer_digest = model if reviewer == engineer else local_model_digest(reviewer)
        qualification, qualification_hash = document(qualification_path)
        require(qualification == {'digest': reviewer_digest, 'role': 'independent-review',
                                  'seeded_defects': 'pass', 'false_positives': 'pass'},
                'reviewer_not_qualified')
        review_profile = {'digest': reviewer_digest, 'fresh_context': True,
                          'qualification': str(qualification_path), 'qualification_sha256': qualification_hash}
        if reviewer != lite.MODEL:
            review_profile['model'] = reviewer
    tools = {}
    for name, path in (('docker', docker_path), ('gitleaks', gitleaks_path)):
        require(path.is_absolute() and not any(link(p) for p in (path, *path.parents))
                and path.is_file(), 'trusted_tool_missing_or_changed')
        tools[name] = {'path': str(path), 'sha256': digest(path.read_bytes())}
    tools['docker']['endpoint'] = 'unix:///var/run/docker.sock'
    repo_id = 'consumer-' + digest(discovery['repository'].encode('ascii'))[:16]
    scope_id = 'scope-' + discovery['proposed_scope']['sha256'][:16]
    documents = {
        'github': {'version': 1, 'repositories': {discovery['repository']: {
            'repository': repo_id, 'issues': {str(discovery['issue_number']): {
                'scopes': [scope_id], 'requirements_sha256': discovery['requirements_sha256']}}}}},
        'roots': {repo_id: discovery['root']},
        'policies': {'version': 1, 'repositories': {repo_id: {
            'approval': 'owner-approval-required', 'scopes': {scope_id: spec}}}},
    }
    seed = {'discovery': discovery, 'documents': documents, 'expected_tests': expected_tests,
            'qualification': str(qualification_path), 'qualification_sha256': qualification_hash,
            'tools': tools, 'author': {'name': author_name, 'email': author_email}}
    if cloud_review or 'model' in review_profile:
        seed['review_profile'] = review_profile
    if 'fallback' in models:
        seed['fallback'] = models['fallback']
    if mission_id is not None:
        require(isinstance(mission_id, str) and re.fullmatch(r'[a-f0-9]{32}', mission_id),
                'invalid_mission_identity')
        seed['mission_id'] = mission_id
    proposal_id = digest(encode(seed))
    directory = home / 'state' / 'enrollments' / proposal_id
    registries = {name: {'path': str(directory / (name + '.json')),
                         'sha256': digest(encode(value) + b'\n')}
                  for name, value in documents.items()}
    capability_value = {'version': 1, 'runtime': discovery['runtime'],
        'baseline': discovery['baseline'], 'engineer_digest': model, 'registries': registries,
        'baseline_inventory_sha256': discovery['baseline_inventory_sha256'],
        'verification': {**discovery['verification'], 'expected_tests': expected_tests},
        'tools': tools, 'review': review_profile,
        'author': seed['author'], 'allow_local_commit': True}
    if engineer != lite.MODEL:
        capability_value['engineer_model'] = engineer
    if 'fallback' in models:
        capability_value['fallback_digest'] = local_model_digest(models['fallback'])
        if models['fallback'] != lite.FALLBACK_MODEL:
            capability_value['fallback_model'] = models['fallback']
    if mission_id is not None:
        capability_value['mission_id'] = mission_id
    if 'local_requirement' in discovery:
        capability_value['local_requirement'] = discovery['local_requirement']
    check_profile(capability_value)
    return {'status': 'proposal_only', 'authority': 'none', 'proposal_id': proposal_id,
            'issue_url': discovery['issue_url'], 'requirements_sha256': discovery['requirements_sha256'],
            'scope_sha256': discovery['proposed_scope']['sha256'], 'documents': documents,
            'capability': capability_value, 'capability_sha256': digest(encode(capability_value) + b'\n')}


def validate_standing_policy(value):
    """Validate the owner-authored bounds for routine mission enrollment."""
    required = {
        'schema', 'repositories', 'engineering_scope', 'model_roles',
        'execution_privileges', 'review_disclosure', 'resource_limits'}
    optional = {'verification_profiles', 'review_profiles'}
    require(isinstance(value, dict) and required <= set(value) <= required | optional,
        'invalid_standing_policy')
    require(type(value['schema']) is int and value['schema'] == 1, 'invalid_standing_policy')
    repositories = value['repositories']
    require(isinstance(repositories, list) and repositories and repositories == sorted(set(repositories))
            and all(isinstance(item, str) and re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', item)
                    for item in repositories), 'invalid_standing_policy')
    scope = value['engineering_scope']
    require(isinstance(scope, list) and scope and all(isinstance(item, dict)
            and set(item) == {'source', 'symbol'} and isinstance(item['source'], str)
            and isinstance(item['symbol'], str) for item in scope)
            and scope == sorted(scope, key=lambda item: (item['source'], item['symbol']))
            and len({(item['source'], item['symbol']) for item in scope}) == len(scope),
            'invalid_standing_policy')
    roles = value['model_roles']
    require(isinstance(roles, dict) and set(roles) == {'planner', 'engineer', 'reviewer'}
            and roles['planner'] == 'none'
            and all(isinstance(roles[name], str) and re.fullmatch(r'[a-f0-9]{64}', roles[name])
                    for name in ('engineer', 'reviewer')), 'invalid_standing_policy')
    privileges = value['execution_privileges']
    permitted_privileges = {'approved_verification', 'local_commit',
                             'trusted_host_docker_integration', 'independent_cloud_review'}
    require(isinstance(privileges, list) and all(isinstance(item, str) for item in privileges)
            and privileges == sorted(set(privileges))
            and {'approved_verification', 'local_commit'} <= set(privileges)
            and set(privileges) <= permitted_privileges, 'invalid_standing_policy')
    require(value['review_disclosure'] in ('local_only', 'approved_issue_scope_candidate_and_verification'),
            'invalid_standing_policy')
    limits = value['resource_limits']
    require(isinstance(limits, dict) and set(limits) == {
        'max_expected_tests', 'max_inference_calls', 'max_generated_tokens',
        'max_elapsed_seconds', 'max_prompt_bytes'}
        and all(type(number) is int and number > 0 for number in limits.values())
        and limits['max_inference_calls'] == 12 and limits['max_generated_tokens'] == 24000
        and limits['max_elapsed_seconds'] == 780 and limits['max_prompt_bytes'] == 14000,
        'invalid_standing_policy')
    verification_profiles = value.get('verification_profiles', [])
    require(isinstance(verification_profiles, list)
            and verification_profiles == sorted(verification_profiles, key=lambda item: digest(encode(item)))
            and len({digest(encode(item)) for item in verification_profiles}) == len(verification_profiles),
            'invalid_standing_policy')
    for profile in verification_profiles:
        require(isinstance(profile, dict), 'invalid_standing_policy')
        kind = profile.get('kind')
        common = {'kind', 'image', 'driver_sha256', 'expected_tests', 'import_root', 'module',
                  'source', 'inventory_driver_sha256', 'test_ids', 'regression_test_id', 'allowed_skips'}
        optional_profile = {'registry_fixtures'} if 'registry_fixtures' in profile else set()
        scoped = kind == 'python314-unittest-scoped'
        require(set(profile) == common | optional_profile |
                ({'integration_authority', 'symbol_replacement', 'review_on_reject'} if scoped else set())
                and kind in ('python314-unittest-nested-linux-windows-skips', 'python314-unittest-scoped'),
                'invalid_standing_policy')
        if optional_profile:
            from lite_literal_acceptance import registry_fixture_files
            registry_fixture_files(profile['registry_fixtures'])
        driver = PY314_REPOSITORY_DRIVER if scoped else PY314_WINDOWS_REPOSITORY_DRIVER
        inventory_driver = PY314_INVENTORY_DRIVER if scoped else PY314_WINDOWS_INVENTORY_DRIVER
        require(profile.get('image') == consumer.PY314_REPOSITORY_IMAGE
                and profile.get('driver_sha256') == digest(driver)
                and profile.get('inventory_driver_sha256') == digest(inventory_driver)
                and type(profile.get('expected_tests')) is int
                and 1 <= profile['expected_tests'] <= limits['max_expected_tests']
                and profile.get('allowed_skips') == LINUX_WINDOWS_SKIPS,
                'invalid_standing_policy')
        root = policy.validate_import_root(profile.get('import_root'))
        ids = profile.get('test_ids')
        require(root not in ('', '.') and isinstance(profile.get('module'), str)
                and profile['module'].isidentifier()
                and profile.get('source') == (Path(root) / (profile['module'] + '.py')).as_posix()
                and isinstance(ids, list) and all(isinstance(item, str) and 0 < len(item) <= 300
                                                  for item in ids)
                and ids == sorted(set(ids)) and len(ids) == profile['expected_tests']
                and profile.get('regression_test_id') in ids
                and set(LINUX_WINDOWS_SKIPS) <= set(ids), 'invalid_standing_policy')
        if scoped:
            require(profile.get('integration_authority') == 'trusted-local-operator-host-docker'
                    and profile.get('symbol_replacement') is True
                    and profile.get('review_on_reject') == 'stop'
                    and 'trusted_host_docker_integration' in privileges,
                    'invalid_standing_policy')
        else:
            require('trusted_host_docker_integration' not in privileges, 'invalid_standing_policy')
    require('trusted_host_docker_integration' not in privileges
            or any(item['kind'] == 'python314-unittest-scoped' for item in verification_profiles),
            'invalid_standing_policy')
    review_profiles = value.get('review_profiles', [])
    cloud_reviews = [{'kind': 'cloud', 'provider': provider, 'fresh_context': True,
                      'disclosure': 'approved_issue_scope_candidate_and_verification'}
                     for provider in CLOUD_REVIEWERS]
    cloud_review = cloud_reviews[0]
    require(isinstance(review_profiles, list) and len(review_profiles) <= len(cloud_reviews)
            and all(profile in cloud_reviews for profile in review_profiles)
            and len({profile['provider'] for profile in review_profiles}) == len(review_profiles),
            'invalid_standing_policy')
    if review_profiles:
        require(value['review_disclosure'] == cloud_review['disclosure']
                and 'independent_cloud_review' in privileges, 'invalid_standing_policy')
    else:
        require('independent_cloud_review' not in privileges, 'invalid_standing_policy')
    return value


def validate_standing_approval(receipt, fingerprint):
    require(isinstance(receipt, dict) and receipt.get('schema') == 1
            and receipt.get('kind') == 'interactive_owner_approval'
            and receipt.get('policy_sha256') == fingerprint
            and isinstance(receipt.get('operator'), dict)
            and type(receipt['operator'].get('uid')) is int
            and isinstance(receipt['operator'].get('name'), str)
            and isinstance(receipt.get('time'), str), 'standing_policy_approval_changed')
    return receipt


def standing_policy(home):
    owner, _ = document(home / 'policy.json')
    path = home / 'standing-policy.json'
    value, fingerprint = document(path)
    validate_standing_policy(value)
    require(owner.get('standing_policy_sha256') == fingerprint,
            'standing_policy_not_owner_approved')
    receipt, receipt_hash = document(home / 'standing-policy-approval.json')
    validate_standing_approval(receipt, fingerprint)
    require(owner.get('standing_policy_approval_sha256') == receipt_hash, 'standing_policy_approval_changed')
    return value, fingerprint, receipt_hash


def approve_standing_policy(home, candidate, runtime, value, confirm):
    """Explicitly pin a standing policy through the existing owner terminal gate."""
    validate_standing_policy(value)
    fingerprint = digest(encode(value) + b'\n')
    print(json.dumps({'standing_policy': value, 'policy_sha256': fingerprint}, indent=2), flush=True)
    require(confirm(fingerprint), 'owner_approval_denied')
    with lock(consumer.safe(home / 'state/consumer.lock'), 'consumer_busy'), \
            lock(home / 'state.lock', 'runtime_state_busy_retry'):
        identity, _ = Store(home).load('candidate', candidate)
        require(identity['source_sha256'] == runtime, 'runtime_snapshot_identity_changed')
        owner, _ = document(home / 'policy.json')
        _, current_hash = document(home / 'consumer.json')
        require(isinstance(owner, dict), 'invalid_owner_policy')
        require(owner.get('consumer_sha256') == current_hash, 'existing_consumer_approval_preserved')
        import pwd
        uid = os.getuid()
        require(uid == os.geteuid(), 'operator_identity_mismatch')
        atomic_json(home / 'standing-policy.json', value)
        receipt = {'schema': 1, 'kind': 'interactive_owner_approval',
                   'policy_sha256': fingerprint, 'operator': {'uid': uid, 'name': pwd.getpwuid(uid).pw_name},
                   'time': datetime.now(timezone.utc).isoformat()}
        atomic_json(home / 'standing-policy-approval.json', receipt)
        owner.update(standing_policy_sha256=fingerprint,
                     standing_policy_approval_sha256=digest((home / 'standing-policy-approval.json').read_bytes()))
        atomic_json(home / 'policy.json', owner)
    return fingerprint


def standing_mission_fits(policy_value, discovery, proposal):
    """Bind a mission to the narrow standing policy; caller uses interactive approval on exceptions."""
    validate_standing_policy(policy_value)
    capability_value = proposal['capability']
    spec = discovery['proposed_scope']['spec']
    review = capability_value['review']
    limits = policy_value['resource_limits']
    verification = capability_value.get('verification', {})
    if ('registry_fixtures' in verification) != ('registry_fixtures' in spec):
        return False
    if 'registry_fixtures' in verification and encode(verification['registry_fixtures']) != encode(
            spec['registry_fixtures']):
        return False
    base = (discovery['repository'] in policy_value['repositories']
            and {'source': spec['source'], 'symbol': spec['symbol']} in policy_value['engineering_scope']
            and capability_value['engineer_digest'] == policy_value['model_roles']['engineer']
            and capability_value.get('allow_local_commit') is True
            and verification.get('expected_tests', 0) <= limits['max_expected_tests'])
    if not base:
        return False
    legacy_fields = {
        'python311-unittest': {'kind', 'image', 'driver_sha256', 'expected_tests'},
        'python311-unittest-nested': {'kind', 'image', 'driver_sha256', 'expected_tests',
                                     'import_root', 'module', 'source'},
        'python314-unittest-nested': {'kind', 'image', 'driver_sha256', 'expected_tests',
                                     'import_root', 'module', 'source', 'inventory_driver_sha256',
                                     'test_ids', 'regression_test_id'},
    }
    legacy_verification = set(verification) == legacy_fields.get(verification.get('kind'))
    exact_verification = any(encode(verification) == encode(approved)
                             for approved in policy_value.get('verification_profiles', []))
    if not (legacy_verification or exact_verification):
        return False
    if review.get('kind') == 'cloud':
        exact_review = any(encode(review) == encode(approved)
                           for approved in policy_value.get('review_profiles', []))
        return (exact_verification and exact_review
                and 'independent_cloud_review' in policy_value['execution_privileges']
                and policy_value['review_disclosure'] == review.get('disclosure'))
    return (set(review) - {'model'} == {'digest', 'fresh_context', 'qualification', 'qualification_sha256'}
            and review.get('digest') == policy_value['model_roles']['reviewer']
            and review.get('kind') != 'cloud'
            and policy_value['review_disclosure'] == 'local_only')


def approve_enrollment(home, candidate, initial_discovery, initial_proposal, refresh, confirm):
    """Install a separately confirmed proposal under the owner's existing policy pin."""
    proposal_hash = digest(encode(initial_proposal))
    print(json.dumps({'discovery': initial_discovery, 'proposal': initial_proposal,
                      'proposal_sha256': proposal_hash}, indent=2, allow_nan=False), flush=True)
    standing = None
    if (home / 'standing-policy.json').exists():
        try:
            standing = standing_policy(home)
        except (OSError, ValueError):
            # A stale or malformed policy never grants authority; this mission
            # can proceed only through the ordinary explicit owner confirmation.
            standing = None
    auto_authorized = (standing is not None and standing_mission_fits(
        standing[0], initial_discovery, initial_proposal))
    if not auto_authorized:
        require(confirm(initial_proposal['capability_sha256']), 'owner_approval_denied')
    with lock(consumer.safe(home / 'state/consumer.lock'), 'consumer_busy'), \
            lock(home / 'state.lock', 'runtime_state_busy_retry'):
        identity, _ = Store(home).load('candidate', candidate)
        require(identity['source_sha256'] == initial_proposal['capability']['runtime'],
                'runtime_snapshot_identity_changed')
        discovery, proposal = refresh()
        require(discovery == initial_discovery and proposal == initial_proposal,
                'enrollment_proposal_changed')
        if auto_authorized:
            require(standing_policy(home) == standing, 'standing_policy_changed')
        Store(home).load('candidate', candidate, identity)
        directory = home / 'state' / 'enrollments' / proposal['proposal_id']
        consumer.safe(directory.parent).mkdir(parents=True, exist_ok=True)
        mission_id = proposal['capability'].get('mission_id')
        if mission_id is not None:
            for existing in directory.parent.iterdir():
                if not existing.is_dir() or not re.fullmatch(r'[a-f0-9]{64}', existing.name):
                    continue
                approval_path = existing / 'approval.json'
                require(approval_path.is_file(), 'enrollment_incomplete_requires_reconciliation')
                approval, _ = document(approval_path)
                require(isinstance(approval.get('capability'), dict), 'historical_approval_changed')
                if approval['capability'].get('mission_id') == mission_id:
                    require(existing == directory, 'mission_identity_already_used')
        owner, owner_hash = document(home / 'policy.json')
        current, current_hash = document(home / 'consumer.json')
        require(isinstance(owner, dict) and isinstance(current, dict), 'existing_consumer_approval_preserved')
        if not directory.exists():
            require(owner.get('consumer_sha256') == current_hash, 'existing_consumer_approval_preserved')
            if current:
                require(proposal['capability'].get('mission_id') is not None
                        and current.get('mission_id') != proposal['capability']['mission_id'],
                        'existing_consumer_approval_preserved')
                validate_capability(current, current['runtime'])
                require_resolved(home, current, current_hash)
            import pwd  # Linux-only owner approval; other workflows remain cross-platform.
            uid = os.getuid()
            require(uid == os.geteuid(), 'operator_identity_mismatch')
            receipt = {'schema': 1, 'proposal_sha256': proposal_hash, 'proposal_id': proposal['proposal_id'],
                       'capability_sha256': proposal['capability_sha256'],
                       'previous_policy_sha256': owner_hash, 'capability': proposal['capability']}
            if auto_authorized:
                receipt['enrollment_operator'] = {'uid': uid, 'name': pwd.getpwuid(uid).pw_name}
                receipt['enrolled_at'] = datetime.now(timezone.utc).isoformat()
                receipt['approval_provenance'] = {'kind': 'standing_policy',
                    'policy_sha256': standing[1], 'policy_approval_sha256': standing[2],
                    'mission_capability_sha256': proposal['capability_sha256']}
            else:
                receipt['operator'] = {'uid': uid, 'name': pwd.getpwuid(uid).pw_name}
                receipt['time'] = datetime.now(timezone.utc).isoformat()
            with TemporaryDirectory(prefix='.enrollment-', dir=directory.parent) as temporary:
                staging = Path(temporary) / 'bundle'
                staging.mkdir(mode=0o700)
                for name, data in proposal['documents'].items():
                    atomic_json(staging / (name + '.json'), data)
                    require(digest((staging / (name + '.json')).read_bytes())
                            == proposal['capability']['registries'][name]['sha256'], 'consumer_registry_changed')
                atomic_json(staging / 'proposal.json', proposal)
                atomic_json(staging / 'discovery.json', discovery)
                atomic_json(staging / 'approval.json', receipt)
                if auto_authorized:
                    (staging / 'standing-policy.json').write_bytes((home / 'standing-policy.json').read_bytes())
                    (staging / 'standing-policy-approval.json').write_bytes(
                        (home / 'standing-policy-approval.json').read_bytes())
                (staging / 'previous-policy.json').write_bytes((home / 'policy.json').read_bytes())
                (staging / 'previous-consumer.json').write_bytes((home / 'consumer.json').read_bytes())
                require(digest((staging / 'previous-policy.json').read_bytes()) == owner_hash
                        and digest((staging / 'previous-consumer.json').read_bytes()) == current_hash,
                        'owner_policy_changed')
                staging.rename(directory)
        else:
            require(proposal['capability'].get('mission_id') is not None,
                    'existing_consumer_approval_preserved')
            stored, _ = document(directory / 'proposal.json')
            old_discovery, _ = document(directory / 'discovery.json')
            receipt, _ = document(directory / 'approval.json')
            require(stored == proposal and old_discovery == discovery
                    and receipt.get('proposal_sha256') == proposal_hash
                    and receipt.get('capability') == proposal['capability']
                    and receipt.get('capability_sha256') == proposal['capability_sha256'],
                    'enrollment_recovery_changed')
            if auto_authorized:
                require(receipt.get('approval_provenance') == {'kind': 'standing_policy',
                        'policy_sha256': standing[1], 'policy_approval_sha256': standing[2],
                        'mission_capability_sha256': proposal['capability_sha256']},
                        'enrollment_recovery_changed')
        previous, previous_hash = document(directory / 'previous-policy.json')
        old, old_hash = document(directory / 'previous-consumer.json')
        require(isinstance(previous, dict) and isinstance(old, dict)
                and previous.get('consumer_sha256') == old_hash
                and receipt.get('previous_policy_sha256') == previous_hash,
                'enrollment_recovery_changed')
        for name, data in proposal['documents'].items():
            stored, stored_hash = document(directory / (name + '.json'))
            require(stored == data and stored_hash == proposal['capability']['registries'][name]['sha256'],
                    'consumer_registry_changed')
        expected_policy = {**previous, 'consumer_sha256': proposal['capability_sha256']}
        if proposal['capability'].get('mission_id') is not None:
            expected_policy['mission_approval_sha256'] = document(directory / 'approval.json')[1]
        require((owner == previous and current_hash in (old_hash, proposal['capability_sha256']))
                or (owner == expected_policy and current_hash == proposal['capability_sha256']),
                'enrollment_recovery_changed')
        if old:
            require_resolved(home, old, old_hash)
        if current_hash == old_hash:
            atomic_json(home / 'consumer.json', proposal['capability'])
            require(digest((home / 'consumer.json').read_bytes()) == proposal['capability_sha256'],
                    'consumer_capability_changed')
        if owner == previous:
            atomic_json(home / 'policy.json', expected_policy)
        return receipt


def interactive_confirmation(capability_hash):
    require(sys.stdin.isatty() and sys.stdout.isatty(), 'interactive_owner_terminal_required')
    with open('/dev/tty', 'r', encoding='utf-8') as terminal_in, \
            open('/dev/tty', 'w', encoding='utf-8') as terminal_out:
        # The engine binds the decision to this exact digest; the owner confirms it on
        # their own terminal, which agents cannot type into.
        terminal_out.write('\nDecision sha256: ' + capability_hash +
                           '\nApprove this decision? Type y to approve; anything else denies: ')
        terminal_out.flush()
        return terminal_in.readline().strip().lower() in ('y', 'yes')


def proposed_scope(args):
    fields = ('scope_source', 'scope_symbol', 'scope_test', 'requirement', 'test_requirement',
              'regression_args', 'regression_baseline', 'regression_expected', 'compatibility')
    supplied = [getattr(args, name) for name in fields]
    dependencies = getattr(args, 'runtime_dependency', [])
    require(not args.scope_file or (not any(value is not None for value in supplied) and not dependencies),
            'conflicting_scope_inputs')
    if args.scope_file:
        return document(args.scope_file)[0]
    if not any(value is not None for value in supplied) and not dependencies:
        return None
    require(all(value is not None for value in supplied), 'scope_inputs_missing')
    result = {'source': args.scope_source, 'symbol': args.scope_symbol, 'test': args.scope_test,
            'context': [], 'selector': policy.LITERAL_SELECTOR, 'requirement': args.requirement,
            'test_requirement': args.test_requirement, 'attempts_per_task': 2,
            'import_root': Path(args.scope_source).parent.as_posix(), 'module': Path(args.scope_source).stem,
            'regression': {'args': lite.strict_json(args.regression_args),
                           'baseline': lite.strict_json(args.regression_baseline),
                           'expected': lite.strict_json(args.regression_expected)},
            'compatibility': lite.strict_json(args.compatibility)}
    if dependencies:
        result['runtime_dependencies'] = dependencies
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=('run', 'run-status', 'resume', 'integrate', 'review-submit', 'resolve', 'reconcile-integration', 'hybrid-prepare', 'hybrid-continue', 'diagnose', 'standing-policy-approve', 'enroll-propose', 'enroll-approve',
                                              'external-propose', 'external-approve', 'external-resume', 'external-status', 'external-integrate'))
    parser.add_argument('url', nargs='?')
    parser.add_argument('--home', type=Path, required=True)
    parser.add_argument('--runtime', required=True)
    parser.add_argument('--repository-root', type=Path)
    parser.add_argument('--local-requirement', type=Path)
    parser.add_argument('--scope-file', type=Path)
    parser.add_argument('--standing-policy', type=Path)
    parser.add_argument('--mission-id')
    parser.add_argument('--resolution', choices=('accepted', 'abandoned'))
    parser.add_argument('--attempt-id')
    parser.add_argument('--continuation-sha256')
    parser.add_argument('--runtime-dependency', action='append', default=[])
    parser.add_argument('--python314-inventory', type=Path)
    parser.add_argument('--allow-linux-windows-test-skips', action='store_true')
    parser.add_argument('--scoped-verification', action='store_true')
    parser.add_argument('--expected-tests', type=int)
    parser.add_argument('--review-qualification', type=Path)
    parser.add_argument('--cloud-review', action='store_true')
    parser.add_argument('--cloud-reviewer', choices=CLOUD_REVIEWERS,
                        help='cloud review provider (implies --cloud-review; default codex)')
    parser.add_argument('--engineer-model', help='local Ollama tag of the engineer (default: pinned)')
    parser.add_argument('--fallback-model', help='local Ollama tag of the fallback engineer (default: none)')
    parser.add_argument('--reviewer-model', help='local Ollama tag of the qualified local reviewer')
    parser.add_argument('--review-file', type=Path)
    parser.add_argument('--docker', type=Path)
    parser.add_argument('--gitleaks', type=Path)
    parser.add_argument('--author-name')
    parser.add_argument('--author-email')
    parser.add_argument('--candidate')
    parser.add_argument('--execute-trusted-integration', action='store_true')
    parser.add_argument('--delivery-commit')
    parser.add_argument('--review-report', type=Path)
    parser.add_argument('--proposal-sha256')
    parser.add_argument('--request-sha256')
    parser.add_argument('--intervention', type=Path)
    for flag in ('scope-source', 'scope-symbol', 'scope-test', 'requirement',
                 'test-requirement', 'regression-args', 'regression-baseline',
                 'regression-expected', 'compatibility'):
        parser.add_argument('--' + flag)
    args = parser.parse_args()
    try:
        if args.operation == 'standing-policy-approve':
            require(args.candidate is not None and args.standing_policy is not None, 'standing_policy_inputs_missing')
            value = document(args.standing_policy)[0]
            fingerprint = approve_standing_policy(args.home, args.candidate, args.runtime, value,
                                                  interactive_confirmation)
            print(json.dumps({'status': 'approved', 'policy_sha256': fingerprint}))
            return 0
        if args.operation == 'diagnose':
            return diagnose(args.home, args.runtime)
        if args.operation in ('enroll-propose', 'enroll-approve'):
            require(args.repository_root is not None and bool(args.url) != bool(args.local_requirement),
                    'enrollment_inputs_missing_or_conflicting')
            if args.cloud_reviewer:
                args.cloud_review = args.cloud_reviewer
            models = {role: name for role, name in (('fallback', args.fallback_model),
                                                    ('reviewer', args.reviewer_model)) if name}
            scope = proposed_scope(args)
            inventory = document(args.python314_inventory)[0] if args.python314_inventory else None
            discovery = enrollment_proposal(args.repository_root, args.url, args.runtime, scope,
                                            args.local_requirement, inventory, args.allow_linux_windows_test_skips,
                                            args.scoped_verification, args.engineer_model)
            capability_inputs = (args.expected_tests, args.review_qualification, args.docker,
                                 args.gitleaks, args.author_name, args.author_email)
            if args.cloud_review or any(value is not None for value in capability_inputs):
                require(all(value is not None for value in (args.expected_tests, args.docker,
                        args.gitleaks, args.author_name, args.author_email)) and
                        (args.cloud_review != (args.review_qualification is not None)),
                        'capability_inputs_missing')
                require(args.mission_id is not None, 'mission_identity_required')
                proposal = capability_proposal(discovery, args.home, *capability_inputs,
                                               cloud_review=args.cloud_review, mission_id=args.mission_id,
                                               models=models)
                if args.operation == 'enroll-approve':
                    require(args.candidate is not None, 'candidate_required')
                    def refresh():
                        refreshed_scope = proposed_scope(args)
                        refreshed_inventory = document(args.python314_inventory)[0] if args.python314_inventory else None
                        fresh = enrollment_proposal(args.repository_root, args.url, args.runtime, refreshed_scope,
                                                    args.local_requirement, refreshed_inventory,
                                                    args.allow_linux_windows_test_skips, args.scoped_verification,
                                                    args.engineer_model)
                        return fresh, capability_proposal(fresh, args.home, *capability_inputs,
                                                          cloud_review=args.cloud_review, mission_id=args.mission_id,
                                                          models=models)
                    receipt = approve_enrollment(args.home, args.candidate, discovery, proposal,
                                                 refresh, interactive_confirmation)
                    print(json.dumps({'status': 'approved', 'proposal_id': receipt['proposal_id'],
                                      'capability_sha256': receipt['capability_sha256']}))
                    return 0
                discovery['capability_proposal'] = proposal
            else:
                require(args.operation != 'enroll-approve', 'capability_inputs_missing')
            print(json.dumps(discovery, allow_nan=False))
            return 0
        if not args.url:
            raise ValueError('issue_url_required')
        require(args.operation == 'run-status' or args.mission_id is None, 'historical_mission_read_only')
        active, _ = document(args.home / 'consumer.json') if (args.home / 'consumer.json').exists() else ({}, None)
        historical = args.operation == 'run-status' and args.mission_id is not None
        selected = (None if args.mission_id == 'legacy' else args.mission_id) if historical else active.get('mission_id')
        if historical:
            # The currently approved coordinator inspects the original runtime's
            # receipts; never execute a historical, merely installed snapshot.
            capability(args.home, args.runtime)
            identity_probe = IssueRun(args.home, args.url, args.runtime, selected)
            original, _ = document(identity_probe.directory / 'state.json')
            run = IssueRun(args.home, args.url, original['runtime'], selected, historical=True)
        else:
            # Owner-driven reconciliation can resolve an older active capability
            # using this coordinator without executing its retired source.
            mission_runtime = active.get('runtime', args.runtime) if args.operation in (
                'resolve', 'reconcile-integration') else args.runtime
            run = IssueRun(args.home, args.url, mission_runtime, selected)
        if args.continuation_sha256 is not None:
            require((args.operation in ('resolve', 'reconcile-integration') or historical)
                    and run.mission_id is None,
                    'external_continuation_legacy_only')
            external_run(run, args.continuation_sha256)
        if args.operation == 'hybrid-prepare':
            result = prepare_hybrid_handoff(run)
            print(json.dumps(result, allow_nan=False))
            return 0
        if args.operation == 'hybrid-continue':
            require(args.request_sha256 is not None and args.intervention is not None,
                    'hybrid_inputs_missing')
            result = continue_hybrid(run, args.request_sha256, args.intervention)
            print(json.dumps({key: item for key, item in result.items() if key != 'worktree'}, allow_nan=False))
            return 0 if result['status'] in ('AWAITING_CLOUD_REVIEW', 'SCOPED_VERIFIED',
                                              'READY_FOR_INTEGRATION') else 1
        if args.operation == 'resolve':
            result = resolve_mission(run, args.resolution, interactive_confirmation)
            print(json.dumps({'status': 'resolved', 'resolution': result['resolution']}))
            return 0
        if args.operation == 'reconcile-integration':
            result = reconcile_integration(run, args.attempt_id, interactive_confirmation)
            print(json.dumps({'status': 'reconciled', 'attempt': result['attempt']}))
            return 0
        if args.operation in ('external-propose', 'external-approve'):
            require(args.delivery_commit is not None and args.review_report is not None,
                    'external_inputs_missing')
            proposal = external_proposal(run, args.delivery_commit, args.review_report)
            if args.operation == 'external-approve':
                fingerprint = external_approve(run, proposal, interactive_confirmation)
                print(json.dumps({'status': 'approved', 'proposal_sha256': fingerprint}))
            else:
                print(json.dumps({'status': 'proposal_only', 'authority': 'none',
                                  'proposal_sha256': digest(encode(proposal) + b'\n'),
                                  'proposal': proposal}))
            return 0
        if args.operation in ('external-resume', 'external-status', 'external-integrate'):
            require(isinstance(args.proposal_sha256, str), 'external_proposal_invalid')
            if args.operation == 'external-resume':
                result = external_resume(run, args.proposal_sha256)
            else:
                external_run(run, args.proposal_sha256)
                if args.operation == 'external-integrate':
                    require(args.execute_trusted_integration, 'trusted_integration_authorization_required')
                    result = trusted_integration(run)
                else:
                    result = run.status()
        elif args.operation == 'resume':
            result = advance_issue(run, args.review_file)
        elif args.operation == 'review-submit':
            require(args.review_file is not None, 'cloud_review_missing')
            result = submit_cloud_review(run, args.review_file)
        elif args.operation == 'integrate':
            require(args.execute_trusted_integration, 'trusted_integration_authorization_required')
            result = trusted_integration(run)
        else:
            result = run.status() if args.operation == 'run-status' else progress_issue(run)
        # An admitted plan is never reported as delivered.
        print(json.dumps({key: item for key, item in result.items() if key != 'worktree'}, allow_nan=False))
        return 0 if result['status'] in ('HANDOFF_PREPARED', 'AWAITING_CLOUD_REVIEW',
                                         'SCOPED_VERIFIED', 'READY_FOR_INTEGRATION') else 1
    except KeyboardInterrupt:
        print(json.dumps({'status': 'interrupted', 'reason': 'effect_requires_reconciliation'}))
        return 130
    except (ValueError, OSError, KeyError, TypeError, Blocked, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, (ValueError, Blocked)) and str(exc).isidentifier() else 'consumer_state_invalid'
        print(json.dumps({'status': 'BLOCKED', 'reason': reason}))
        return 1


if __name__ == '__main__':
    sys.exit(main())
