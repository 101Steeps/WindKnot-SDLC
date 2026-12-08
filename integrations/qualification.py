"""Thin adapter over WindKnot's retained, revalidated IssueRun evidence."""
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
from contextlib import contextmanager


SHA256 = re.compile(r'[a-f0-9]{64}')
CHECK_ID = re.compile(r'[a-z][a-z0-9_-]{0,63}')

TRUSTED_MODULE_SHA256 = {
    'windknot_verification.py': '355d21ec1d0b8739a5743d63e7d89df552e4a91c0efe1338115a58d3a13cbd03',
    'lite_hybrid.py': '2a340a65be96fda2daa3555954eb63f86f1e19babe7c8d6455fdb3273e1488ec',
    'lite_literal_acceptance.py': '7bd40294741c996648ba62020e4a8503f593bbd6440ce0eb3402dac4e73763d3',
    'lite_mission.py': '5bc9afee86ed26b5d377928ece4735d23b14b1577e8a4004af727432870f6bc7',
    'lite_opencode_consumer.py': 'bc7b692bfd1bb542ed11bfe0fdf3fe7f2618b4177597a7395fd919f756609846',
    'lite_opencode_github.py': 'b954c99c8ba27756324f9f85847b475d95bb7829f1282832670e8229cb99dd0e',
    'lite_opencode_policy.py': 'acef929d89e31df54ff8465b005f098e6e2c9c9df088616ff0ec2cf92a753930',
    'lite_opencode_workflow.py': '4554f1a5e3988cbfefbf3bcc85aaa55e21baaf5003db41b805ecde9c0923df6e',
    'lite_profiles.py': 'a7d649d82afc341c9bda2d9596c8ed7408eb244db2abb958ad7e5cded0d2e091',
    'lite_usage.py': '62d4310d33cfc8a55825ddea54121c45693ee548abb0405aa117c33fae8e63c0',
    'lite_codex_usage.py': '7918570044b3d7773eef3c780bca9d4635c20cee5cfad41640d29b2827d95b91',
    'lite_usage_primitives.py': '52a8a36fa7b9753ce81f5a5d1a68c0335f6b05acfc52b4741b88c416c1e9627f',
    'pragmatic_admission.py': '37fd8e0ae41ce1dfba81d35c3bd48c9d51ec8ac7427e0383c1f556669e6141ba',
    'windknot_store.py': 'e24918f7d19a06ae637e3a0ed21c2e9f597ee0c9703c8c312a92266603a34a2f',
}


def _verify_trusted_bundle(scripts):
    """Check the complete owner-pinned verifier bundle before importing code."""
    scripts = Path(scripts)
    try:
        root_info = scripts.lstat()
        _require(stat.S_ISDIR(root_info.st_mode)
                and not getattr(root_info, 'st_file_attributes', 0)
                & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0),
                'qualification_runtime_bundle_invalid')
        entries = list(os.scandir(scripts))
        _require({entry.name for entry in entries} == set(TRUSTED_MODULE_SHA256),
                'qualification_runtime_bundle_invalid')
        for entry in entries:
            expected = TRUSTED_MODULE_SHA256[entry.name]
            info = entry.stat(follow_symlinks=False)
            _require(stat.S_ISREG(info.st_mode)
                    and not getattr(info, 'st_file_attributes', 0)
                    & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
                    and info.st_size <= 1_000_000,
                    'qualification_runtime_bundle_invalid')
            raw = Path(entry.path).read_bytes()
            _require(_digest(raw) == expected, 'qualification_runtime_bundle_invalid')
    except (OSError, ValueError, TypeError):
        raise ValueError('qualification_runtime_bundle_invalid') from None


def _require(condition, reason='qualification_evidence_missing_or_stale'):
    if not condition:
        raise ValueError(reason)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


@contextmanager
def _trusted_modules(scripts, *, verify_bundle=True):
    """Load verifier modules only from the installed trusted runtime scripts."""
    scripts = Path(scripts)
    if verify_bundle:
        _verify_trusted_bundle(scripts)
    scripts = scripts.resolve(strict=True)
    names = {path.stem for path in scripts.glob('*.py') if path.name != '__init__.py'}
    previous = {name: sys.modules.pop(name, None) for name in names}
    sys.path.insert(0, str(scripts))
    try:
        yield
        for name in names:
            module = sys.modules.get(name)
            if module is not None and getattr(module, '__file__', None):
                _require(Path(module.__file__).resolve().is_relative_to(scripts))
    finally:
        for name in names:
            sys.modules.pop(name, None)
        sys.modules.update({name: module for name, module in previous.items() if module is not None})
        if sys.path and sys.path[0] == str(scripts):
            sys.path.pop(0)


def build_checks(required_checks, state, context, provenance):
    """Project only exact named, already-validated records into the Runtime receipt."""
    _require(isinstance(required_checks, list) and required_checks
             and all(isinstance(name, str) and CHECK_ID.fullmatch(name) for name in required_checks)
             and len(set(required_checks)) == len(required_checks))
    verification = state.get('verification')
    rows = verification.get('checks') if isinstance(verification, dict) else None
    _require(isinstance(rows, list))
    by_name = {}
    for row in rows:
        _require(isinstance(row, dict) and isinstance(row.get('check'), str)
                 and row['check'] not in by_name and type(row.get('exit_code')) is int
                 and row['exit_code'] == 0 and type(row.get('tests')) is int and row['tests'] > 0
                 and all(isinstance(row.get(field), str) and SHA256.fullmatch(row[field])
                         for field in ('stdout_sha256', 'stderr_sha256')))
        by_name[row['check']] = row
    security = state.get('security')
    _require(isinstance(security, dict) and security.get('scan') == 'pass'
             and security.get('history_scan') == 'pass'
             and all(isinstance(security.get(field), str) and SHA256.fullmatch(security[field])
                     for field in ('diff_sha256', 'rules_sha256', 'stdout_sha256', 'stderr_sha256')))
    _require(isinstance(context, dict)
             and all(isinstance(context.get(field), str) and SHA256.fullmatch(context[field])
                     for field in ('security_sha256', 'provenance_sha256', 'review_evidence_sha256'))
             and isinstance(context.get('reviewer_context'), str)
             and isinstance(context.get('implementer_context'), str)
             and context['reviewer_context'] != context['implementer_context']
             and context.get('verification_sha256') == _digest(_encode(verification))
             and context['security_sha256'] == _digest(_encode(security)))
    _require(isinstance(provenance, dict) and provenance.get('execution') == 'executable_pass'
             and provenance.get('candidate_sha256') == state.get('candidate_sha256')
             and context['provenance_sha256'] == _digest(_encode(provenance)))
    checks = {}
    for name in required_checks:
        if name == 'security':
            evidence = context['security_sha256']
        elif name == 'provenance':
            evidence = context['provenance_sha256']
        elif name == 'independent_review':
            evidence = context['review_evidence_sha256']
        else:
            row = by_name.get(name)
            if name == 'unittest':
                row = by_name.get('repository')
            if name == 'unittest' and row is None:
                # The scoped profile's trusted host/Docker integration is the
                # authoritative full-suite run when no repository row exists.
                # IssueRun.status has already revalidated its exact commit, tree,
                # capability and integration artifact before this projection.
                integration_hash = state.get('integration_sha256')
                _require(state.get('status') == 'READY_FOR_INTEGRATION'
                         and isinstance(integration_hash, str)
                         and SHA256.fullmatch(integration_hash)
                         and context.get('candidate_sha256') == state.get('candidate_sha256')
                         and context.get('commit') == state.get('commit')
                         and context.get('tree') == state.get('expected_tree'))
                evidence = _digest(_encode({'verification_sha256': context['verification_sha256'],
                                            'integration_sha256': integration_hash}))
                checks[name] = {'outcome': 'pass', 'evidence_sha256': evidence}
                continue
            _require(row is not None)
            evidence = _digest(_encode({'verification_sha256': context.get('verification_sha256'),
                                        'check': row}))
        check = {'outcome': 'pass', 'evidence_sha256': evidence}
        if name == 'independent_review':
            check.update(reviewer='review-context:' + context['reviewer_context'],
                         implementer='engineering-run:' + context['implementer_context'])
        checks[name] = check
    _require(set(checks) == set(required_checks) and all(SHA256.fullmatch(x['evidence_sha256']) for x in checks.values()))
    return checks


def verify(request):
    """Return a receipt only from the exact approved runtime and current IssueRun."""
    _require(isinstance(request, dict)
             and request.keys() == {'schema', 'mode', 'identity', 'source', 'policy_sha256', 'required_checks'}
             and type(request.get('schema')) is int and request['schema'] == 1
             and request.get('mode') in ('test', 'update')
             and isinstance(request.get('identity'), dict)
             and isinstance(request.get('source'), str)
             and isinstance(request.get('policy_sha256'), str)
             and SHA256.fullmatch(request['policy_sha256']))
    candidate_source = Path(request['source']).resolve(strict=True)
    trusted_scripts = Path(__trusted_scripts__)
    _verify_trusted_bundle(trusted_scripts)
    home = Path(__file__).resolve().parent.parent
    policy_path = home / 'policy.json'
    policy_bytes = policy_path.read_bytes()
    _require(_digest(policy_bytes) == request['policy_sha256'])
    # Load the deterministic coordinator functions from this exact runtime snapshot.
    spec = importlib.util.spec_from_file_location(
        '_windknot_qualification_verification', trusted_scripts / 'windknot_verification.py')
    _require(spec is not None and spec.loader is not None)
    try:
        with _trusted_modules(trusted_scripts):
            verification = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(verification)
            identity = request['identity']
            verified_identity, verified_source = verification.Store(home).load(
                'candidate', identity.get('commit'), identity)
            _require(verified_identity == identity and candidate_source == verified_source.resolve())
            owner_policy, owner_policy_sha = verification.document(policy_path)
            _require(owner_policy_sha == request['policy_sha256']
                     and request['required_checks'] == sorted(set(owner_policy['required_checks']) | {
                         'security', 'provenance', 'independent_review'}))
            runtime = identity.get('source_sha256')
            capability, capability_sha = verification.capability(home, runtime)
            issue_url = verification.active_issue(capability)
            run = verification.IssueRun(home, issue_url, runtime, capability.get('mission_id'))
            state = run.status()
            _require(state.get('status') in ('SCOPED_VERIFIED', 'READY_FOR_INTEGRATION')
                     and state.get('runtime') == runtime
                     and state.get('capability_sha256') == capability_sha
                     and state.get('qualification_context_sha256'))
            binding = verification.validate_qualification_context(run, state, capability)
            _require(binding.get('review_profile_sha256') == _digest(verification.consumer.encode(capability['review'])))
            _require(capability['review'].get('kind') != 'cloud')
            with verification.configuration(home, capability):
                task, receipt, _ = verification.revalidate_scoped_candidate(run, capability, state)
                provenance = verification.lite.resume(state['provenance_run'])
            _require(binding.get('issue_url') == issue_url
                     and binding.get('requirements_sha256') == state['admission']['requirements_sha256']
                     and binding.get('scope_sha256') == _digest(verification.consumer.encode(task.spec))
                     and binding.get('candidate_sha256') == receipt.get('candidate_sha256')
                     and binding.get('provenance_run') == receipt.get('run_id')
                     and binding.get('verification_sha256') == _digest(verification.consumer.encode(state['verification']))
                     and binding.get('security_sha256') == _digest(verification.consumer.encode(state['security'])))
            checks = build_checks(request['required_checks'], state, binding, provenance)
            return {'schema': 1, 'identity': identity, 'policy_sha256': request['policy_sha256'], 'checks': checks}
    except Exception:
        raise ValueError('qualification_evidence_missing_or_stale') from None
