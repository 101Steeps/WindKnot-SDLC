"""Explicit, bounded Codex intervention for an existing scoped candidate."""
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import sys
from datetime import datetime, timezone

import lite_mission as lite
import lite_profiles as bound
import lite_opencode_consumer as consumer
from windknot_store import encode
from lite_profiles import require


PACKAGE_LIMIT = 65536
INTERVENTION_LIMIT = 16384
MAX_HANDOFFS = 1
MAX_LOCAL_FOLLOWUP_CALLS = 1
MAX_CODEX_OUTPUT_TOKENS = 4096


def _safe(path):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        if part.exists() or part.is_symlink():
            require(not bound.link(part), 'hybrid_path_linked')
    return path


def _read(path, limit):
    path = _safe(path)
    require(path.is_file() and path.stat().st_size <= limit, 'hybrid_evidence_invalid')
    data = path.read_bytes()
    require(len(data) <= limit, 'hybrid_evidence_invalid')
    return data


def _hash(value):
    return re.fullmatch(r'[a-f0-9]{64}', value or '') is not None


def _package_path(fingerprint):
    require(_hash(fingerprint), 'hybrid_request_invalid')
    return _safe(lite.STORE / '_hybrid' / fingerprint)


def prepare(run_id, authority, verification, failure_directory, compatibility):
    """Persist a compact package bound to the latest sealed failed candidate."""
    receipt = lite.resume(run_id)
    require(receipt.get('schema_version') == 2 and receipt.get('status') == 'static_candidate'
            and receipt.get('execution') == 'executable_fail'
            and receipt.get('candidate_sha256'), 'hybrid_candidate_not_failed')
    require(isinstance(authority, dict) and set(authority) == {
        'mission_id', 'capability_sha256', 'approval_sha256', 'standing_policy_sha256'}
        and isinstance(authority['mission_id'], str) and authority['mission_id']
        and all(_hash(authority[key]) for key in ('capability_sha256', 'approval_sha256'))
        and (authority['standing_policy_sha256'] is None or _hash(authority['standing_policy_sha256'])),
        'hybrid_authority_invalid')
    require(isinstance(verification, dict) and verification.get('candidate_sha256') == receipt['candidate_sha256']
            and len(encode(verification)) <= 16384, 'hybrid_failure_evidence_invalid')
    root = lite.STORE / run_id
    policy_raw = _read(root / 'mission.json', 65536)
    policy = lite.strict_json(policy_raw.decode('utf-8'))
    require(lite.sha(policy_raw) == receipt['policy_sha256']
            and policy['mission_id'] == receipt['mission_id']
            and policy['change_id'] == receipt['change_id'], 'hybrid_parent_changed')
    result_raw = _read(root / 'results.json', 65536)
    sealed_result = lite.strict_json(result_raw.decode())
    require(lite.sha(result_raw) != ''
            and {key: value for key, value in sealed_result.items() if key != 'execution'} == {
                key: value for key, value in receipt.items() if key != 'execution'},
            'hybrid_parent_changed')
    execution = bound.read_execution(root / 'execution.json', receipt, policy['consumer_root'])
    require(execution['state'] == 'executable_fail' and execution['exit_code'] > 0,
            'hybrid_failure_evidence_invalid')
    patch = _read(root / 'candidate.patch', INTERVENTION_LIMIT)
    require(lite.sha(patch) == receipt['candidate_sha256'], 'hybrid_parent_changed')
    files = bound.verify_bound(root, policy, {key: value for key, value in receipt.items()
                                              if key != 'execution'})
    tasks = {task['id']: task for task in policy['tasks']}
    task = tasks[receipt['tasks'][-1]['id']]
    production = [(name, scope) for name, scope in task['allowed_edits'].items()
                  if scope['role'] == 'production' and scope['operation'] == 'modify']
    require(len(production) == 1 and len(production[0][1].get('symbols', [])) == 1,
            'hybrid_scope_not_single_symbol')
    source, scope = production[0]
    function = scope['symbols'][0]
    context = bound.edit_context(task, files)
    regression = {key: task[key] for key in ('requirement', 'invariants', 'failure') if key in task}
    failure_proof = {'run_id': run_id, 'candidate_sha256': receipt['candidate_sha256'],
                     'selector_id': execution['selector_id'], 'driver_sha256': execution['driver_sha256'],
                     'image': execution['image'], 'exit_code': execution['exit_code'],
                     'stderr_sha256': execution['stderr_sha256']}
    package = {'schema': 1, 'kind': 'windknot_codex_handoff',
               'authority': authority, 'mission_id': receipt['mission_id'],
               'change_id': receipt['change_id'], 'parent': {
                   'run_id': run_id, 'policy_sha256': receipt['policy_sha256'],
                   'candidate_sha256': receipt['candidate_sha256'],
                   'candidate_inventory': receipt['candidate_inventory']},
               'approved_scope': {'path': source, 'symbol': function,
                                  'base_sha256': receipt['candidate_inventory'][source]},
               'requirement': regression,
               'verification': verification,
               'candidate_function': context[source]['exact_function_text'][0],
               'verification_failure': failure_proof,
               'compatibility': compatibility,
               'budget': {'codex_handoffs': MAX_HANDOFFS, 'codex_output_tokens': MAX_CODEX_OUTPUT_TOKENS,
                          'patch_bytes': INTERVENTION_LIMIT,
                          'local_followup_calls': MAX_LOCAL_FOLLOWUP_CALLS},
               'continuation_task_id': run_id[:48] + '-hybrid-01',
               'response_contract': {'task_id': run_id[:48] + '-hybrid-01',
                                     'status': 'proposal', 'edits': [{'path': source,
                                     'operation': 'replace', 'new': 'complete approved function'}]}}
    encoded = bound.core.strict_json(json.dumps(package, sort_keys=True, separators=(',', ':')))
    raw = encode(encoded) + b'\n'
    require(len(raw) <= PACKAGE_LIMIT, 'hybrid_package_too_large')
    fingerprint = lite.sha(raw)
    location = _package_path(fingerprint)
    location.mkdir(parents=True, exist_ok=True)
    request = location / 'request.json'
    if request.exists():
        require(_read(request, PACKAGE_LIMIT) == raw, 'hybrid_request_changed')
    else:
        consumer.save_new(request, raw)
    return {'status': 'prepared', 'authority': 'none', 'request_sha256': fingerprint,
            'package': package, 'package_path': str(request)}


def validate_package(fingerprint):
    path = _package_path(fingerprint) / 'request.json'
    raw = _read(path, PACKAGE_LIMIT)
    require(lite.sha(raw) == fingerprint, 'hybrid_request_changed')
    value = lite.strict_json(raw.decode('utf-8'))
    require(isinstance(value, dict) and value.get('schema') == 1
            and value.get('kind') == 'windknot_codex_handoff'
            and value.get('budget') == {'codex_handoffs': MAX_HANDOFFS,
                'codex_output_tokens': MAX_CODEX_OUTPUT_TOKENS, 'patch_bytes': INTERVENTION_LIMIT,
                'local_followup_calls': MAX_LOCAL_FOLLOWUP_CALLS}, 'hybrid_request_changed')
    return value


def _approval_path(fingerprint):
    return _package_path(fingerprint) / 'approval.json'


def scope_symbol(task, path):
    scope = task.get('allowed_edits', {}).get(path, {})
    symbols = scope.get('symbols', [])
    return symbols[0] if len(symbols) == 1 else None


def approve(fingerprint, intervention_path, confirm):
    """Use WindKnot's terminal confirmation contract for this exact handoff."""
    package = validate_package(fingerprint)
    intervention = _read(intervention_path, INTERVENTION_LIMIT)
    try:
        decoded = lite.strict_json(intervention.decode('utf-8'))
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError('hybrid_intervention_invalid') from None
    require(isinstance(decoded, dict) and decoded.get('task_id') == package['continuation_task_id']
            and decoded.get('status') == 'proposal', 'hybrid_intervention_invalid')
    validate_response(fingerprint, intervention)
    response_sha = lite.sha(intervention)
    approval = {'schema': 1, 'kind': 'interactive_owner_approval',
                'request_sha256': fingerprint, 'candidate_sha256': package['parent']['candidate_sha256'],
                'intervention_sha256': response_sha,
                'capability_sha256': package['authority']['capability_sha256'],
                'mission_id': package['authority']['mission_id'],
                'budget': package['budget']}
    approval_digest = lite.sha(encode(approval) + b'\n')
    print(json.dumps({'handoff': package, 'intervention': decoded, 'intervention_sha256': response_sha,
                      'approval_sha256': approval_digest}, indent=2, allow_nan=False), flush=True)
    require(confirm(approval_digest), 'owner_approval_denied')
    import pwd
    receipt = {**approval, 'approval_sha256': approval_digest,
               'operator': {'uid': os.getuid(), 'name': pwd.getpwuid(os.getuid()).pw_name},
               'time': datetime.now(timezone.utc).isoformat()}
    path = _approval_path(fingerprint)
    raw = encode(receipt) + b'\n'
    if path.exists():
        require(_read(path, 16384) == raw, 'hybrid_approval_conflict')
    else:
        consumer.save_new(path, raw)
    return receipt


def validate_response(fingerprint, intervention):
    """Check exact parent bytes and approved symbol before asking the owner."""
    package = validate_package(fingerprint)
    raw = intervention if isinstance(intervention, bytes) else _read(intervention, INTERVENTION_LIMIT)
    require(len(raw) <= INTERVENTION_LIMIT, 'hybrid_intervention_invalid')
    value = lite.strict_json(raw.decode('utf-8'))
    require(isinstance(value, dict) and value.get('task_id') == package['continuation_task_id']
            and value.get('status') == 'proposal', 'hybrid_intervention_invalid')
    parent_run = package['parent']['run_id']
    receipt = lite.resume(parent_run)
    require(receipt.get('execution') == 'executable_fail'
            and receipt.get('candidate_sha256') == package['parent']['candidate_sha256'],
            'hybrid_parent_changed')
    parent_root = lite.STORE / parent_run
    policy_raw = _read(parent_root / 'mission.json', 65536)
    policy = lite.strict_json(policy_raw.decode('utf-8'))
    require(lite.sha(policy_raw) == package['parent']['policy_sha256'], 'hybrid_parent_changed')
    task = next(task for task in policy['tasks'] if task['id'] == receipt['tasks'][-1]['id'])
    task = deepcopy(task)
    task['id'] = package['continuation_task_id']
    task['symbol_replacement'] = True
    for name, scope in task['allowed_edits'].items():
        if scope['operation'] == 'modify':
            scope['base_sha256'] = receipt['candidate_inventory'][name]
    files = bound.verify_bound(parent_root, policy,
        {key: item for key, item in receipt.items() if key != 'execution'})
    updated, edits = bound.proposal(raw.decode('utf-8'), task, files, task['allowed_edits'])
    require(updated != files and edits, 'hybrid_candidate_unchanged')
    source, symbol = package['approved_scope']['path'], package['approved_scope']['symbol']
    require(set(edits) == {source} and edits[source]['role'] == 'production'
            and scope_symbol(task, source) == symbol, 'hybrid_scope_expanded')
    return {'intervention_sha256': lite.sha(raw), 'edits': edits,
            'candidate_sha256': lite.sha(bound.render_patch(files, updated))}


def validate_approval(fingerprint, receipt, intervention_sha256):
    package = validate_package(fingerprint)
    require(isinstance(receipt, dict) and receipt.get('schema') == 1
            and receipt.get('kind') == 'interactive_owner_approval'
            and receipt.get('request_sha256') == fingerprint
            and receipt.get('candidate_sha256') == package['parent']['candidate_sha256']
            and receipt.get('capability_sha256') == package['authority']['capability_sha256']
            and receipt.get('mission_id') == package['authority']['mission_id']
            and receipt.get('intervention_sha256') == intervention_sha256
            and receipt.get('approval_sha256') == lite.sha(encode({key: value for key, value in receipt.items()
                if key not in {'approval_sha256', 'operator', 'time'}}) + b'\n')
            and receipt.get('budget') == package['budget']
            and isinstance(receipt.get('operator'), dict)
            and type(receipt['operator'].get('uid')) is int
            and isinstance(receipt['operator'].get('name'), str)
            and isinstance(receipt.get('time'), str), 'hybrid_approval_invalid')
    path = _approval_path(fingerprint)
    require(path.is_file() and not bound.link(path)
            and _read(path, 16384) == encode(receipt) + b'\n', 'hybrid_approval_changed')
    return package


def registered_contract(parent_run, request_sha256, intervention_path, approval,
                        run_id, check_directory):
    """Build one linked, single-symbol repair contract from the sealed parent."""
    package = validate_approval(request_sha256, approval, approval.get('intervention_sha256'))
    require(package['parent']['run_id'] == parent_run, 'hybrid_parent_changed')
    intervention = _read(intervention_path, INTERVENTION_LIMIT)
    intervention_sha = lite.sha(intervention)
    require(intervention_sha == approval['intervention_sha256'], 'hybrid_intervention_changed')
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', run_id), 'hybrid_run_identity_invalid')
    parent_receipt = lite.resume(parent_run)
    require(parent_receipt['execution'] == 'executable_fail'
            and parent_receipt['candidate_sha256'] == package['parent']['candidate_sha256'],
            'hybrid_parent_changed')
    parent_dir = lite.STORE / parent_run
    parent_policy_raw = _read(parent_dir / 'mission.json', 65536)
    parent_policy = lite.strict_json(parent_policy_raw.decode('utf-8'))
    require(lite.sha(parent_policy_raw) == package['parent']['policy_sha256'], 'hybrid_parent_changed')
    original_task = next(task for task in parent_policy['tasks']
                         if task['id'] == parent_receipt['tasks'][-1]['id'])
    file_data = {name: data for name, data in
                 bound.verify_bound(parent_dir, parent_policy,
                    {key: value for key, value in parent_receipt.items() if key != 'execution'}).items()}
    require(intervention_sha == approval['intervention_sha256'], 'hybrid_intervention_changed')
    expected_task_id = run_id
    artifact = lite.strict_json(intervention.decode('utf-8'))
    require(isinstance(artifact, dict) and artifact.get('task_id') == expected_task_id,
            'hybrid_intervention_invalid')
    task = deepcopy(original_task)
    task.update(id=run_id, route='registered_proposal', stage='executable_repair',
                symbol_replacement=True,
                cloud_implementation_authorised=True,
                registration={'origin': 'cloud_model', 'proposal_sha256': intervention_sha,
                    'approval_ref': 'hybrid-' + request_sha256[:32],
                    'reason': 'interactive_owner_approved_codex_handoff',
                    'budget_ref': 'hybrid-' + request_sha256[:32], 'model': 'codex',
                    'handoff_sha256': request_sha256, 'approval_sha256': approval['approval_sha256']},
                hybrid_handoff={'request_sha256': request_sha256,
                    'approval_sha256': approval['approval_sha256'],
                    'intervention_sha256': intervention_sha,
                    'parent_run_id': parent_run,
                    'parent_candidate_sha256': parent_receipt['candidate_sha256'],
                    'mission_id': package['authority']['mission_id'],
                    'capability_sha256': package['authority']['capability_sha256']})
    for name, scope in task['allowed_edits'].items():
        if scope['operation'] == 'modify':
            scope['base_sha256'] = parent_receipt['candidate_inventory'][name]
    task['parent_task_id'] = parent_receipt['tasks'][-1]['id']
    proof_path = Path(check_directory) / 'check.acceptance.json'
    proof = bound.read_execution(proof_path, parent_receipt, parent_policy['consumer_root'])
    require(proof['state'] == 'executable_fail', 'hybrid_failure_evidence_invalid')
    task['failure'] = 'Owner-approved bounded Codex continuation for the exact failed parent candidate.'
    task['evidence'] = {'candidate_sha256': proof['candidate_sha256'], 'exit_code': proof['exit_code'],
                        'selector_id': proof['selector_id'],
                        'sha256': bound.register_evidence(proof_path)['evidence_sha256']}
    task['required_checks'] = [run_id]
    contract = deepcopy(parent_policy)
    contract['local_inference'] = False
    contract['attempts_per_task'] = 1
    contract['tasks'] = [task]
    contract['parent'] = {'run_id': parent_run, 'candidate_sha256': parent_receipt['candidate_sha256']}
    # The contract itself is authorized only after the exact parent, response and
    # interactive approval have all been revalidated above.
    updated, edits = bound.proposal(intervention.decode('utf-8'), task, file_data,
                                    task['allowed_edits'])
    require(updated != file_data and edits, 'hybrid_candidate_unchanged')
    store = lite.STORE / '_registered'
    store.mkdir(parents=True, exist_ok=True)
    artifact_path = store / (intervention_sha + '.json')
    if artifact_path.exists():
        require(_read(artifact_path, INTERVENTION_LIMIT) == intervention, 'hybrid_intervention_conflict')
    else:
        consumer.save_new(artifact_path, intervention)
    return contract


def run_intervention(parent_run, request_sha256, intervention_path, approval,
                     run_id, check_directory, contract_path):
    """Apply one approved response through the linked-repair evaluator."""
    contract = registered_contract(parent_run, request_sha256, intervention_path, approval,
                                   run_id, check_directory)
    raw = encode(contract)
    path = _safe(contract_path)
    require(not path.exists(), 'hybrid_contract_exists')
    consumer.save_new(path, raw)
    return lite.run(path, run_id)
