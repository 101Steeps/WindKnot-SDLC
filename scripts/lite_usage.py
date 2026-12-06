"""Normalize existing Lite receipts and report non-overlapping observed usage."""
from collections import defaultdict
import json
from pathlib import Path
import re

from lite_codex_usage import observe, opaque, ordinary
from lite_usage_primitives import forecast, interval_delta, normalize_tokens, summarize_tokens


STAGES = {'implementation', 'test_authorship', 'static_repair', 'executable_repair',
          'review_repair', 'planning', 'review', 'review_dispatch', 'integration',
          'reconciliation', 'reporting', 'coordination_and_harness_implementation'}
OUTCOMES = {'static_candidate', 'dispatching', 'failed_completion_unknown', 'returned',
            'generation_limit', 'invalid_proposal', 'symbol_scope', 'test_mutation_denied',
            'ambiguous_anchor', 'local_model_unavailable', 'import_denied', 'no_change'}


def millis(value):
    return value / 1_000_000 if type(value) is int and value >= 0 else None


def ollama_event(receipt, call):
    fields = call.get('usage', {})
    counts = normalize_tokens(fields.get('prompt_eval_count', call.get('prompt_tokens')),
                              None, fields.get('eval_count', call.get('generated_tokens')))
    # The installed profile does not establish how cached tokens relate to prompt_eval_count.
    timing = {name: millis(fields.get(field)) for name, field in {
        'total': 'total_duration', 'load': 'load_duration',
        'prompt_eval': 'prompt_eval_duration', 'generation': 'eval_duration'}.items()}
    identity = call.get('identity') or {}
    role = 'repairer' if 'repair' in call.get('stage', '') else 'developer'
    stage = call.get('stage', 'implementation')
    reason = call.get('completion_reason', call.get('finish'))
    status = call.get('status')
    run_id = receipt['run_id']
    attempt_id = call['id']

    model_raw = call.get('model')
    model = model_raw if isinstance(model_raw, str) and model_raw.strip() else None

    digest = identity.get('digest')
    model_digest = None
    if isinstance(digest, str) and re.fullmatch(r'[a-f0-9]{64}', digest):
        model_digest = digest

    return {'schema_version': 1, 'usage_id': opaque('ollama', run_id, attempt_id),
            'mission_id': receipt.get('mission_id', run_id), 'change_id': receipt.get('change_id', run_id),
            'task_id': call.get('task_id'), 'attempt_id': attempt_id, 'location': 'local', 'role': role,
            'stage': stage if stage in STAGES else 'implementation',
            'model': model, 'provider': 'ollama', 'thinking_mode': False,
            'model_digest': model_digest,
            'started_at_utc': call.get('started_at_utc'), 'ended_at_utc': call.get('ended_at_utc'),
            'elapsed_ms': call.get('elapsed_ms'), 'tokens': counts, 'timing_ms': timing,
            'tokens_per_second': counts['output'] * 1000 / timing['generation']
            if counts['output'] is not None and timing['generation'] else None,
            'source': {'kind': 'ollama_final_response', 'accounting': 'per_request',
                       'cache_count_uninterpreted': fields.get('prompt_eval_cached_count')
                       if type(fields.get('prompt_eval_cached_count')) is int and fields['prompt_eval_cached_count'] >= 0 else None},
            'completion_reason': reason if reason in {'stop', 'length'} else None,
            'attempt_outcome': status if status in OUTCOMES else 'other',
            'coverage': 'complete_request' if counts['gross_total'] is not None else
            'partial' if counts['input'] is not None or counts['output'] is not None else 'unknown',
            'attribution': 'direct_change', 'cost_scope': 'inference_tokens_only'}


def coordinator_event(observation, mission_id, change_id=None, stage=None):
    start, end = observation['start'], observation['end']
    tokens = interval_delta(start, end) if start and end else None
    return {'schema_version': 1, 'usage_id': opaque('coordinator', mission_id, observation['turn_id']),
            'mission_id': mission_id, 'change_id': change_id, 'task_id': None, 'attempt_id': None,
            'provider': 'openai', 'model': observation.get('model'), 'reasoning_effort': observation.get('effort'),
            'location': 'cloud', 'role': 'coordinator',
            'stage': stage or 'coordination_and_harness_implementation',
            'tokens': tokens or normalize_tokens(), 'attribution': 'direct_change' if change_id else 'shared_mission',
            'turn_id': observation['turn_id'], 'cost_scope': 'inference_tokens_only',
            'coverage': 'observed_interval' if tokens else 'unknown',
            'pending_final_usage': observation['pending_final_usage'], 'warning': observation.get('warning'),
            'source': {'kind': 'codex_rollout', 'accounting': 'cumulative_delta',
                       'id': start['source_id'] if start else None, 'epoch': start['epoch'] if start else None,
                       'start': start['sequence'] if start else None, 'end': end['sequence'] if end else None,
                       'start_at': start['timestamp'] if start else None,
                       'end_at': end['timestamp'] if end else None,
                       'observed_events': observation['observed_events']}}


def reviewer_event(*, mission_id, change_id, dispatch_id, candidate_sha256, model, usage, relation):
    """Normalize an already-authorised receipt. Does not dispatch or check allowance."""
    for identifier in (mission_id, change_id, dispatch_id, model):
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', identifier):
            raise ValueError('invalid_reviewer_identity')
    if not re.fullmatch(r'[0-9a-f]{64}', candidate_sha256) or relation not in {
            'independent_stream', 'included_in_parent', 'unresolved'}:
        raise ValueError('invalid_reviewer_source')
    tokens = normalize_tokens(usage.get('input_tokens'), usage.get('cached_input_tokens'),
                              usage.get('output_tokens'), usage.get('reasoning_output_tokens'))
    return {'schema_version': 1, 'usage_id': opaque('openai-reviewer', dispatch_id),
            'mission_id': mission_id, 'change_id': change_id, 'role': 'reviewer', 'stage': 'review',
            'location': 'cloud', 'provider': 'openai', 'model': model, 'tokens': tokens,
            'candidate_sha256': candidate_sha256, 'attribution': 'direct_change',
            'coverage': 'complete_request' if tokens['gross_total'] is not None else 'partial',
            'source': {'kind': 'authorised_review_receipt', 'id': opaque(dispatch_id),
                       'accounting': 'per_request', 'relation': relation}, 'cost_scope': 'inference_tokens_only'}


def partition(records):
    """Conservatively keep conflicting, overlapping and unattributed records out of totals."""
    by_id = defaultdict(list)
    for record in records:
        if record not in by_id[record['usage_id']]:
            by_id[record['usage_id']].append(record)
    accepted, excluded = [], {}
    streams = defaultdict(list)
    for usage_id, copies in by_id.items():
        if len(copies) != 1:
            excluded[usage_id] = 'conflicting_identity'
            continue
        record = copies[0]
        source = record['source']
        if source.get('relation', 'independent_stream') != 'independent_stream':
            excluded[usage_id] = source['relation']
        elif record['attribution'] not in {'direct_change', 'shared_mission'}:
            excluded[usage_id] = record['attribution']
        elif source.get('accounting') == 'cumulative_delta' and source.get('start') is not None:
            streams[(source['id'], source['epoch'])].append(record)
        else:
            accepted.append(record)
    for group in streams.values():
        for record in group:
            source = record['source']
            if any(other is not record and max(source['start'], other['source']['start']) <
                   min(source['end'], other['source']['end']) for other in group):
                excluded[record['usage_id']] = 'overlapping_intervals'
            else:
                accepted.append(record)
    return accepted, excluded


def totals(records):
    return {location: summarize_tokens(r['tokens'] for r in records if r['location'] == location)
            for location in ('local', 'cloud')}


def report(records, receipts):
    receipts = list(receipts)
    included, excluded = partition(records)
    changes = defaultdict(list)
    stages = defaultdict(list)
    sources = defaultdict(list)
    outcomes = defaultdict(int)
    missions = defaultdict(list)
    shared = []
    change_origins = defaultdict(lambda: defaultdict(set))
    parents = {r['parent']['run_id'] for r in receipts if r.get('parent')}
    candidates = defaultdict(list)
    task_counts = defaultdict(int)
    for receipt in receipts:
        ident = receipt.get('change_id', receipt['run_id'])
        changes[ident]
        if receipt['run_id'] not in parents:
            candidates[ident].append({k: receipt[k] for k in (
                'candidate_sha256', 'execution', 'review', 'integration', 'complexity') if k in receipt})
        for task in receipt.get('tasks', []):
            if 'profile' not in task:
                continue
            task_counts['started'] += 1
            local = bool(task['attempts'])
            task_counts['local_attempted'] += local
            if task['stage'] == 'review_repair':
                task_counts['review_tasks'] += 1
                task_counts['review_locally_attempted'] += local
            task_counts['single_attempt_static_pass'] += local and len(task['attempts']) == 1 and task['static'] == 'pass'
        task_counts['registered_cloud'] += sum(p['origin'] == 'cloud_model' for p in receipt.get('provenance', []))
        for entry in receipt.get('provenance', []):
            for edit in entry['edits'].values():
                change_origins[ident][edit['role']].add(entry['origin'])
    for record in included:
        missions[record['mission_id']].append(record)
        stages[record['stage']].append(record)
        sources[record['role']].append(record)
        outcomes[record.get('attempt_outcome', record['coverage'])] += 1
        if record['attribution'] == 'shared_mission':
            shared.append(record)
        else:
            changes[record['change_id']].append(record)
    accepted = {r.get('change_id', r['run_id']) for r in receipts
                if r['run_id'] not in parents and r.get('review') == 'independent_pass'
                and r.get('candidate_sha256') and r.get('review_candidate_sha256') == r['candidate_sha256']}
    executable = {key for key, entries in candidates.items()
                  if len(entries) == 1 and entries[0].get('execution') == 'executable_pass'}
    integrated = {key for key, entries in candidates.items()
                  if len(entries) == 1 and entries[0].get('integration') == 'integrated'}
    accepted = {key for key in accepted if len(candidates[key]) == 1}
    summary = totals(included)
    cloud = summary['cloud']['gross_total']['known_sum']
    cached = [(r['tokens']['cached_input'], r['tokens']['input']) for r in included
              if r['tokens']['cached_input'] is not None and r['tokens']['input'] is not None]
    cached_input = sum(entry[1] for entry in cached)
    output = {location: summary[location]['output']['known_sum'] for location in ('local', 'cloud')}
    total_output = output['local'] + output['cloud'] if all(v is not None for v in output.values()) else 0
    return {'schema_version': 1, 'changes': {key: {'direct_usage': totals(value),
                'origins': {role: sorted(change_origins[key].get(role, [])) for role in ('production', 'test')},
                'candidates': candidates[key]}
                for key, value in sorted(changes.items())},
            'shared_usage': totals(shared), 'mission_observed': summary,
            'by_mission': {key: totals(value) for key, value in sorted(missions.items())},
            'by_stage': {key: totals(value) for key, value in sorted(stages.items())},
            'by_role': {key: totals(value) for key, value in sorted(sources.items())},
            'attempt_outcomes': dict(sorted(outcomes.items())), 'excluded': excluded,
            'delegation_task_counts': dict(task_counts),
            'repair_and_rejected_usage': totals([r for r in included
                if r['stage'] in {'static_repair', 'executable_repair', 'review_repair'}
                or (r['location'] == 'local' and r.get('attempt_outcome') != 'static_candidate')]),
            'coverage': {quality: sum(r['coverage'] == quality for r in included)
                         for quality in sorted({r['coverage'] for r in included})},
            'pending_final_usage': any(r.get('pending_final_usage') for r in included),
            'independently_accepted_changes': len(accepted),
            'executable_changes': len(executable), 'integrated_changes': len(integrated),
            'observed_cloud_gross_per_independent_change': cloud / len(accepted)
            if accepted and cloud is not None else None,
            'observed_cloud_gross_per_executable_change': cloud / len(executable)
            if executable and cloud is not None else None,
            'observed_cloud_gross_per_integrated_change': cloud / len(integrated)
            if integrated and cloud is not None else None,
            'observed_local_output_share': output['local'] / total_output if total_output else None,
            'cache_covered_input': cached_input if cached else None,
            'cache_hit_rate_on_covered_input': sum(entry[0] for entry in cached) / cached_input
            if cached_input else None}


def forecast_cohort(changes, match):
    """Forecast only direct gross counts from explicitly comparable complete observations."""
    allowed = {'effort', 'risk', 'task_type', 'profile', 'language', 'model_digest'}
    if not match or set(match) - allowed:
        raise ValueError('invalid_cohort')
    unique = {}
    for row in changes:
        if not all(row.get(key) == value for key, value in match.items()):
            continue
        identifier = row['change_id']
        if identifier in unique and unique[identifier] != row:
            raise ValueError('conflicting_change_id')
        unique[identifier] = row
    terminal = [row for row in unique.values() if row['state'] in {'independent_pass', 'failed'}]
    results = {}
    for provider in ('local', 'cloud'):
        samples = [row.get(provider + '_gross') for row in terminal
                   if row.get(provider + '_coverage') == 'complete']
        results[provider] = forecast(samples, missing=len(terminal) - len(samples))
    return {'matching_changes': len(unique), 'terminal_changes': len(terminal),
            'pending_changes': len(unique) - len(terminal),
            'failed_changes': sum(row['state'] == 'failed' for row in terminal),
            'gross_tokens': results}


def load_run_records(receipts):
    return [ollama_event(receipt, {'id': f'legacy-{index}', **call})
            for receipt in receipts for index, call in enumerate(receipt['calls'], 1)]


def write_json(path: Path, value):
    tmp = path.with_suffix('.tmp')
    with tmp.open('x', encoding='utf-8') as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write('\n')
    tmp.replace(path)


def refresh(path, mission_id, change_id=None, stage=None):
    # Re-observe precisely the original turn on a later invocation; an
    # unavailable or rotated source leaves the last recorded interval intact.
    previous = json.loads(path.read_text(encoding='utf-8')) if path.exists() and ordinary(path) else None
    try:
        observed = observe(previous['turn_id'] if previous else None)
        event = coordinator_event(observed, mission_id,
                                  previous['change_id'] if previous else change_id,
                                  previous['stage'] if previous else stage)
    except (ValueError, OSError, KeyError, TypeError):
        return (previous, 'usage_source_unavailable')
    if previous:
        old, new = previous['source'], event['source']
        if not previous['pending_final_usage']:
            return previous, None
        if any(old[k] != new[k] for k in ('id', 'epoch', 'start')) or (
                old['end'] is not None and (new['end'] is None or new['end'] < old['end'])):
            return previous, 'observation_discontinuity'
    if previous != event:
        write_json(path, event)
    return event, None


def cli_metrics(store, args):
    import lite_mission
    from lite_profiles import IDENTIFIER

    for identifier in [args.observe_scope, args.include_observation, args.observe_change, *(args.metrics or [])]:
        if identifier is not None and not IDENTIFIER.fullmatch(identifier):
            raise ValueError('invalid_identifier')
    if args.observe_stage and args.observe_stage not in STAGES:
        raise ValueError('invalid_stage')
    observation = None
    if args.observe_scope:
        directory = store / '_usage'
        directory.mkdir(parents=True, exist_ok=True)
        if not all(ordinary(p, True) for p in (directory, *directory.parents)):
            raise ValueError('untrusted_usage_directory')
        observation, reason = refresh(directory / (args.observe_scope + '.json'), args.observe_scope,
                                      args.observe_change, args.observe_stage)
        if not args.metrics:
            print(json.dumps({'observation': observation, 'warning': reason}, indent=2))
            return
    if args.include_observation and args.include_observation != args.observe_scope:
        path = store / '_usage' / (args.include_observation + '.json')
        if all(ordinary(p, True) for p in path.parents) and ordinary(path):
            observation = json.loads(path.read_text(encoding='utf-8'))
    if not args.metrics or len(args.metrics) > 24:
        raise ValueError('invalid_metric_scope')
    receipts = {}

    def load(run_id):
        if run_id in receipts:
            return
        if not IDENTIFIER.fullmatch(run_id) or len(receipts) >= 32:
            raise ValueError('invalid_metric_scope')
        receipt = lite_mission.resume(run_id)
        receipts[run_id] = receipt
        if receipt.get('parent'):
            load(receipt['parent']['run_id'])

    for run_id in args.metrics:
        load(run_id)
    events = load_run_records(receipts.values()) + ([observation] if observation else [])
    result = report(events, receipts.values())
    if args.compact_metrics:
        for key in ('mission_observed', 'shared_usage'):
            result[key] = {loc: {field: value['known_sum'] for field, value in fields.items()}
                           for loc, fields in result[key].items()}
        result.pop('by_stage')
        result.pop('by_role')
        result.pop('by_mission')
        result.pop('changes')
        result.pop('repair_and_rejected_usage')
    print(json.dumps(result, indent=2, sort_keys=True))
