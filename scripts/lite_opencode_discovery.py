"""Read owner-authorized policy, issue text, and source without creating a mission."""
import ast
import json
import os
import re
import sys

import lite_mission as lite
import lite_opencode_github as github
import lite_opencode_policy as local
from lite_opencode_consumer import safe
from lite_profiles import IDENTIFIER, checked_source, require, scope_parts, scoped_path
from windknot_store import Blocked, atomic_json, lock, read_json


RESPONSE_BYTES = 1536
EVIDENCE = lite.ROOT / '.local/v5-discovery'
OPERATIONS = {
    'issue': (set(), {'issue_url', 'repository_id', 'issue_number', 'cursor'}),
    'complete': ({'issue_url'}, {'scope'}),
    'state': ({'issue_url'}, {'scope'}),
    'replay': ({'issue_url', 'cursor'}, set()),
    'scopes': ({'repository'}, {'cursor'}),
    'scope': ({'repository', 'scope'}, {'cursor'}),
    'verification': ({'repository', 'scope'}, {'cursor'}),
    'tree': ({'repository', 'scope'}, {'cursor'}),
    'source': ({'repository', 'scope', 'path'}, {'cursor', 'line'}),
    'validate': ({'repository', 'scope'}, {'requirement'}),
}


def serialized(value):
    return json.dumps(value, separators=(',', ':'))


def revision_for(result, items, owner):
    return lite.sha(serialized([result, owner, items]).encode('ascii'))[:24]


def page(result, key, items, cursor, *, revision=None):
    """Fit the serialized response and resume only against the same data."""
    revision = revision_for(result, items, revision)
    offset = 0
    if cursor is not None:
        pin, _, index = cursor.partition(':')
        require(pin == revision, 'discovery_page_changed')
        require(re.fullmatch('[1-9][0-9]{0,5}', index), 'invalid_discovery_cursor')
        offset = int(index)
    require(offset <= len(items), 'invalid_discovery_cursor')
    low, high = offset, min(len(items), offset + RESPONSE_BYTES)
    best = None
    while low <= high:
        end = (low + high) // 2
        candidate = {**result, key: items[offset:end], 'offset': offset,
                     'next_cursor': f'{revision}:{end}' if end < len(items) else None}
        if len(serialized(candidate)) <= RESPONSE_BYTES:
            best = candidate
            low = end + 1
        else:
            high = end - 1
    require(best is not None and (offset == len(items) or best[key]), 'discovery_item_too_large')
    return best


def issue_route(url):
    identity, number = github.issue_identity(url)
    repository = github.registration(identity)['repository']
    policy = local.repository_policy(repository)
    local.repository_root(repository)
    return f'https://github.com/{identity}/issues/{number}', repository, number, policy


def registered_issue_route(repository_id, issue_number):
    require(isinstance(repository_id, str) and IDENTIFIER.fullmatch(repository_id),
            'invalid_repository_id')
    require(type(issue_number) is int and issue_number > 0, 'invalid_issue_number')
    local.repository_policy(repository_id)
    local.repository_root(repository_id)
    registry = read_json(safe(github.REGISTRY)) if safe(github.REGISTRY).is_file() else {}
    require(isinstance(registry, dict), 'invalid_github_registry')
    repositories = registry.get('repositories', {})
    if registry:
        require(registry.keys() == {'version', 'repositories'} and type(registry['version']) is int
                and registry['version'] == 1
                and isinstance(repositories, dict), 'invalid_github_registry')
    identities = [identity for identity, entry in repositories.items()
                  if isinstance(entry, dict) and entry.get('repository') == repository_id]
    require(len(identities) == 1, 'github_repository_registration_ambiguous'
            if identities else 'github_repository_not_registered')
    identity = identities[0]
    canonical, number = github.issue_identity(github.canonical_issue_url(identity, issue_number))
    require(canonical == identity and number == issue_number, 'invalid_github_repository_identity')
    github.registration(canonical)
    return issue_route(github.canonical_issue_url(canonical, number))


def evidence_directory(url):
    return safe(EVIDENCE / lite.sha(url.encode('ascii')))


def issue_content(url):
    canonical, repository, number, policy = issue_route(url)
    owner = [canonical, lite.sha(serialized(policy).encode('ascii'))]
    issue = github.read_issue(canonical)
    title, body = issue['title'], issue['body']
    text = title + ('\n' + body if body else '')
    data = text.encode('utf-8')
    require(len(data) <= 32768, 'issue_text_too_large')
    lite.scan('issue.txt', data)
    header = {'issue_url': canonical, 'repository': repository, 'number': number, 'state': issue['state'],
              'content_trust': 'untrusted', 'title_length': len(title),
              'body_status': 'missing' if body is None else 'present' if body else 'empty'}
    return header, text, owner


def issue_details(url, cursor):
    header, text, owner = issue_content(url)
    if cursor is not None:
        pin = cursor.partition(':')[0]
        current_revision = revision_for(header, text, owner)
        if pin != current_revision:
            # Before issue_url was added to the page header, existing cursors
            # were pinned to the same header without that field. Accept that
            # identity only when the freshly read issue and current owner policy
            # reproduce its exact legacy revision.
            legacy_header = {key: value for key, value in header.items() if key != 'issue_url'}
            legacy_revision = revision_for(legacy_header, text, owner)
            require(pin == legacy_revision, 'discovery_page_changed')
            header = legacy_header
    return retain_page(header, text, owner, cursor)


def retain_page(header, text, owner, cursor):
    canonical = owner[0]
    revision = revision_for(header, text, owner)
    result = page(header, 'text', text, cursor, revision=owner)
    directory = evidence_directory(canonical)
    with lock(safe(directory / 'issue.lock'), 'discovery_evidence_busy_retry'):
        path = safe(directory / (revision + '.json'))
        current = safe(directory / 'current.json')
        record = read_json(path) if path.exists() else {
            'revision': revision, 'owner': owner, 'url': canonical, 'repository': header['repository'],
            'number': header['number'], 'pages': [], 'next_cursor': None, 'complete': False}
        previous = next((item for item in record['pages'] if item['cursor'] == cursor), None)
        if previous:
            require(previous['page'] == result, 'discovery_evidence_changed')
        else:
            require(not record['complete'] and cursor == record['next_cursor'],
                    'discovery_cursor_out_of_order')
            record['pages'].append({'cursor': cursor, 'page': result})
            record['next_cursor'] = result['next_cursor']
            record['complete'] = result['next_cursor'] is None
            atomic_json(path, record)
        if cursor is None:
            atomic_json(current, {'revision': revision})
        return result


def complete_issue(url, scope):
    header, text, owner = issue_content(url)
    cursor = None
    for _ in range(192):
        result = retain_page(header, text, owner, cursor)
        cursor = result['next_cursor']
        if cursor is None:
            state = retained(url, scope, None)
            require(state['complete'] and state['revision'] == revision_for(header, text, owner),
                    'discovery_evidence_changed')
            return state
    raise ValueError('discovery_page_limit_incomplete')


def retained(url, scope, cursor):
    canonical, repository, number, policy = issue_route(url)
    directory = evidence_directory(canonical)
    current = safe(directory / 'current.json')
    if cursor is None:
        require(current.is_file(), 'discovery_evidence_unavailable')
        revision = read_json(current)['revision']
    else:
        revision, _, ordinal = cursor.partition(':')
    require(re.fullmatch('[0-9a-f]{24}', revision), 'discovery_evidence_changed')
    path = safe(directory / (revision + '.json'))
    require(path.is_file(), 'discovery_evidence_unavailable')
    record = read_json(path)
    policy_sha = lite.sha(serialized(policy).encode('ascii'))
    require(record['owner'] == [canonical, policy_sha] and record['revision'] == revision,
            'discovery_evidence_policy_changed')
    check_retained(record, repository, number)
    if cursor is not None:
        require(re.fullmatch('[1-9][0-9]{0,5}', ordinal)
                and int(ordinal) <= len(record['pages']), 'discovery_replay_page_unavailable')
        return record['pages'][int(ordinal) - 1]['page']
    result = {'issue_url': canonical, 'repository': repository, 'number': number, 'revision': revision,
              'policy_sha256': policy_sha, 'retained_pages': len(record['pages']),
              'first_replay_cursor': revision + ':1', 'next_cursor': record['next_cursor'],
              'complete': record['complete']}
    if scope is not None:
        spec = local.scope_policy(policy, scope)
        result.update(scope=scope, requirement_sha256=lite.sha(spec['requirement'].encode('utf-8')),
                      test_requirement_sha256=lite.sha(spec['test_requirement'].encode('utf-8')))
    return result


def check_retained(record, repository, number):
    pages = record['pages']
    require(0 < len(pages) <= 192, 'discovery_evidence_changed')
    revision = record['revision']
    fields = ('repository', 'number', 'state', 'content_trust', 'title_length', 'body_status')
    if 'issue_url' in pages[0]['page']:
        fields = ('issue_url', *fields)
    header = {key: pages[0]['page'][key] for key in fields}
    require(header['repository'] == repository and header['number'] == number,
            'discovery_evidence_changed')
    require('issue_url' not in header or header['issue_url'] == record['url'],
            'discovery_evidence_changed')
    offset = 0
    cursor = None
    text = []
    for index, item in enumerate(pages):
        stored = item['page']
        require((index == 0 or cursor is not None) and item['cursor'] == cursor
                and stored['offset'] == offset and {key: stored[key] for key in fields} == header
                and len(serialized(stored)) <= RESPONSE_BYTES, 'discovery_evidence_changed')
        text.append(stored['text'])
        offset += len(stored['text'])
        cursor = stored['next_cursor']
        require(cursor is None or cursor == f'{revision}:{offset}', 'discovery_evidence_changed')
    require(cursor == record['next_cursor'] and record['complete'] == (cursor is None),
            'discovery_evidence_changed')
    if record['complete']:
        require(revision == revision_for(header, ''.join(text), record['owner']),
                'discovery_evidence_changed')


def permitted_paths(spec):
    paths = [{'path': spec['source'], 'access': 'approved_symbol'},
             {'path': spec['test'], 'access': 'planned_test_creation'}]
    paths.extend({'path': name, 'access': 'approved_context'} for name in spec['context'])
    for item in paths:
        scope_parts(item['path'], test=item['access'] == 'planned_test_creation')
        require(len(item['path']) <= 240, 'discovery_path_too_long')
    return sorted(paths, key=lambda item: item['path'])


def read_source(root, name, mode, symbol, cursor, line, route):
    path = scoped_path(root, name)
    before = path.stat()
    require(before.st_nlink == 1, 'linked_source_path')
    with path.open('rb') as handle:
        require(os.path.samestat(os.fstat(handle.fileno()), before), 'discovery_source_changed')
        data = handle.read(32769)
    after = scoped_path(root, name).stat()
    require(os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns
            and before.st_size == after.st_size and after.st_nlink == 1, 'discovery_source_changed')
    text, tree = checked_source(name, data)
    lines = text.split('\n')
    lines[:-1] = [line_text + '\n' for line_text in lines[:-1]]
    first_line, last_line = 1, len(lines) - int(lines[-1] == '')
    if mode == 'approved_symbol':
        functions = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and node.name == symbol]
        require(len(functions) == 1, 'approved_symbol_unavailable')
        node = functions[0]
        first_line = min([node.lineno, *(decorator.lineno for decorator in node.decorator_list)])
        last_line = node.end_lineno
    if line is not None:
        require(first_line <= int(line) <= last_line, 'line_not_readable_in_scope')
        first_line = int(line)
    return page({'path': name, 'first_line': first_line, 'content_trust': 'untrusted'},
                'text', ''.join(lines[first_line - 1:last_line]), cursor, revision=route)


def discover(operation, **arguments):
    # Audit correlation uses authority identifiers and offsets, never free text or content.
    identity = {key: value for key, value in arguments.items()
                if key in {'repository', 'repository_id', 'issue_number', 'scope', 'issue_url',
                           'path', 'cursor', 'line'}}
    event = {'event': 'lite_discovery', 'operation': operation,
             'request_sha256': lite.sha(serialized(dict(sorted(identity.items()))).encode('ascii'))}
    try:
        result = read(operation, arguments)
        payload = serialized(result)
        require(len(payload) <= RESPONSE_BYTES, 'discovery_response_too_large')
        event.update(outcome=result.get('status', 'success'), response_sha256=lite.sha(payload.encode('ascii')))
        return result
    except (Blocked, ValueError, OSError, SyntaxError, TypeError, KeyError, RecursionError) as error:
        reason = str(error)
        event.update(outcome='unavailable', reason=reason if isinstance(error, (Blocked, ValueError))
                     and reason.isidentifier() else 'discovery_unavailable')
        raise ValueError(event['reason']) from None
    finally:
        print(serialized(event), file=sys.stderr, flush=True)


def read(operation, args):
    required, optional = OPERATIONS[operation]
    require(required <= args.keys() <= required | optional, 'invalid_discovery_arguments')
    cursor = args.get('cursor')
    if operation == 'issue':
        has_url = 'issue_url' in args
        has_repository = 'repository_id' in args
        has_number = 'issue_number' in args
        require((has_url and not has_repository and not has_number)
                or (not has_url and has_repository and has_number), 'invalid_issue_selector')
        if has_url:
            url = args['issue_url']
        else:
            url, _, _, _ = registered_issue_route(args['repository_id'], args['issue_number'])
        return issue_details(url, cursor)
    if operation == 'complete':
        return complete_issue(args['issue_url'], args.get('scope'))
    if operation in ('state', 'replay'):
        return retained(args['issue_url'], args.get('scope'), cursor)
    repository = args['repository']
    scope = args.get('scope')
    if operation == 'validate':
        try:
            if 'requirement' in args:
                local.check_requirement(args['requirement'])
            local.context(repository, scope)
        except (ValueError, OSError, KeyError, TypeError, SyntaxError) as error:
            reason = str(error)
            result = {'status': 'rejected', 'reason': reason if type(error) is ValueError
                      and reason.isidentifier() else 'admission_unavailable'}
            if reason == 'stale_base':
                diagnostic = local.planned_creation_diagnostic_for_scope(repository, scope)
                if diagnostic is not None:
                    result['diagnostic'] = diagnostic
            return result
        return {'status': 'policy_check_passed', 'repository': repository, 'scope': scope}
    policy = local.repository_policy(repository)
    root = local.repository_root(repository)
    if operation == 'scopes':
        ids = sorted(policy['scopes'])
        require(all(IDENTIFIER.fullmatch(scope_id) for scope_id in ids), 'invalid_scope_id')
        registry = github.read_json(github.REGISTRY) if safe(github.REGISTRY).is_file() else {}
        registrations = [identity for identity, entry in registry.get('repositories', {}).items()
                         if isinstance(entry, dict) and entry.get('repository') == repository]
        require(len(registrations) == 1, 'github_repository_registration_ambiguous')
        identity = registrations[0]
        canonical_identity, _ = github.issue_identity(
            f'https://github.com/{identity}/issues/1')
        require(canonical_identity == identity, 'invalid_github_repository_identity')
        github.registration(identity)
        repository_url = 'https://github.com/' + canonical_identity
        return page({'repository': repository, 'repository_url': repository_url},
                    'scope_ids', ids, cursor)
    spec = local.scope_policy(policy, scope)
    paths = permitted_paths(spec)
    context = {'repository': repository, 'scope': scope}
    if operation == 'scope':
        return page(context, 'requirement', spec['requirement'], cursor)
    if operation == 'verification':
        return page({**context, 'selector': spec['selector'], 'attempts_per_task': spec['attempts_per_task'],
                     'checks': local.verification_checks(spec['selector']),
                     'independent_review_required': True},
                    'test_requirement', spec['test_requirement'], cursor)
    if operation == 'tree':
        for item in paths:
            planned = item['access'] == 'planned_test_creation'
            try:
                path = scoped_path(root, item['path'], test=planned, absent=planned)
                if not planned:
                    require(path.stat().st_nlink == 1, 'linked_source_path')
            except (ValueError, OSError) as error:
                item['availability'] = 'occupied' if planned and str(error) == 'stale_base' else 'unavailable'
                if item['availability'] == 'occupied':
                    diagnostic = local.planned_creation_diagnostic(root, item['path'])
                    if diagnostic is not None:
                        item['diagnostic'] = {key: value for key, value in diagnostic.items()
                                              if key != 'path'}
            else:
                item['availability'] = 'planned' if planned else 'present'
        return page(context, 'entries', paths, cursor)
    name = args['path']
    scope_parts(name, test=name.startswith(('test/', 'tests/')))
    mode = next((item['access'] for item in paths if item['path'] == name), None)
    require(mode in {'approved_symbol', 'approved_context'}, 'path_not_readable_in_scope')
    return read_source(root, name, mode, spec['symbol'], cursor, args.get('line'), context)
