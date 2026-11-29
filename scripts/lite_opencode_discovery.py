"""Read owner-authorized policy, issue text, and source without creating a mission."""
import ast
import json
import os
import sys

import lite_mission as lite
import lite_opencode_github as github
import lite_opencode_policy as local
from lite_profiles import IDENTIFIER, checked_source, require, scope_parts, scoped_path


RESPONSE_BYTES = 1536
OPERATIONS = {
    'issue': ({'issue_url'}, {'cursor'}),
    'scopes': ({'repository'}, {'cursor'}),
    'scope': ({'repository', 'scope'}, {'cursor'}),
    'verification': ({'repository', 'scope'}, {'cursor'}),
    'tree': ({'repository', 'scope'}, {'cursor'}),
    'source': ({'repository', 'scope', 'path'}, {'cursor', 'line'}),
    'validate': ({'repository', 'scope'}, {'requirement'}),
}


def serialized(value):
    return json.dumps(value, separators=(',', ':'))


def page(result, key, items, cursor, *, revision=None):
    """Fit the serialized response and resume only against the same data."""
    revision = lite.sha(serialized([result, revision, items]).encode('ascii'))[:24]
    offset = 0
    if cursor is not None:
        pin, _, index = cursor.partition(':')
        require(pin == revision, 'discovery_page_changed')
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


def issue_details(url, cursor):
    identity, number = github.issue_identity(url)
    repository = github.registration(identity)['repository']
    local.repository_policy(repository)
    local.repository_root(repository)
    issue = github.read_issue(f'https://github.com/{identity}/issues/{number}')
    title, body = issue['title'], issue['body']
    text = title + ('\n' + body if body else '')
    data = text.encode('utf-8')
    require(len(data) <= 32768, 'issue_text_too_large')
    lite.scan('issue.txt', data)
    return page({'repository': repository, 'number': number, 'state': issue['state'],
                 'content_trust': 'untrusted', 'title_length': len(title),
                 'body_status': 'missing' if body is None else 'present' if body else 'empty'},
                'text', text, cursor, revision=identity)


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
                if key in {'repository', 'scope', 'issue_url', 'path', 'cursor', 'line'}}
    event = {'event': 'lite_discovery', 'operation': operation,
             'request_sha256': lite.sha(serialized(dict(sorted(identity.items()))).encode('ascii'))}
    try:
        result = read(operation, arguments)
        payload = serialized(result)
        require(len(payload) <= RESPONSE_BYTES, 'discovery_response_too_large')
        event.update(outcome=result.get('status', 'success'), response_sha256=lite.sha(payload.encode('ascii')))
        return result
    except (ValueError, OSError, SyntaxError, TypeError, KeyError, RecursionError) as error:
        reason = str(error)
        event.update(outcome='unavailable', reason=reason if type(error) is ValueError
                     and reason.isidentifier() else 'discovery_unavailable')
        raise ValueError(event['reason']) from None
    finally:
        print(serialized(event), file=sys.stderr, flush=True)


def read(operation, args):
    required, optional = OPERATIONS[operation]
    require(required <= args.keys() <= required | optional, 'invalid_discovery_arguments')
    cursor = args.get('cursor')
    if operation == 'issue':
        return issue_details(args['issue_url'], cursor)
    repository = args['repository']
    scope = args.get('scope')
    if operation == 'validate':
        try:
            if 'requirement' in args:
                local.check_requirement(args['requirement'])
            local.context(repository, scope)
        except (ValueError, OSError, KeyError, TypeError, SyntaxError) as error:
            reason = str(error)
            return {'status': 'rejected', 'reason': reason if type(error) is ValueError
                    and reason.isidentifier() else 'admission_unavailable'}
        return {'status': 'policy_check_passed', 'repository': repository, 'scope': scope}
    policy = local.repository_policy(repository)
    root = local.repository_root(repository)
    if operation == 'scopes':
        ids = sorted(policy['scopes'])
        require(all(IDENTIFIER.fullmatch(scope_id) for scope_id in ids), 'invalid_scope_id')
        return page({'repository': repository}, 'scope_ids', ids, cursor)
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
            else:
                item['availability'] = 'planned' if planned else 'present'
        return page(context, 'entries', paths, cursor)
    name = args['path']
    scope_parts(name, test=name.startswith(('test/', 'tests/')))
    mode = next((item['access'] for item in paths if item['path'] == name), None)
    require(mode in {'approved_symbol', 'approved_context'}, 'path_not_readable_in_scope')
    return read_source(root, name, mode, spec['symbol'], cursor, args.get('line'), context)
