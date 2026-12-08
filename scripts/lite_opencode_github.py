"""Resolve approved public GitHub issues without importing remote instructions."""
from http.client import HTTPException
import re
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import lite_mission as lite
import lite_opencode_policy as local
from lite_opencode_consumer import ConsumerTask, encode, read_json, safe
from lite_profiles import IDENTIFIER, require


REGISTRY = lite.ROOT / '.local/lite-input/opencode-github.json'
ISSUE_URL = re.compile(
    r'https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100})'
    r'/issues/([1-9][0-9]{0,9})/?', re.ASCII)
LOCAL_ISSUE = re.compile(r'local:sha256:([a-f0-9]{64})', re.ASCII)
PROPOSAL_ID = re.compile(r'local-[a-f0-9]{32}')
MAX_RESPONSE = 256 * 1024
MAX_ERROR_RESPONSE = 4096


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def issue_identity(url):
    local = LOCAL_ISSUE.fullmatch(url)
    if local:
        return 'local:' + local[1], 1
    match = ISSUE_URL.fullmatch(url)
    require(match and match[1].partition('/')[2] not in {'.', '..'}, 'invalid_github_issue_url')
    return match[1].lower(), int(match[2])


def canonical_issue_url(identity, number):
    if re.fullmatch(r'local:[a-f0-9]{64}', identity):
        require(number == 1, 'invalid_local_requirement_identity')
        return 'local:sha256:' + identity.removeprefix('local:')
    return f'https://github.com/{identity}/issues/{number}'


def read_issue(url):
    identity, number = issue_identity(url)
    require(not identity.startswith('local:'), 'local_requirement_not_bound')
    endpoint = f'https://api.github.com/repos/{identity}/issues/{number}'
    request = Request(endpoint, method='GET', headers={
        'Accept': 'application/vnd.github+json',
        'User-Agent': 'WindKnot-SDLC',
        'X-GitHub-Api-Version': '2022-11-28',
    })
    try:
        with build_opener(ProxyHandler({}), NoRedirects()).open(request, timeout=10) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except HTTPError as error:
        headers = error.headers
        rate_limited = (headers is not None
                        and (headers.get('X-RateLimit-Remaining') == '0'
                             or bool(headers.get('Retry-After'))))
        unreadable_403_body = False
        if error.code == 403 and not rate_limited:
            try:
                error_body = error.read(MAX_ERROR_RESPONSE + 1)
            except (OSError, HTTPException):
                error_body = None
            if error_body is None or len(error_body) > MAX_ERROR_RESPONSE:
                unreadable_403_body = True
            else:
                try:
                    error_payload = lite.strict_json(error_body.decode('utf-8'))
                except (UnicodeDecodeError, ValueError, RecursionError):
                    error_payload = None
                if not isinstance(error_payload, dict) or not isinstance(
                        error_payload.get('message'), str):
                    unreadable_403_body = True
                else:
                    message = error_payload['message']
                    rate_limited = 'secondary rate limit' in message.lower()
        error.close()
        if error.code == 403:
            if unreadable_403_body:
                raise ValueError('github_issue_unavailable') from None
            if rate_limited:
                raise ValueError('github_issue_rate_limited') from None
            raise ValueError('github_issue_access_denied') from None
        if error.code == 429:
            raise ValueError('github_issue_rate_limited') from None
        if error.code in (404, 410, 451):
            raise ValueError('github_issue_not_found_or_inaccessible') from None
        if 300 <= error.code < 400:
            raise ValueError('github_issue_redirect_not_allowed') from None
        raise ValueError('github_issue_unavailable') from None
    except (URLError, OSError, HTTPException):
        raise ValueError('github_issue_unavailable') from None
    require(len(raw) <= MAX_RESPONSE, 'github_issue_response_too_large')
    try:
        issue = lite.strict_json(raw.decode('utf-8'))
    except (ValueError, RecursionError):
        raise ValueError('invalid_github_issue_response') from None
    require(isinstance(issue, dict) and type(issue.get('number')) is int
            and issue['number'] == number and isinstance(issue.get('html_url'), str)
            and isinstance(issue.get('repository_url'), str)
            and issue['repository_url'].lower() == f'https://api.github.com/repos/{identity}',
            'github_issue_identity_mismatch')
    require(issue_identity(issue['html_url']) == (identity, number), 'github_issue_identity_mismatch')
    require('pull_request' not in issue, 'github_url_is_not_an_issue')
    require(issue.get('state') in ('open', 'closed') and isinstance(issue.get('title'), str)
            and (issue.get('body') is None or isinstance(issue['body'], str)),
            'invalid_github_issue_response')
    return {key: issue.get(key) for key in ('state', 'title', 'body')}


def fetch_issue(url):
    issue = read_issue(url)
    require(issue['state'] == 'open', 'github_issue_not_open')
    return {'title': issue['title'], 'body': issue['body'] or ''}


def registration(identity):
    from lite_opencode_consumer import ROOTS

    document = read_json(REGISTRY) if safe(REGISTRY).is_file() else {}
    require(isinstance(document, dict), 'invalid_github_registry')
    repositories = document.get('repositories', {})
    if document:
        require(document.keys() == {'version', 'repositories'} and document['version'] == 1
                and isinstance(repositories, dict), 'invalid_github_registry')
    require(identity in repositories, 'github_repository_not_registered')
    entry = repositories[identity]
    require(isinstance(entry, dict) and entry.keys() == {'repository', 'issues'}
            and isinstance(entry['repository'], str) and IDENTIFIER.fullmatch(entry['repository'])
            and isinstance(entry['issues'], dict), 'invalid_github_registration')
    require(safe(ROOTS).is_file() and entry['repository'] in read_json(ROOTS),
            'repository_root_not_registered')
    return entry


def resolve(url):
    """Run under the existing progress lock; never rebind an existing mission."""
    identity, number = issue_identity(url)
    entry = registration(identity)
    canonical = canonical_issue_url(identity, number)
    repository = entry['repository']
    digest = lite.sha(encode(fetch_issue(canonical)))
    issue = {'url': canonical, 'number': number}
    approval = entry['issues'].get(str(number))
    if approval is None:
        return issue, local.rejected(repository, 'outside-policy', 'github_issue_scope_not_approved', issue=issue)
    require(isinstance(approval, dict)
            and {'scopes', 'requirements_sha256'} <= approval.keys() <=
            {'scopes', 'requirements_sha256', 'proposal'}
            and isinstance(approval['scopes'], list)
            and all(isinstance(scope, str) and IDENTIFIER.fullmatch(scope) for scope in approval['scopes'])
            and isinstance(approval['requirements_sha256'], str)
            and re.fullmatch(r'[a-f0-9]{64}', approval['requirements_sha256']),
            'invalid_github_issue_approval')
    scopes = set(approval['scopes'])
    if len(scopes) != 1:
        reason = 'ambiguous_github_issue_scope' if scopes else 'github_issue_scope_not_approved'
        return issue, local.rejected(repository, 'outside-policy', reason, issue=issue)
    scope = scopes.pop()
    if approval['requirements_sha256'] != digest:
        return issue, local.rejected(repository, scope, 'github_issue_requirements_changed', issue=issue)

    binding_key = 'issue-' + lite.sha(canonical.encode('ascii'))[:32]
    binding_path = safe(local.PROPOSALS / (binding_key + '.json'))
    binding = {'url': canonical, 'repository': repository, 'scope': scope, 'requirements_sha256': digest}
    pin = approval.get('proposal')
    if binding_path.exists():
        prior = read_json(binding_path)
        require({key: value for key, value in prior.items() if key != 'proposal'} == binding
                and (pin is None or pin == prior.get('proposal')), 'github_issue_binding_changed')
        pin = prior.get('proposal')
        require(pin is not None, 'invalid_github_issue_binding')
    if pin is not None:
        require(isinstance(pin, str) and PROPOSAL_ID.fullmatch(pin), 'invalid_proposal_id')
        require(safe(local.PROPOSALS / (pin + '.json')).is_file(), 'github_issue_proposal_missing')
        record, _ = local.admission(pin)
        require((record['repository'], record['scope']) == (repository, scope),
                'github_issue_proposal_mismatch')
        task = ConsumerTask(pin)
    else:
        task = local.admit_scope(repository, scope, issue=issue)
        if isinstance(task, dict):
            return issue, task
    local.persist(binding_key, {**binding, 'proposal': task.proposal})
    return issue, task
