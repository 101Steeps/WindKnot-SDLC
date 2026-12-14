"""Run the owner-approved Claude cloud review for a mission waiting on it.

The engine has already written the exact evidence the owner approved for disclosure
(cloud-review-request.json: issue, approved scope, candidate patch, verification). This
module sends only those bytes to the local Claude Code CLI, with every tool disabled, no
saved session and an empty working directory, and turns the structured answer into a
cloud review report. It grants nothing itself: the engine's own review-submit validates
the report against the request, candidate, capability and provider before recording it.
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

DEFAULT_MODEL = 'claude-opus-5-5'
IDENTITY = '/anthropic/claude_code'
TIMEOUT = 900
SYSTEM_PROMPT = (
    'You are an independent code reviewer. You receive one JSON document: a GitHub issue, the '
    'owner-approved scope, a candidate patch and its offline verification results. Decide '
    'whether the patch correctly and safely satisfies the issue within the approved scope. '
    'Reject only for a concrete defect you can state: a requirement the patch misses, an input '
    'it gets wrong, a change outside scope, or a security problem. Do not reject for style. '
    'Each finding needs a short kebab-case id and a precise detail. Accept means no findings.')
SCHEMA = {
    'type': 'object', 'additionalProperties': False,
    'required': ['verdict', 'summary', 'findings'],
    'properties': {
        'verdict': {'type': 'string', 'enum': ['accept', 'reject']},
        'summary': {'type': 'string', 'minLength': 1, 'maxLength': 4000},
        'findings': {'type': 'array', 'maxItems': 20, 'items': {
            'type': 'object', 'additionalProperties': False, 'required': ['id', 'detail'],
            'properties': {'id': {'type': 'string', 'pattern': '^[a-z0-9-]{1,60}$'},
                           'detail': {'type': 'string', 'minLength': 1, 'maxLength': 3000}}}}}}


# Every Claude Code call runs confined: user, project and repository settings, hooks and MCP
# servers are not loaded, the file tools cannot leave the working directory, and anything not
# allowed up front is refused rather than asked about.
CONFINED = ['--restricted', '--strict-mcp-config', '--permission-mode', 'dontAsk']
# Files a read-only drafting session never needs, even inside the repository.
SECRET_FILES = ('.env*', '**/.env*', '.git/**', '**/*.pem', '**/*.key', '**/*.p12', '**/*.pfx',
                '**/id_rsa*', '**/id_ed25519*', '**/id_ecdsa*', '**/.netrc', '**/.npmrc',
                '**/.pypirc', '**/.aws/**', '**/.ssh/**', '**/.docker/config.json')


def secret_denials():
    """Deny rules for SECRET_FILES; Read rules also bind Grep and Glob."""
    return [f'Read(./{pattern})' for pattern in SECRET_FILES]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def claude_binary():
    found = shutil.which('claude') or str(Path.home() / '.local' / 'bin' / 'claude')
    if not Path(found).is_file():
        raise ValueError('claude_cli_unavailable')
    return found


def ask_claude(request_bytes, model=DEFAULT_MODEL, runner=subprocess.run):
    """One fresh, tool-less, unsaved Claude Code turn over the approved request bytes."""
    command = [claude_binary(), '-p', *CONFINED, '--tools', '', '--no-session-persistence',
               '--model', model, '--output-format', 'json', '--system-prompt', SYSTEM_PROMPT,
               '--json-schema', json.dumps(SCHEMA)]
    with tempfile.TemporaryDirectory(prefix='windknot-claude-review-') as empty:
        env = {key: value for key, value in os.environ.items() if not key.startswith('WINDKNOT_')}
        result = runner(command, input=request_bytes, capture_output=True, cwd=empty, env=env,
                        timeout=TIMEOUT)
    if result.returncode != 0:
        raise ValueError('claude_review_failed')
    try:
        answer = json.loads(result.stdout)
    except ValueError:
        raise ValueError('claude_review_unreadable') from None
    if answer.get('is_error') or not isinstance(answer.get('structured_output'), dict):
        raise ValueError('claude_review_failed')
    return answer


def report_for(request_bytes, answer):
    """Bind Claude's verdict to the exact request; the engine rechecks every field."""
    request = json.loads(request_bytes)
    from windknot_store import encode
    output = answer['structured_output']
    findings = [] if output.get('verdict') == 'accept' else output.get('findings', [])
    usage = answer.get('usage') or {}

    def tokens(*names):
        values = [usage.get(name) for name in names if type(usage.get(name)) is int]
        return sum(values) if values else None
    models = sorted(answer.get('modelUsage') or {})
    return {
        'schema': 1, 'request_sha256': digest(request_bytes),
        'candidate_sha256': request['candidate_sha256'],
        'capability_sha256': request['capability_sha256'],
        'requirements_sha256': request['requirements_sha256'],
        'verification_sha256': digest(encode(request['verification'])),
        'reviewer': {'provider': 'claude', 'identity': IDENTITY,
                     'model_identifier': models[0] if len(models) == 1 else None,
                     'fresh_context': True},
        # Input counts cached and cache-written prompt tokens too: they are all sent to Claude.
        'usage': {'input_tokens': tokens('input_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens'),
                  'output_tokens': tokens('output_tokens')},
        'verdict': output.get('verdict'), 'summary': output.get('summary'), 'findings': findings}


def review(issue_directory, output_path, model=DEFAULT_MODEL, runner=subprocess.run):
    """Write a report for the issue's pending request; returns the report."""
    request_bytes = (Path(issue_directory) / 'cloud-review-request.json').read_bytes()
    request = json.loads(request_bytes)
    if request.get('reviewer_provider') != 'claude':
        raise ValueError('claude_review_not_approved')
    report = report_for(request_bytes, ask_claude(request_bytes, model, runner))
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = output_path.with_suffix('.tmp')
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    os.replace(temporary, output_path)
    return report
