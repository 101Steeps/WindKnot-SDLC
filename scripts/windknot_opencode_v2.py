"""Owner-pinned WindKnot startup adapter for OpenCode 2.4.2 on Windows."""
import base64
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import time
from uuid import uuid4

from lite_mission import strict_json
from windknot_store import Blocked, atomic_json, digest, plain, read_json


VERSION = '2.4.2'
AGENT = 'lite'
MODEL = 'qwen3.5:4b'
OLLAMA_VERSION = '0.40.18'
MAX_GENERATION = 1024
MAX_REQUEST = 262144
LOOPBACK_PROVIDER = {'settings': {'baseURL': 'http://127.0.0.1:11434/v1'}}
TOOL_NAMES = {'discover', 'status', 'requirements', 'propose', 'progress', 'telemetry', 'prepare_escalation'}
TOOLS = sorted('lite_' + name for name in TOOL_NAMES)
READ_ONLY_TOOL_NAMES = ('lite_discover', 'lite_requirements', 'lite_status', 'lite_telemetry')
READ_ONLY_DENIED_TOOL_NAMES = ('lite_prepare_escalation', 'lite_progress', 'lite_propose')
READ_ONLY_SYSTEM = ('Read the supplied issue and repository context only. Use only the approved read-only '
                    'discovery, status, requirements and telemetry tools. Never propose, progress, '
                    'escalate, write, or claim task completion. Report inaccessible evidence as unknown.')
READ_ONLY_PERMISSION_SHA256 = '091b7dcf829f56b2e5cd538989760fdd8c9a185a403cad5f8371f3e09933cb46'
MCP_API = '/api/experimental/mcp/lite'


def prompt_budget(request, context):
    """Bound the text-only Qwen renderer before dispatching an OpenCode request."""
    messages = request['messages']
    tools = request.get('tools') or []
    if not isinstance(messages, list) or not messages or not isinstance(tools, list):
        raise Blocked('planner_request_shape_unsupported')
    for message in messages:
        content = message.get('content')
        if (message['role'] not in ('system', 'user', 'assistant', 'tool', 'developer')
                or not (content is None or isinstance(content, str)
                        or isinstance(content, list) and all(part.get('type') == 'text'
                            and isinstance(part.get('text'), str) for part in content))):
            raise Blocked('planner_requires_text_only_messages')
    names = [tool['function']['name'] for tool in tools if tool['type'] == 'function']
    if len(names) != len(tools) or not set(names) <= set(TOOLS) or len(names) != len(set(names)):
        raise Blocked('planner_unapproved_tool_schema')

    def renderer_bytes(value):
        # ASCII JSON bounds text bytes and JSON escaping, including Go's extra HTML escapes.
        encoded = json.dumps(value, ensure_ascii=True)
        return len(encoded) + 5 * sum(encoded.count(char) for char in '<>&')

    # Bound the versioned tool pre/postamble, role and thinking markers, and XML tool calls.
    call_overhead = 0
    for message in messages:
        for call in message.get('tool_calls') or []:
            arguments = strict_json(call['function']['arguments'])
            if not isinstance(arguments, dict):
                raise Blocked('planner_tool_arguments_unsupported')
            call_overhead += 128 + 64 * len(arguments) + renderer_bytes(arguments)
    bound = {'history_upper_bound': renderer_bytes(messages),
             'schemas_upper_bound': renderer_bytes(tools),
             'template_reserve': 1536 + 96 * len(messages) + 32 * len(tools) + call_overhead,
             'generation_reserve': MAX_GENERATION, 'context': context}
    if sum(value for key, value in bound.items() if key != 'context') > context:
        raise Blocked('planner_context_budget_exceeded_start_fresh_or_compact')
    return bound


def ollama_context():
    from lite_mission import Ollama

    client = Ollama()
    version = client.request('GET', '/api/version', timeout=3)
    runtime = client.request('POST', '/api/show', {'model': MODEL}, timeout=3)
    parameters = [line.split() for line in runtime.get('parameters', '').splitlines()
                  if line.split()[:1] == ['num_ctx']]
    if (version.get('version') != OLLAMA_VERSION or runtime.get('template', '').strip() != '{{ .Prompt }}'
            or runtime['model_info'].get('general.architecture') not in {'qwen35', 'qwen3.5'}
            or len(parameters) != 1 or len(parameters[0]) != 2
            or not parameters[0][1].isdigit() or not 16384 <= int(parameters[0][1]) <= 65536):
        raise Blocked('planner_requires_approved_qwen_renderer_and_explicit_num_ctx')
    return int(parameters[0][1])


def local_planner_tags():
    from lite_mission import Ollama

    tags = Ollama().request('GET', '/api/tags', timeout=3)['models']
    matches = [tag for tag in tags if tag['name'] == MODEL and not tag.get('remote_host')
               and not tag.get('remote_model')]
    if len(matches) != 1:
        raise Blocked('planner_model_not_approved')
    return matches


class BudgetHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != '/api/tags':
            self.send_error(404)
            return
        try:
            payload = json.dumps({'models': local_planner_tags()}).encode('utf-8')
        except (OSError, ValueError, KeyError, Blocked):
            self.send_error(503)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        if self.path == '/api/show':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 1024:
                    raise ValueError
                payload = strict_json(self.rfile.read(size).decode('utf-8'))
                if payload.get('model', payload.get('name')) != MODEL:
                    raise ValueError
                local_planner_tags()
            except (OSError, ValueError, KeyError, AttributeError, Blocked):
                self.send_error(403)
                return
            self.forward('POST', json.dumps({'model': MODEL}).encode('ascii'))
            return
        if (self.path != '/v1/chat/completions'
                or not secrets.compare_digest(self.headers.get('Authorization', ''),
                                               'Bearer ' + self.server.secret)):
            self.send_error(403)
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= MAX_REQUEST:
                raise Blocked('planner_request_size_unsupported')
            payload = strict_json(self.rfile.read(size).decode('utf-8'))
            if payload.get('model') != MODEL:
                raise Blocked('planner_model_not_approved')
            local_planner_tags()
            bound = prompt_budget(payload, ollama_context())
            requested = payload.get('max_completion_tokens', payload.get('max_tokens', MAX_GENERATION))
            if type(requested) is not int or requested <= 0:
                raise Blocked('planner_generation_budget_invalid')
            payload['max_tokens'] = min(requested, MAX_GENERATION)
            payload.pop('max_completion_tokens', None)
            if payload.get('stream'):
                payload['stream_options'] = {'include_usage': True}
        except Blocked as error:
            self.block(str(error))
            return
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            self.block('planner_budget_unavailable')
            return
        self.forward('POST', json.dumps(payload).encode('utf-8'), bound)

    def block(self, reason):
        atomic_json(self.server.usage / (uuid4().hex + '.json'), {'outcome': 'blocked', 'reason': reason})
        data = json.dumps({'error': {'message': reason, 'type': 'invalid_request_error'}}).encode('ascii')
        self.send_response(400)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(data)

    def forward(self, method, body=None, bound=None):
        connection = http.client.HTTPConnection('127.0.0.1', 11434, timeout=120)
        observed = None
        started = time.monotonic()
        try:
            connection.request(method, self.path, body=body, headers={'Content-Type': 'application/json'})
            response = connection.getresponse()
            media = response.getheader('Content-Type', 'application/json')
            self.send_response(response.status)
            self.send_header('Content-Type', media)
            self.end_headers()
            if 'text/event-stream' in media:
                while line := response.readline(MAX_REQUEST):
                    if line.startswith(b'data: {'):
                        observed = strict_json(line[6:].decode('utf-8')).get('usage') or observed
                    self.wfile.write(line)
                    self.wfile.flush()
            else:
                data = response.read(MAX_REQUEST + 1)
                if len(data) > MAX_REQUEST:
                    return
                if bound and response.status == 200:
                    observed = strict_json(data.decode('utf-8')).get('usage')
                self.wfile.write(data)
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            connection.close()
            if bound:
                usage = {key: observed[key] for key in ('prompt_tokens', 'completion_tokens')
                         if isinstance(observed, dict) and type(observed.get(key)) is int}
                atomic_json(self.server.usage / (uuid4().hex + '.json'),
                            {**bound, **usage, 'elapsed_ms': round((time.monotonic() - started) * 1000),
                             'outcome': 'measured' if len(usage) == 2 else 'unmeasured'})


@contextmanager
def budget_gateway(workspace):
    with ThreadingHTTPServer(('127.0.0.1', 0), BudgetHandler) as server:
        server.secret = secrets.token_urlsafe(32)
        server.usage = workspace / 'planner-usage'
        server.usage.mkdir(exist_ok=True)
        plain(server.usage, stat.S_ISDIR)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield {'baseURL': f'http://127.0.0.1:{server.server_port}/v1', 'apiKey': server.secret}
        finally:
            server.shutdown()
            thread.join()


def rule(action, resource, effect):
    return {'action': action, 'resource': resource, 'effect': effect}


def profile(request):
    template = Path(request['template']).read_bytes()
    backend = Path(request['backend_path'])
    if (digest(template) != request['identity']['config_sha256']
            or digest(backend.read_bytes()) != request['identity']['backend_sha256']):
        raise Blocked('opencode_profile_or_backend_hash_mismatch')
    config = strict_json(template.decode('utf-8'))
    agents = config['agents']
    policies = config['policies']
    deny = [rule(action, '*', 'deny') for action in
            ('provider.use', 'mcp.use', 'tool.use', 'skill.use', 'plugin.use',
             'websearch.use', 'integration.connect')]
    allow = [rule('provider.use', 'ollama', 'allow'), rule('mcp.use', 'lite', 'allow'),
             *(rule('tool.use', tool + ':*', 'allow') for tool in TOOLS)]
    permissions = agents[AGENT]['permissions']
    if (config['default_agent'] != AGENT or config['model'] != 'ollama/' + MODEL
            or config['providers'] != {'ollama': LOOPBACK_PROVIDER}
            or config['warming'] != {'duration': 'off'} or config['snapshots'] is not False
            or config['compaction'] != {'auto': False}
            or set(agents) != {AGENT, 'title', 'summary'}
            or agents[AGENT].keys() != {'description', 'mode', 'model', 'steps', 'system', 'permissions'}
            or agents[AGENT]['model'] != 'ollama/' + MODEL
            or any(agents[name] != {'model': 'ollama/' + MODEL} for name in ('title', 'summary'))
            or len(policies) != len(deny) + len(allow)
            or any(item not in policies for item in deny + allow)
            or any(policies.index(item) < policies.index(rule(item['action'], '*', 'deny'))
                   for item in allow)
            or not permissions or permissions[0] != rule('*', '*', 'deny')
            or len(permissions) != len(TOOLS) + 1
            or any(rule(tool, '*', 'allow') not in permissions for tool in TOOLS)):
        raise Blocked('opencode_profile_restrictions_mismatch')
    if config.keys() != {'$schema', 'model', 'default_agent', 'warming', 'compaction', 'snapshots',
                         'providers', 'policies', 'agents', 'mcp'}:
        raise Blocked('opencode_profile_unexpected_setting')
    mcp = config['mcp']
    if mcp.keys() != {'servers'} or mcp['servers'].keys() != {'lite'}:
        raise Blocked('opencode_profile_unexpected_mcp')
    server = mcp['servers']['lite']
    if (server.keys() != {'type', 'command', 'environment', 'protocol', 'codemode', 'timeout'}
            or server['type'] != 'local' or server['protocol'] != 'legacy'
            or server['codemode'] is not False
            or server['environment'] != {'LITE_SYNTHETIC_ENABLED': '1', 'LITE_CONSUMER_ENABLED': '0'}):
        raise Blocked('opencode_profile_unexpected_mcp')
    server['command'] = [request['python'], '-B', '-E', '-s', '-u', '-X', 'utf8', str(backend)]
    server['cwd'] = request['source']
    return config


def read_only_permission_material():
    """Return the fixed, hash-pinned permissions for an isolated candidate probe."""
    return {'policies': [rule('tool.use', '*', 'deny'),
                         *(rule('tool.use', name + ':*', 'deny')
                           for name in READ_ONLY_DENIED_TOOL_NAMES),
                         *(rule('tool.use', name + ':*', 'allow')
                           for name in READ_ONLY_TOOL_NAMES)],
            'agent_permissions': [rule('*', '*', 'deny'),
                                  *(rule(name, '*', 'deny')
                                    for name in READ_ONLY_DENIED_TOOL_NAMES),
                                  *(rule(name, '*', 'allow')
                                    for name in READ_ONLY_TOOL_NAMES)],
            'system': READ_ONLY_SYSTEM}


def read_only_permission_digest():
    encoded = json.dumps(read_only_permission_material(), sort_keys=True,
                         separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return digest(encoded)


def verify_read_only_profile(config):
    """Fail closed unless a candidate-only config exactly matches the pinned read-only profile."""
    material = read_only_permission_material()
    if not isinstance(config, dict):
        raise Blocked('opencode_read_only_profile_hash_or_permissions_mismatch')
    configured_policies = config.get('policies')
    agents = config.get('agents')
    agent = agents.get(AGENT) if isinstance(agents, dict) else None
    if (not isinstance(configured_policies, list)
            or any(not isinstance(item, dict) for item in configured_policies)
            or not isinstance(agent, dict)):
        raise Blocked('opencode_read_only_profile_hash_or_permissions_mismatch')
    policies = [item for item in configured_policies
                if item.get('action') == 'tool.use']
    permissions = agent.get('permissions')
    expected_policies = material['policies']
    if (policies != expected_policies
            or permissions != material['agent_permissions']
            or agent.get('system') != material['system']
            or read_only_permission_digest() != READ_ONLY_PERMISSION_SHA256):
        raise Blocked('opencode_read_only_profile_hash_or_permissions_mismatch')
    return READ_ONLY_PERMISSION_SHA256


def read_only_profile(request):
    """Derive a read-only candidate profile without modifying the production template."""
    config = profile(request)
    material = read_only_permission_material()
    config['policies'] = ([item for item in config['policies']
                           if item.get('action') != 'tool.use'] + material['policies'])
    config['agents'][AGENT]['permissions'] = material['agent_permissions']
    config['agents'][AGENT]['system'] = material['system']
    verify_read_only_profile(config)
    return config


def session_profile(request, profile_mode):
    if profile_mode == 'production':
        return profile(request)
    if profile_mode == 'candidate_read_only' and request.get('channel') == 'candidate':
        return read_only_profile(request)
    raise Blocked('opencode_candidate_read_only_profile_unavailable')


class BasicJobLimits(ctypes.Structure):
    _fields_ = [('per_process', ctypes.c_longlong), ('per_job', ctypes.c_longlong),
                ('flags', wintypes.DWORD), ('min_working_set', ctypes.c_size_t),
                ('max_working_set', ctypes.c_size_t), ('active_processes', wintypes.DWORD),
                ('affinity', ctypes.c_size_t), ('priority', wintypes.DWORD),
                ('scheduling', wintypes.DWORD)]


class ExtendedJobLimits(ctypes.Structure):
    _fields_ = [('basic', BasicJobLimits), ('io', ctypes.c_ulonglong * 6),
                ('process_memory', ctypes.c_size_t), ('job_memory', ctypes.c_size_t),
                ('peak_process_memory', ctypes.c_size_t), ('peak_job_memory', ctypes.c_size_t)]


class WindowsJob:
    """Own the verifier's server and its child processes for the lifetime of the handle."""
    def __init__(self):
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel.CreateJobObjectW.restype = wintypes.HANDLE
        kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                                   wintypes.LPVOID, wintypes.DWORD]
        kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel = kernel
        self.handle = kernel.CreateJobObjectW(None, None)
        limits = ExtendedJobLimits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.handle or not kernel.SetInformationJobObject(
                self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            self.close()
            raise Blocked('opencode_private_process_isolation_unavailable')

    def assign(self, pid):
        process = self.kernel.OpenProcess(0x101, False, pid)  # PROCESS_SET_QUOTA | PROCESS_TERMINATE
        try:
            if not process or not self.kernel.AssignProcessToJobObject(self.handle, process):
                raise Blocked('opencode_private_process_isolation_unavailable')
        finally:
            if process:
                self.kernel.CloseHandle(process)

    def close(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None


class Server:
    def __init__(self, workspace, request, environment):
        self.workspace = workspace
        self.cli = request['opencode']
        self.env = environment
        self.password = secrets.token_urlsafe(32)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            self.port = listener.getsockname()[1]
        self.url = f'http://127.0.0.1:{self.port}'
        self.job = WindowsJob()
        try:
            self.process = subprocess.Popen(
                [self.cli, 'serve', '--hostname', '127.0.0.1', '--port', str(self.port)],
                cwd=workspace, env={**environment, 'OPENCODE_SERVER_PASSWORD': self.password},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                self.job.assign(self.process.pid)
            except Blocked:
                self.process.terminate()
                self.process.wait(timeout=5)
                raise
        except BaseException:
            self.job.close()
            raise

    def call(self, method, path, *, authenticated=True, timeout=5):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=timeout)
        headers = {}
        if authenticated:
            secret = base64.b64encode(('opencode:' + self.password).encode('ascii')).decode('ascii')
            headers['Authorization'] = 'Basic ' + secret
        try:
            connection.request(method, path, headers=headers)
            response = connection.getresponse()
            raw = response.read(262145)
            if len(raw) > 262144:
                raise Blocked('opencode_api_response_too_large')
            data = strict_json(raw.decode('utf-8')) if raw and response.status == 200 else None
            return response.status, data
        finally:
            connection.close()

    def startup(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and self.process.poll() is None:
            try:
                code, info = self.call('GET', '/api/info', timeout=1)
            except OSError:
                time.sleep(0.15)
                continue
            if (code != 200 or info.get('version') != VERSION
                    or info.get('pid') != self.process.pid
                    or not Path(info['paths']['tmp']).resolve().is_relative_to(self.workspace)
                    or self.call('GET', '/api/info', authenticated=False)[0] != 401):
                raise Blocked('opencode_private_server_identity_mismatch')
            return info['version']
        raise Blocked('opencode_private_server_unavailable')

    def get(self, path):
        code, data = self.call('GET', path)
        if code != 200:
            raise Blocked('opencode_read_only_preflight_request_failed')
        return data

    def location_data(self, path):
        result = self.get(path)
        if Path(result['location']['directory']).resolve() != self.workspace:
            raise Blocked('opencode_location_mismatch')
        return result['data']

    def connect(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            entries = self.location_data('/api/mcp')
            if not entries:
                time.sleep(0.15)
                continue
            if len(entries) != 1 or entries[0]['name'] != AGENT:
                raise Blocked('opencode_unexpected_mcp_registration')
            state = entries[0]['status']['status']
            if state == 'connected':
                return
            if state != 'pending':
                raise Blocked('opencode_lite_connection_failed')
            code, _ = self.call('POST', MCP_API + '/connect', timeout=10)
            if code != 204:
                raise Blocked('opencode_lite_registration_failed')
        raise Blocked('opencode_lite_registration_timed_out')

    def run(self):
        client = subprocess.Popen([self.cli, '--server', self.url, str(self.workspace)],
                                  cwd=self.workspace,
                                  env={**self.env, 'OPENCODE_PASSWORD': self.password})
        try:
            self.job.assign(client.pid)
        except Blocked:
            client.terminate()
            client.wait(timeout=5)
            raise
        return client.wait()

    def close(self):
        try:
            if self.process.poll() is None:
                self.call('POST', MCP_API + '/disconnect', timeout=3)
        except (OSError, http.client.HTTPException, Blocked):
            pass
        finally:
            self.job.close()
            self.process.wait(timeout=5)


def verify_config(server, workspace, config):
    if Path(server.get('/api/location')['directory']).resolve() != workspace:
        raise Blocked('opencode_location_mismatch')
    sources = server.get('/api/config')
    expected = {'directory': workspace / 'config/opencode', 'document': workspace / 'opencode.jsonc'}
    if len(sources) != len(expected) or {source['type']: Path(source['path']).resolve()
                                         for source in sources} != expected:
        raise Blocked('opencode_unexpected_configuration_sources')
    effective = next(source['info'] for source in sources if source['type'] == 'document')
    if (effective['policies'] != config['policies'] or effective['default_agent'] != AGENT
            or effective['model'] != {'providerID': 'ollama', 'model': MODEL}
            or effective['providers'] != config['providers']):
        raise Blocked('opencode_effective_configuration_mismatch')


def verify_profile(server, config, *, read_only=False):
    if read_only:
        verify_read_only_profile(config)
    agents = server.location_data('/api/agent')
    lite = [agent for agent in agents if agent['id'] == AGENT]
    configured = config['agents'][AGENT]['permissions']
    defaults = [rule('*', '*', 'allow'), rule('read', '*.env', 'ask'),
                rule('read', '*.env.*', 'ask'), rule('read', '*.env.example', 'allow')]
    suffix = [rule('browser', '*', 'deny'), rule('skill', 'browser', 'deny')]
    if (len(lite) != 1 or lite[0]['mode'] != 'primary' or lite[0]['hidden']
            or lite[0]['model'] != {'id': MODEL, 'providerID': 'ollama'}
            or lite[0]['permissions'] != defaults + configured + suffix):
        raise Blocked('opencode_effective_lite_agent_mismatch')
    providers = server.location_data('/api/provider')
    endpoint = config['providers']['ollama']['settings']['baseURL']
    if (len(providers) != 1 or providers[0]['id'] != 'ollama'
            or providers[0]['settings'].get('baseURL') != endpoint):
        raise Blocked('opencode_effective_provider_not_local')
    model = server.location_data('/api/model/default')
    if not model or model['providerID'] != 'ollama' or model['modelID'] != MODEL:
        raise Blocked('opencode_default_local_model_unavailable')


def verify_catalogue(receipts, challenge, request):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        records = list(receipts.glob('*.json'))
        if records:
            break
        time.sleep(0.1)
    else:
        raise Blocked('opencode_lite_catalogue_not_observed')
    backend = Path(request['backend_path']).resolve()
    for path in records:
        record = read_json(path)
        required = {'challenge', 'pid', 'backend', 'backend_sha256', 'server', 'tools'}
        if (not isinstance(record, dict) or not required.issubset(record)
                or not isinstance(record['backend'], str)):
            raise Blocked('opencode_lite_backend_or_catalogue_mismatch')
        if (record['challenge'] != challenge or path.stem != str(record['pid'])
                or Path(record['backend']).resolve() != backend
                or record['backend_sha256'] != request['identity']['backend_sha256']
                or record['server'] != {'name': 'lite', 'version': '5.1.0'}
                or record['tools'] != sorted(TOOL_NAMES)):
            raise Blocked('opencode_lite_backend_or_catalogue_mismatch')
    return ['lite_' + name for name in record['tools']]


def managed_profile(workspace, config, gateway):
    managed = workspace / 'opencode.jsonc'
    if managed.exists():
        plain(managed, stat.S_ISREG)
        previous = strict_json(managed.read_text(encoding='utf-8'))
        settings = previous.get('providers', {}).get('ollama', {}).get('settings', {})
        if (settings.keys() == {'baseURL', 'apiKey'}
                and re.fullmatch(r'http://127\.0\.0\.1:[0-9]{1,5}/v1', settings['baseURL'])
                and re.fullmatch(r'[A-Za-z0-9_-]{43}', settings['apiKey'])):
            previous['providers']['ollama']['settings'] = LOOPBACK_PROVIDER['settings']
        if previous != config:
            raise Blocked('opencode_managed_profile_changed')
    config['providers'] = {'ollama': {'settings': gateway}}
    atomic_json(managed, config)


@contextmanager
def open_session(request):
    profile_mode = request.get('profile_mode', 'production')
    workspace = Path(request['workspace']).resolve()
    config = session_profile(request, profile_mode)
    if digest(Path(request['opencode']).read_bytes()) != request['opencode_sha256']:
        raise Blocked('opencode_executable_hash_mismatch')
    challenge = secrets.token_hex(16)
    temp_home = workspace / 'tmp'
    temp_home.mkdir(exist_ok=True)
    plain(temp_home, stat.S_ISDIR)
    with (TemporaryDirectory(prefix='mcp-', dir=workspace) as folder,
          budget_gateway(workspace) as gateway):
        managed_profile(workspace, config, gateway)
        receipts = Path(folder)
        env = {**request['environment'], 'LITE_STARTUP_CHALLENGE': challenge,
               'LITE_STARTUP_RECEIPTS': str(receipts), 'OPENCODE_DISABLE_AUTOUPDATE': 'true',
               'OPENCODE_DISABLE_MODELS_FETCH': 'true', 'OPENCODE_DISABLE_FREE_MODELS': 'true',
               'TEMP': str(temp_home), 'TMP': str(temp_home)}
        server = Server(workspace, request, env)
        try:
            version = server.startup()
            verify_config(server, workspace, config)
            server.connect()
            verify_profile(server, config, read_only=profile_mode == 'candidate_read_only')
            tools = verify_catalogue(receipts, challenge, request)
            result = {
                'identity': request['identity'], 'backend_path': request['backend_path'],
                'agent': AGENT, 'model': 'ollama/' + MODEL, 'opencode_version': version,
                'tools': tools, 'provider': 'ollama', 'local_only': True, 'mcp_connected': True
            }
            if profile_mode == 'candidate_read_only':
                result['profile'] = {'mode': profile_mode,
                                     'permissions_sha256': READ_ONLY_PERMISSION_SHA256,
                                     'allowed_tools': list(READ_ONLY_TOOL_NAMES),
                                     'denied_tools': list(READ_ONLY_DENIED_TOOL_NAMES)}
            yield result, server.run
        finally:
            server.close()
