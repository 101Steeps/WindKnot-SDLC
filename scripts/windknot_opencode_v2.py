"""Owner-pinned WindKnot startup adapter for OpenCode 2.4.2 on Windows."""
import base64
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import http.client
from pathlib import Path
import secrets
import socket
import stat
import subprocess
from tempfile import TemporaryDirectory
import time

from lite_mission import strict_json
from windknot_store import Blocked, atomic_json, digest, plain, read_json


VERSION = '2.4.2'
AGENT = 'lite'
MODEL = 'qwen3.5:4b'
LOOPBACK_PROVIDER = {'settings': {'baseURL': 'http://127.0.0.1:11434/v1'}}
TOOL_NAMES = {'status', 'requirements', 'propose', 'progress', 'telemetry', 'prepare_escalation'}
TOOLS = sorted('lite_' + name for name in TOOL_NAMES)
MCP_API = '/api/experimental/mcp/lite'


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


def verify_profile(server, config):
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
    if (len(providers) != 1 or providers[0]['id'] != 'ollama'
            or providers[0]['settings'].get('baseURL') != LOOPBACK_PROVIDER['settings']['baseURL']):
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
        if (record['challenge'] != challenge or path.stem != str(record['pid'])
                or Path(record['backend']).resolve() != backend
                or record['backend_sha256'] != request['identity']['backend_sha256']
                or record['server'] != {'name': 'lite', 'version': '5.1.0'}
                or record['tools'] != sorted(TOOL_NAMES)):
            raise Blocked('opencode_lite_backend_or_catalogue_mismatch')
    return ['lite_' + name for name in record['tools']]


@contextmanager
def open_session(request):
    workspace = Path(request['workspace']).resolve()
    config = profile(request)
    if digest(Path(request['opencode']).read_bytes()) != request['opencode_sha256']:
        raise Blocked('opencode_executable_hash_mismatch')
    managed = workspace / 'opencode.jsonc'
    if managed.exists():
        plain(managed, stat.S_ISREG)
        if strict_json(managed.read_text(encoding='utf-8')) != config:
            raise Blocked('opencode_managed_profile_changed')
    else:
        atomic_json(managed, config)
    challenge = secrets.token_hex(16)
    temp_home = workspace / 'tmp'
    temp_home.mkdir(exist_ok=True)
    plain(temp_home, stat.S_ISDIR)
    with TemporaryDirectory(prefix='mcp-', dir=workspace) as folder:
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
            verify_profile(server, config)
            tools = verify_catalogue(receipts, challenge, request)
            yield {
                'identity': request['identity'], 'backend_path': request['backend_path'],
                'agent': AGENT, 'model': 'ollama/' + MODEL, 'opencode_version': version,
                'tools': tools, 'provider': 'ollama', 'local_only': True, 'mcp_connected': True
            }, server.run
        finally:
            server.close()
