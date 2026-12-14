"""Mission Control: a loopback-only, standard-library web view of WindKnot state.

Phase 2 is read-only. The server keeps no workflow state: every response is a
fresh projection of the files the engine wrote. Sessions are created only by
exchanging a one-time bootstrap code printed at start-up, so the URL that reaches
a browser carries no reusable secret.
"""
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import threading
import time
from urllib.parse import parse_qs, quote, urlsplit

from windknot_projection import Projection

STATIC = Path(__file__).resolve().parent / 'mission_control'
TYPES = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
         '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml'}
COOKIE = 'wk_session'
ROLES = ('read', 'owner')
SECURITY_HEADERS = {
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; "
                               "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
                               "base-uri 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cache-Control': 'no-store',
}


class Sessions:
    """One-time bootstrap codes and the sessions they create, held only in memory."""

    def __init__(self):
        self.lock = threading.Lock()
        self.codes = {}
        self.sessions = {}

    def issue(self, role):
        if role not in ROLES:
            raise ValueError(role)
        code = secrets.token_urlsafe(32)
        with self.lock:
            self.codes[code] = role
        return code

    def redeem(self, code):
        with self.lock:
            role = self.codes.pop(code, None)
            if role is None:
                return None
            session = secrets.token_urlsafe(32)
            self.sessions[session] = role
            return session

    def role(self, session):
        with self.lock:
            return self.sessions.get(session)


class Handler(BaseHTTPRequestHandler):
    server_version = 'WindKnotMissionControl'
    sys_version = ''

    def log_message(self, format, *args):  # Requests are not logged: URLs may contain codes.
        return

    # ---- helpers -------------------------------------------------------------------
    def send(self, status, body=b'', content_type='application/json', headers=None):
        self.send_response(status)
        for key, value in {**SECURITY_HEADERS, **(headers or {})}.items():
            self.send_header(key, value)
        if body is not None:
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if body and self.command != 'HEAD':
            self.wfile.write(body)

    def json(self, value, status=HTTPStatus.OK):
        self.send(status, json.dumps(value, allow_nan=False).encode())

    def deny(self, status, reason):
        self.json({'error': reason}, status)

    def host_ok(self):
        port = self.server.server_address[1]
        return self.headers.get('Host') in (f'127.0.0.1:{port}', f'localhost:{port}')

    def origin_ok(self):
        origin = self.headers.get('Origin')
        port = self.server.server_address[1]
        return origin is None or origin in (f'http://127.0.0.1:{port}', f'http://localhost:{port}')

    def session_role(self):
        for part in (self.headers.get('Cookie') or '').split(';'):
            name, _, value = part.strip().partition('=')
            if name == COOKIE:
                return self.server.sessions.role(value)
        return None

    # ---- routing -------------------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self.host_ok():
            return self.deny(HTTPStatus.MISDIRECTED_REQUEST, 'host_not_allowed')
        if not self.origin_ok():
            return self.deny(HTTPStatus.FORBIDDEN, 'origin_not_allowed')
        url = urlsplit(self.path)
        if url.path == '/bootstrap':
            query = parse_qs(url.query)
            code = query.get('code', [''])[0]
            target = query.get('next', [''])[0]
            if not re.fullmatch(r'(#/[a-z]+(/[a-f0-9]{64})?)?', target):
                return self.deny(HTTPStatus.BAD_REQUEST, 'bootstrap_target_invalid')
            session = self.server.sessions.redeem(code)
            if session is None:
                return self.deny(HTTPStatus.FORBIDDEN, 'bootstrap_code_invalid_or_used')
            return self.send(HTTPStatus.SEE_OTHER, b'', headers={
                'Location': '/' + target,
                'Set-Cookie': f'{COOKIE}={session}; HttpOnly; SameSite=Strict; Path=/'})
        if url.path == '/favicon.ico':
            return self.send(HTTPStatus.NO_CONTENT, None)
        if url.path == '/style.css':
            return self.send(HTTPStatus.OK, (STATIC / 'style.css').read_bytes(), TYPES['.css'])
        role = self.session_role()
        if role is None:
            return self.send(HTTPStatus.UNAUTHORIZED, (STATIC / 'locked.html').read_bytes(),
                             TYPES['.html'])
        if url.path.startswith('/api/'):
            return self.api(url.path[5:], role)
        name = 'index.html' if url.path == '/' else url.path.lstrip('/')
        path = (STATIC / name).resolve()
        if path.parent != STATIC or path.suffix not in TYPES or not path.is_file():
            return self.deny(HTTPStatus.NOT_FOUND, 'not_found')
        self.send(HTTPStatus.OK, path.read_bytes(), TYPES[path.suffix])

    def do_POST(self):
        # Phase 2 is read-only; owner actions arrive with the owner-token phase.
        if not self.host_ok() or not self.origin_ok() or self.session_role() is None:
            return self.deny(HTTPStatus.FORBIDDEN, 'forbidden')
        self.deny(HTTPStatus.METHOD_NOT_ALLOWED, 'actions_not_enabled')

    def api(self, route, role):
        projection = self.server.projection
        parts = route.strip('/').split('/')
        if parts == ['whoami']:
            return self.json({'role': role, 'home': projection.redact(str(projection.home)),
                              'read_only': True})
        if parts == ['stream']:
            return self.stream()
        if parts in (['runtime'], ['models'], ['missions'], ['decisions'], ['events']):
            return self.json(getattr(projection, parts[0])())
        if len(parts) == 2 and parts[0] == 'missions':
            value = projection.mission(parts[1])
            return self.json(value) if value else self.deny(HTTPStatus.NOT_FOUND, 'mission_not_found')
        self.deny(HTTPStatus.NOT_FOUND, 'not_found')

    def stream(self):
        """Server-sent 'changed' events when recorded state changes. Read-only polling."""
        self.send_response(HTTPStatus.OK)
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.send_header('Content-Type', 'text/event-stream')
        self.end_headers()
        last = None
        deadline = time.monotonic() + 600
        try:
            while time.monotonic() < deadline and not self.server.stopping.is_set():
                current = self.server.projection.fingerprint()
                if current != last:
                    self.wfile.write(f'event: changed\ndata: {current}\n\n'.encode())
                    last = current
                else:
                    self.wfile.write(b': keep-alive\n\n')
                self.wfile.flush()
                self.server.stopping.wait(2)
        except (BrokenPipeError, ConnectionResetError):
            return


class MissionControl(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, home, port=0):
        super().__init__(('127.0.0.1', port), Handler)
        self.projection = Projection(home)
        self.sessions = Sessions()
        self.stopping = threading.Event()

    def bootstrap_url(self, role='read', target=''):
        url = f'http://127.0.0.1:{self.server_address[1]}/bootstrap?code={self.sessions.issue(role)}'
        return url + ('&next=' + quote(target, safe='') if target else '')

    def handle_error(self, request, client_address):
        # Browsers routinely drop connections (navigation, closed tabs); that is not an error.
        import sys
        if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            super().handle_error(request, client_address)

    def server_close(self):
        self.stopping.set()
        super().server_close()


def serve(home, port=0, announce=print):
    server = MissionControl(home, port)
    announce(json.dumps({'mission_control': f'http://127.0.0.1:{server.server_address[1]}/',
                         'open': server.bootstrap_url('read')}), flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
