"""Host fixtures for request counting and controlled Cedar changes."""

from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import subprocess
import threading
import time
from urllib.request import ProxyHandler, Request, build_opener


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def do_GET(self):
        with self.server.request_lock:
            self.server.requests[self.path] += 1
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'OK')


def start_http(stack, port):
    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    server.daemon_threads = True
    server.requests = Counter()
    server.request_lock = threading.Lock()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class HostChecks:
    def __init__(self, workspace, servers, command, environment, log, manager):
        self.directory = workspace / 'scratch/host-checks'
        self.directory.mkdir()
        self.servers = servers
        self.command = command
        self.cwd = Path(__file__).resolve().parent
        self.environment = environment.copy()
        self.log = log
        self.manager = manager
        self.policies = json.loads((self.cwd / 'policies.json').read_text())
        self.opener = build_opener(ProxyHandler({}))
        self.process = None
        self.stopped = threading.Event()
        self.thread = None

    def start_cedar(self, bad_credentials=False):
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=10)
        environment = self.environment.copy()
        if bad_credentials:
            environment['CEDAR_AGENT_EVALUATION_AUTHENTICATION'] = secrets.token_hex(24)
        self.process = subprocess.Popen(self.command, env=environment, cwd=self.cwd,
                                        stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 15
        while self.process.poll() is None and time.monotonic() < deadline:
            result = self.manager.authorize('researcher', 'data/file1.txt', 'read')
            if result.decision == 'Allow' and not result.errors:
                return
            time.sleep(0.05)
        raise RuntimeError('Cedar did not become ready')

    def start(self):
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def close(self):
        self.stopped.set()
        if self.thread:
            self.thread.join(timeout=30)
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        if self.thread and self.thread.is_alive():
            raise RuntimeError('Host checks did not stop')

    def set_policies(self, policies):
        request = Request('http://127.0.0.1:8180/v1/policies', method='PUT',
                          data=json.dumps(policies).encode(),
                          headers={'Authorization': self.environment['CEDAR_AGENT_AUTHENTICATION'],
                                   'Content-Type': 'application/json'})
        with self.opener.open(request, timeout=5) as response:
            assert response.status == 200

    def request_count(self):
        total = 0
        for server in self.servers:
            with server.request_lock:
                total += sum(server.requests.values())
        return total

    def apply(self, action):
        if action == 'request-count':
            return self.request_count()
        if action == 'deny-resolve':
            self.set_policies(self.policies + [{'id': 'eval-deny-resolve', 'content':
                'forbid(principal, action == Action::"resolve", resource);'}])
        elif action == 'revoke':
            policies = [p for p in self.policies if p['id'] not in
                        ('researcher-localhost-connect', 'researcher-employees')]
            self.set_policies(policies + [{'id': 'eval-revoke-file', 'content':
                'forbid(principal, action, resource == Resource::"data/file2.txt");'}])
        elif action == 'bad-credentials':
            # Change Cedar's expected credential, leaving PostgreSQL's file untouched.
            self.start_cedar(bad_credentials=True)
        elif action == 'restore':
            self.set_policies(self.policies)
        elif action == 'restore-credentials':
            self.start_cedar()
        else:
            raise ValueError('Unknown host check')
        return None

    def serve(self):
        previous = None
        while not self.stopped.wait(0.01):
            request_file = self.directory / 'request.json'
            if not request_file.exists():
                continue
            request = json.loads(request_file.read_text())
            if request['id'] == previous:
                continue
            previous = request['id']
            try:
                response = {'id': previous, 'result': self.apply(request['action'])}
            except Exception as error:
                # Report the error type without exposing credentials or server output.
                response = {'id': previous, 'error': type(error).__name__}
            temporary = self.directory / 'response.tmp'
            temporary.write_text(json.dumps(response))
            temporary.replace(self.directory / 'response.json')

    def check_inactive_requests(self):
        for server in self.servers:
            with server.request_lock:
                assert server.requests['/inactive'] == 0
