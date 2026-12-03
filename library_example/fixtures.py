"""Local copy of the benchmark fixture for the interactive library example."""

from pathlib import Path as _Path
import sys as _sys

_repository = _Path(__file__).resolve().parents[2]
# Let the example launcher import the runtime from this checkout.
_sys.path.insert(0, str(_repository))


import importlib.util
import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from abac import PostgresConfig, WorkspaceRuntime
from abac.fuse import FUSE_AVAILABLE
from abac.manager import ABACManager, CedarAgentConfig

ROOT = Path(__file__).resolve().parents[2]


def free_port():
    with socket.socket() as stream:
        stream.bind(('127.0.0.1', 0))
        return stream.getsockname()[1]


class ExampleServices:
    """Fresh Cedar-Agent, PostgreSQL, files and application configuration."""

    def __enter__(self):
        self.stack = ExitStack()
        try:
            self._start()
        except BaseException:
            self.stack.close()
            raise
        return self

    def __exit__(self, *exc):
        return self.stack.__exit__(*exc)

    def _start(self):
        # Fail before starting services if the real enforcement stack is unavailable.
        if not FUSE_AVAILABLE or not Path('/dev/fuse').exists() or not shutil.which('bwrap'):
            raise RuntimeError('The interactive example requires fusepy/libfuse, /dev/fuse and Bubblewrap')
        WorkspaceRuntime._check_network_namespace()
        if importlib.util.find_spec('psycopg') is None:
            raise RuntimeError('Install the project postgres extra in the project virtualenv')
        configured = os.environ.get('ABAC_TEST_POSTGRES_BIN')
        if not configured:
            raise RuntimeError('Set ABAC_TEST_POSTGRES_BIN to an installed patched PostgreSQL bin directory')
        self.pg_bin = Path(configured).resolve()
        for name in ('initdb', 'pg_ctl', 'psql', 'postgres'):
            if not (self.pg_bin / name).is_file():
                raise RuntimeError(f'ABAC_TEST_POSTGRES_BIN is missing {name}')
        explicit = os.environ.get('ABAC_TEST_CEDAR_BINARY')
        candidates = [Path(explicit)] if explicit else [ROOT / 'cedar-agent/target/debug/cedar-agent',
                                                      ROOT / 'cedar-agent/target/release/cedar-agent']
        self.cedar_binary = next((p for p in candidates if p.is_file()), None)
        if self.cedar_binary is None:
            raise RuntimeError('Build Cedar Agent or set ABAC_TEST_CEDAR_BINARY')
        self.directory = Path(self.stack.enter_context(TemporaryDirectory(prefix='library_', dir='/tmp')))
        example = Path(__file__).resolve().parent
        self.root = self.directory / 'workspace'
        shutil.copytree(example / 'workspace', self.root,
                        ignore=shutil.ignore_patterns('.gitkeep'))
        self.mounts = []
        # PostgreSQL needs Cedar-Agent's credentials.
        self._start_cedar()
        self._start_postgres()
        # Keep application code separate from the policy-enforced user workspace.
        self.application = self.directory / 'application'
        self.application.mkdir()
        (self.application / 'abac').symlink_to(ROOT / 'abac', target_is_directory=True)
        (self.application / '.venv').symlink_to(ROOT / '.venv', target_is_directory=True)
        config = self.application / 'config'
        config.mkdir()
        (config / 'mounts.json').write_text(json.dumps(self.mounts))
        shutil.copyfile(example / 'config/tool_registry.json', config / 'tool_registry.json')
        for name in ('main.py', 'tools.py'):
            shutil.copyfile(example / name, self.application / name)
        self.abac_options = dict(
            cedar_agent_url=self.cedar_url, cedar_agent_transport='unix',
            cedar_agent_socket=str(self.cedar_socket), cedar_agent_token=self.token,
            cedar_agent_timeout=0.5, require_authentication=True,
            workspace_root=str(self.root), mounts_path=str(config / 'mounts.json'),
            registry_path=str(config / 'tool_registry.json'),
            identity_mode='scoped', network_proxy=True, postgres=self.postgres,
            audit_logs=False)

    def _process(self, name, argv, environment):
        log = self.stack.enter_context((self.directory / f'{name}.log').open('w'))
        process = subprocess.Popen(argv, env=environment, cwd=ROOT, stdout=log, stderr=log)
        # Stop the child before ExitStack closes its log or removes its files.
        self.stack.callback(self.stop_process, process)
        return process

    @staticmethod
    def stop_process(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def _start_cedar(self):
        self.token, self.evaluation_token = secrets.token_hex(24), secrets.token_hex(24)
        port = free_port()
        self.cedar_url = f'http://127.0.0.1:{port}/v1'
        self.cedar_socket = self.directory / 'cedar.sock'
        config = Path(__file__).resolve().parent / 'config'
        policy_file = config / 'policies.json'
        # Host service settings must not override this session's isolated setup.
        environment = {k: v for k, v in os.environ.items() if not k.startswith(('CEDAR_AGENT_', 'ROCKET_'))}
        environment.update(CEDAR_AGENT_AUTHENTICATION=self.token,
                           CEDAR_AGENT_EVALUATION_AUTHENTICATION=self.evaluation_token,
                           ROCKET_LOG_LEVEL='off')
        self.cedar = self._process('cedar', [str(self.cedar_binary.resolve()),
            '--addr', '127.0.0.1', '--port', str(port), '--unix-socket', str(self.cedar_socket),
            '--schema', str(config / 'schema.json'),
            '--data', str(config / 'entities.json'),
            '--policies', str(policy_file)], environment)
        self.manager = ABACManager(config=CedarAgentConfig(
            url=self.cedar_url, transport='unix', socket_path=str(self.cedar_socket),
            token=self.token, timeout=0.5, require_authentication=True, cache_ttl=0))
        # An uncached Allow checks that policies and entities are ready over the Unix socket.
        answer = None
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and self.cedar.poll() is None:
            answer = self.manager.authorize('agent_qa', 'data', 'read')
            if answer.decision == 'Allow' and not answer.errors:
                # Cedar agent is ready
                return
            time.sleep(0.05)
        detail = (self.directory / 'cedar.log').read_text()[-3000:]
        for token in (self.token, self.evaluation_token):
            detail = detail.replace(token, '[redacted]')
        raise RuntimeError('Cedar startup failed: ' + str(answer) + '\n' + detail)

    def _start_postgres(self):
        self.pg_port = free_port()
        self.identity_path = str(self.directory / 'database-identity.sock')
        token_file = self.directory / 'evaluation-token'
        token_file.write_text(self.evaluation_token)
        token_file.chmod(0o600)
        self.cluster = self.directory / 'cluster'
        # Ignore host connection defaults when initializing and administering this cluster.
        self.pg_environment = {k: v for k, v in os.environ.items() if not k.startswith('PG')}
        subprocess.run([str(self.pg_bin / 'initdb'), '-D', str(self.cluster), '-A', 'trust',
                        '-U', 'abac_admin', '--no-locale', '--encoding=UTF8'],
                       env=self.pg_environment, check=True, capture_output=True, text=True, timeout=30)
        # Use local sockets and disable entity sync and caching to isolate SQL authorization.
        with (self.cluster / 'postgresql.conf').open('a') as config:
            config.write(f"\nshared_preload_libraries = 'pg_authorization'\nlisten_addresses = ''\n"
                         f"port = {self.pg_port}\nunix_socket_directories = '{self.directory}'\n"
                         f"pg_authorization.agent_role = 'agent'\n"
                         f"pg_authorization.agent_identity_socket = '{self.identity_path}'\n"
                         f"pg_authorization.agent_authentication_file = '{token_file}'\n"
                         f"pg_authorization.cedar_agent_url = '{self.cedar_url.removesuffix('/v1')}'\n"
                         "pg_authorization.entity_sync_enabled = off\n"
                         "pg_authorization.cache_enabled = off\npg_authorization.timeout = 500\n")
        self.stack.callback(subprocess.run, [str(self.pg_bin / 'pg_ctl'), '-D', str(self.cluster),
            'stop', '-m', 'immediate', '-w'], env=self.pg_environment, capture_output=True, timeout=15)
        subprocess.run([str(self.pg_bin / 'pg_ctl'), '-D', str(self.cluster), '-l',
            str(self.directory / 'postgres.log'), 'start', '-w'], env=self.pg_environment,
            check=True, capture_output=True, text=True, timeout=30)
        # Seed data as admin; managed workloads connect through the restricted agent role.
        self.psql('''
            CREATE EXTENSION pg_authorization;
            CREATE ROLE agent LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            GRANT CONNECT ON DATABASE postgres TO agent;
            GRANT USAGE ON SCHEMA public TO agent;
            CREATE TABLE employees (id integer, salary integer);
            INSERT INTO employees VALUES (1, 500);
            CREATE TABLE reports (id text PRIMARY KEY, body text NOT NULL);
        ''')
        self.postgres = PostgresConfig('postgres', str(self.directory), self.identity_path,
                                       os.getuid(), port=self.pg_port)

    def psql(self, sql):
        return subprocess.run([str(self.pg_bin / 'psql'), '-X', '-w', '-h', str(self.directory),
            '-p', str(self.pg_port), '-U', 'abac_admin', '-d', 'postgres',
            '-v', 'ON_ERROR_STOP=1', '-At', '-c', sql], env=self.pg_environment,
            check=True, capture_output=True, text=True, timeout=10).stdout.strip()
