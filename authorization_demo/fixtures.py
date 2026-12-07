"""Copy of the benchmark fixture adapted for the authorization demo."""

from pathlib import Path as _Path
import sys as _sys

_repository = _Path(__file__).resolve().parents[2]
# Let evaluators launched as scripts import the runtime from this checkout.
_sys.path.insert(0, str(_repository))


import importlib.util
import json
import os
import secrets
import shutil
import socket
import subprocess
import unittest
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from abac import PostgresConfig
from abac.fuse import FUSE_AVAILABLE
from abac.manager import ABACManager, CedarAgentConfig
from host_checks import HostChecks, start_http

ROOT = Path(__file__).resolve().parents[2]


def free_port():
    # Ask the OS for an available port for the temporary PostgreSQL cluster.
    with socket.socket() as stream:
        stream.bind(('127.0.0.1', 0))
        return stream.getsockname()[1]


def prepare_filesystem(root, external):
    # Seed the managed workspace with the demo's original data files.
    shutil.copytree(Path(__file__).resolve().parent / 'data', root / 'data')
    for name in ('scratch', 'output', 'scratch/target-dir', 'scratch/forbidden-directory'):
        (root / name).mkdir()
    for name, contents in {'scratch/target': 'target',
                           'scratch/target-dir/file': 'target',
                           'scratch/protected': 'protected',
                           'scratch/context-file': 'context',
                           'scratch/forbidden-directory/file': 'secret',
                           'output/write-only': 'original'}.items():
        (root / name).write_text(contents)
    # Exercise permitted links, forbidden targets, escapes, loops, and dangling links.
    links = {'relative-link': 'target', 'absolute-link': '/workspace/scratch/target',
             'nested-link': 'absolute-link', 'directory-link': 'target-dir',
             'dangling': 'missing', 'host-link': '/etc/passwd',
             'escape-link': '../../outside', 'forbidden-link': 'protected',
             'mount-link': '/workspace/inputs/input',
             'target-link': 'forbidden-directory/file',
             'forbidden-directory/link': '../target',
             'loop-a': 'loop-b', 'loop-b': 'loop-a',
             'file2-link': '../data/file2.txt'}
    for name, target in links.items():
        (root / 'scratch' / name).symlink_to(target)
    # A long chain exercises the symlink traversal limit.
    for index in range(41):
        (root / 'scratch' / f'chain-{index}').symlink_to(
            f'chain-{index + 1}' if index < 40 else 'target')
    # This separate source is mounted as inputs inside the managed workspace.
    (external / 'input').write_text('external')
    (external / 'blocked').write_text('blocked')
    (external / 'relative-link').symlink_to('input')
    (external / 'absolute-link').symlink_to('/workspace/inputs/input')
    (external / 'escape').symlink_to('/etc/passwd')
    (external / 'cross-source').symlink_to('/workspace/scratch/target')



class FullStackTestCase(unittest.TestCase):
    """Fresh Cedar, PostgreSQL, HTTP, files and application configuration."""

    def setUp(self):
        super().setUp()
        # Fail before starting services if the real enforcement stack is unavailable.
        if not FUSE_AVAILABLE or not Path('/dev/fuse').exists() or not shutil.which('bwrap'):
            raise RuntimeError('Full-stack tests require fusepy/libfuse, /dev/fuse and Bubblewrap')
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
        if not explicit or not Path(explicit).is_file():
            raise RuntimeError('Set ABAC_TEST_CEDAR_BINARY to a built Cedar Agent binary')
        self.cedar_binary = Path(explicit)
        self.stack = ExitStack()
        # unittest runs registered cleanups even when a later setup step fails.
        self.addCleanup(self.stack.close)
        # Short /tmp paths keep service and identity sockets within Unix path limits.
        self.directory = Path(self.stack.enter_context(TemporaryDirectory(prefix='authorization_', dir='/tmp')))
        self.root = self.directory / 'workspace'
        self.root.mkdir()
        self.external = self.directory / 'external'
        self.external.mkdir()
        prepare_filesystem(self.root, self.external)
        self.mounts = [{'source': str(self.external), 'target': 'inputs'}]
        # Cedar policies need the HTTP port; PostgreSQL needs Cedar's credentials.
        self._start_http()
        self._start_cedar()
        self._start_postgres()
        # Evaluators supply the workload and call ABAC.run() with this application.
        self.application = self.directory / 'application'
        self.application.mkdir()
        # Make the runtime and virtual environment available to the application bundle.
        (self.application / 'abac').symlink_to(ROOT / 'abac', target_is_directory=True)
        (self.application / '.venv').symlink_to(ROOT / '.venv', target_is_directory=True)
        config = self.application / 'config'
        config.mkdir()
        (config / 'mounts.json').write_text(json.dumps(self.mounts))
        shutil.copyfile(Path(__file__).resolve().parent / 'config/tool_registry.json',
                        config / 'tool_registry.json')
        # Disable caching so policy changes are visible during the demo.
        self.abac_options = dict(
            cedar_agent_url=self.cedar_url, cedar_agent_transport='unix',
            cedar_agent_socket=str(self.cedar_socket), cedar_agent_token=self.token,
            cedar_agent_timeout=0.5, require_authentication=True,
            workspace_root=str(self.root), mounts_path=str(config / 'mounts.json'),
            registry_path=str(config / 'tool_registry.json'),
            identity_mode='scoped', network_proxy=True, postgres=self.postgres,
            audit_logs=False, cache_ttl=0)

    def _start_http(self):
        # The workload checks both the allowed and forbidden destinations.
        self.servers = [start_http(self.stack, port) for port in (8080, 8081)]

    def _start_cedar(self):
        # Use separate temporary credentials for general and evaluation requests.
        self.token, self.evaluation_token = secrets.token_hex(24), secrets.token_hex(24)
        # HostChecks updates policies and restarts this service during the workload.
        self.cedar_url = 'http://127.0.0.1:8180/v1'
        self.cedar_socket = self.directory / 'cedar.sock'
        config = Path(__file__).resolve().parent
        # Avoid inheriting host settings that could change the isolated service.
        environment = {k: v for k, v in os.environ.items() if not k.startswith(('CEDAR_AGENT_', 'ROCKET_'))}
        environment.update(CEDAR_AGENT_AUTHENTICATION=self.token,
                           CEDAR_AGENT_EVALUATION_AUTHENTICATION=self.evaluation_token,
                           ROCKET_LOG_LEVEL='off')
        command = [str(self.cedar_binary.resolve()),
            '--addr', '127.0.0.1', '--port', '8180', '--unix-socket', str(self.cedar_socket),
            '--schema', str(config / 'schema.json'),
            '--data', str(config / 'entities.json'),
            '--policies', str(config / 'policies.json')]
        self.manager = ABACManager(config=CedarAgentConfig(
            url=self.cedar_url, transport='unix', socket_path=str(self.cedar_socket),
            token=self.token, timeout=0.5, require_authentication=True, cache_ttl=0))
        log = self.stack.enter_context((self.directory / 'cedar.log').open('w'))
        self.checks = HostChecks(self.root, self.servers, command, environment, log, self.manager)
        # Stop the helper and Cedar before the temporary directory is removed.
        self.stack.callback(self.checks.close)
        self.checks.start_cedar()

    def _start_postgres(self):
        self.pg_port = free_port()
        self.identity_path = str(self.directory / 'database-identity.sock')
        # PostgreSQL reads its evaluation credential from a private file.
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
        # Register shutdown before starting so cleanup also handles setup failures.
        self.stack.callback(subprocess.run, [str(self.pg_bin / 'pg_ctl'), '-D', str(self.cluster),
            'stop', '-m', 'immediate', '-w'], env=self.pg_environment, capture_output=True, timeout=15)
        subprocess.run([str(self.pg_bin / 'pg_ctl'), '-D', str(self.cluster), '-l',
            str(self.directory / 'postgres.log'), 'start', '-w'], env=self.pg_environment,
            check=True, capture_output=True, text=True, timeout=30)
        # Seed data as admin; managed workloads connect through the restricted agent role.
        self.psql('''
            CREATE EXTENSION pg_authorization;
            CREATE ROLE agent LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
            REVOKE CONNECT, TEMPORARY ON DATABASE postgres FROM PUBLIC;
            REVOKE CONNECT, TEMPORARY ON DATABASE template1 FROM PUBLIC;
            GRANT CONNECT ON DATABASE postgres TO agent;
            REVOKE ALL ON SCHEMA public FROM PUBLIC;
            GRANT USAGE ON SCHEMA public TO agent;
            CREATE TABLE employees (id integer PRIMARY KEY, salary integer NOT NULL);
            INSERT INTO employees VALUES (1, 500);
            CREATE TABLE payroll (id integer PRIMARY KEY);
            INSERT INTO payroll VALUES (7);
            CREATE TABLE reports (id text PRIMARY KEY, body text NOT NULL);
            REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, agent;
            REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, agent;
            REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC, agent;
            ALTER DEFAULT PRIVILEGES FOR ROLE abac_admin IN SCHEMA public
                REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
        ''')
        # Keep the demo's administrator login inaccessible to sandbox code.
        admin_password = secrets.token_hex(24)
        self.psql(f"ALTER ROLE abac_admin PASSWORD '{admin_password}'")
        self.pg_environment['PGPASSWORD'] = admin_password
        (self.cluster / 'pg_hba.conf').write_text(
            'local all abac_admin scram-sha-256\n'
            'local postgres agent trust\n'
            'local all all reject\n')
        self.psql('SELECT pg_reload_conf()')
        self.postgres = PostgresConfig('postgres', str(self.directory), self.identity_path,
                                       os.getuid(), port=self.pg_port)

    def psql(self, sql):
        return subprocess.run([str(self.pg_bin / 'psql'), '-X', '-w', '-h', str(self.directory),
            '-p', str(self.pg_port), '-U', 'abac_admin', '-d', 'postgres',
            '-v', 'ON_ERROR_STOP=1', '-At', '-c', sql], env=self.pg_environment,
            check=True, capture_output=True, text=True, timeout=10).stdout.strip()
