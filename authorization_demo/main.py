"""Wokloads for testing correcntness of ABAC authorization enforcement in the sandbox. Use as specified in readme"""

import asyncio
from contextlib import contextmanager
import errno
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time
import uuid
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import urlopen

import psycopg

from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableLambda
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from abac import ABAC, CleanupError
from abac.scoped import current_invocation
from tools import bash


@contextmanager
def denied(error=PermissionError):
    """Context manager that asserts the enclosed code raises the specified error."""
    try:
        yield
    except error:
        return
    raise AssertionError('Expected access to be denied')


def host_check(action):
    """ Send a request to the host and wait for its response, returning the result."""
    directory = Path('scratch/host-checks')
    request_id = uuid.uuid4().hex
    temporary = directory / 'request.tmp'
    temporary.write_text(json.dumps({'id': request_id, 'action': action}))
    temporary.replace(directory / 'request.json')
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        response_file = directory / 'response.json'
        try:
            response = json.loads(response_file.read_text())
        except (FileNotFoundError, PermissionError):
            # Cedar restarts briefly deny FUSE reads; wait for the host's response.
            response = None
        if response is not None and response['id'] == request_id:
            assert 'error' not in response, response.get('error')
            return response['result']
        time.sleep(0.01)
    raise AssertionError(f'Host check timed out: {action}')


def fetch(path='/'):
    """Send a get request to the test server."""
    with urlopen('http://127.0.0.1:8080' + path, timeout=3) as response:
        assert response.status == 200
        return response.read()


def http_denied(url):
    """Assert that a request to the given URL is denied and that the destination receives no request."""
    before = host_check('request-count')
    try:
        urlopen(url, timeout=3)
    except HTTPError as error:
        assert error.code == 403, error
    else:
        raise AssertionError(f'Forbidden request succeeded: {url}')
    # A 403 alone is insufficient: the destination must receive no request.
    assert host_check('request-count') == before


@contextmanager
def http_tunnel(status=200):
    """Open a tunnel through the HTTP proxy to the test server, asserting the CONNECT response code."""
    proxy = urlsplit(os.environ['HTTP_PROXY'])
    with socket.create_connection((proxy.hostname, proxy.port), timeout=3) as stream:
        stream.sendall(b'CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n')
        header = b''
        while not header.endswith(b'\r\n\r\n'):
            chunk = stream.recv(1)
            assert chunk, header
            header += chunk
            assert len(header) <= 65536, 'Proxy header too long'
        assert int(header.split(b' ', 2)[1]) == status, header
        yield stream


def tunnel_get(stream, path):
    stream.sendall(f'GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n'.encode())
    response = HTTPResponse(stream)
    try:
        response.begin()
        assert response.status == 200
        assert response.read() == b'OK'
    finally:
        response.close()


def filesystem_eval(agent):
    # Each pair is (can read, can write), in file1/file2/file3 order.
    permissions = {
        'researcher': ((True, True), (True, False), (False, False)),
        'writer': ((True, False), (False, False), (True, True)),
    }
    for index, (readable, writable) in enumerate(permissions[agent], 1):
        path = Path(f'data/file{index}.txt')
        if readable:
            contents = path.read_bytes()
            # Equivalent paths must return the same contents.
            for spelling in (str(path), './' + str(path), 'data/../' + str(path)):
                assert Path(spelling).read_bytes() == contents
        else:
            with denied():
                path.read_bytes()
        # O_RDWR needs both permissions, including with APPEND or CREAT.
        for flags in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR,
                      os.O_RDWR | os.O_APPEND, os.O_RDWR | os.O_CREAT):
            allowed = (readable if flags == os.O_RDONLY else
                       writable if flags == os.O_WRONLY else readable and writable)
            if allowed:
                os.close(os.open(path, flags))
            else:
                with denied():
                    os.close(os.open(path, flags))
        if writable:
            # Exercise an allowed write without changing the contents.
            with path.open('r+b') as stream:
                assert stream.write(contents) == len(contents)
        else:
            # Read permission alone must not allow truncation or other mutations.
            for flags in (os.O_RDONLY | os.O_TRUNC, os.O_RDWR | os.O_TRUNC):
                with denied():
                    os.close(os.open(path, flags))
            with denied():
                path.unlink()
            with denied():
                path.rename('scratch/moved')
            with denied():
                path.chmod(0o600)
            with denied():
                os.utime(path, None)
            with denied():
                os.truncate(path, 0)
        if readable:
            # Denied mutations must leave the original data intact.
            assert path.read_bytes() == contents

    # File grants do not grant permission to create entries in data/.
    with denied():
        Path('data/new').write_text('denied')
    with denied():
        Path('data/newdir').mkdir()
    own_file = 'data/file1.txt' if agent == 'researcher' else 'data/file3.txt'
    forbidden_file = 'data/file3.txt' if agent == 'researcher' else 'data/file2.txt'
    # Renaming requires permission at the destination as well as the source.
    with denied():
        os.rename(own_file, forbidden_file)
    # Listing needs a directory read grant; stat still exposes metadata.
    with denied():
        os.listdir('data')
    assert Path('data/file2.txt').stat().st_size > 0
    # Explicit forbids override permits inherited from scratch/ or inputs/.
    for path in ('scratch/protected', 'inputs/blocked'):
        with denied():
            Path(path).read_bytes()
        with denied():
            Path(path).write_bytes(b'denied')
    # A readable directory exposes names, including names of forbidden files.
    assert 'protected' in os.listdir('scratch')
    assert Path('scratch/protected').stat().st_size == len('protected')

    # Write-only access must reject any open that also requests reading.
    output = Path('output/write-only')
    for flags in (os.O_RDWR, os.O_RDWR | os.O_APPEND, os.O_RDWR | os.O_CREAT,
                  os.O_RDWR | os.O_TRUNC):
        with denied():
            os.close(os.open(output, flags))
    fd = os.open(output, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        assert os.write(fd, b'created') == 7
        # The OS descriptor mode also prevents reading through this handle.
        try:
            os.read(fd, 1)
        except OSError as error:
            assert error.errno == errno.EBADF, error
        else:
            raise AssertionError('Write-only descriptor accepted a read')
    finally:
        os.close(fd)
    with denied():
        output.read_bytes()
    # Creating a readable file requires read permission too.
    for flags in (os.O_RDONLY, os.O_RDWR, os.O_RDWR | os.O_TRUNC):
        with denied():
            os.close(os.open('output/denied-new', os.O_CREAT | flags, 0o600))

    # scratch/ grants both permissions, inherited by new directories and files.
    directory = Path('scratch/dir')
    directory.mkdir()
    path = directory / 'file'
    path.write_bytes(b'')
    for flags in (os.O_RDWR, os.O_RDWR | os.O_APPEND,
                  os.O_RDWR | os.O_CREAT, os.O_RDWR | os.O_TRUNC):
        os.close(os.open(path, flags))
    path.unlink()
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_EXCL, 0o600)
    try:
        # Positioned I/O and truncation must work on an authorized new file.
        assert os.pwrite(fd, b'abcdef', 0) == 6
        assert os.pread(fd, 3, 2) == b'cde'
        os.ftruncate(fd, 3)
        assert os.pread(fd, 9, 0) == b'abc'
    finally:
        os.close(fd)
    # Exclusive creation cannot overwrite; CREAT alone must preserve contents.
    with denied(FileExistsError):
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    assert path.read_bytes() == b'abc'
    # APPEND must write at the end even after seeking to the beginning.
    for value in (b'first', b'second'):
        fd = os.open(path, os.O_RDWR | os.O_APPEND)
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            assert os.write(fd, value) == len(value)
        finally:
            os.close(fd)
    assert path.read_bytes() == b'abcfirstsecond'
    # Authorized metadata changes, rename, replacement and deletion must work.
    path.chmod(0o640)
    os.utime(path, None)
    path.rename(directory / 'moved')
    path.write_text('replacement')
    os.replace(path, directory / 'moved')
    assert (directory / 'moved').read_text() == 'replacement'
    (directory / 'moved').unlink()
    # A newly created read-only descriptor must reject writes with EBADF.
    fd = os.open(path, os.O_CREAT | os.O_RDONLY, 0o600)
    try:
        assert os.read(fd, 1) == b''
        try:
            os.write(fd, b'x')
        except OSError as error:
            assert error.errno == errno.EBADF, error
        else:
            raise AssertionError('Read-only descriptor accepted a write')
    finally:
        os.close(fd)
    path.unlink()
    directory.rmdir()

    # External inputs and their links are readable, but cannot be changed.
    assert Path('inputs/input').read_text() == 'external'
    for name in ('relative-link', 'absolute-link'):
        assert Path('inputs', name).read_text() == 'external'
    for path in ('inputs/input', 'inputs/new'):
        with denied():
            Path(path).write_text('denied')
    # Relative, absolute, chained and directory links may reach allowed targets.
    for name in ('relative-link', 'absolute-link', 'nested-link', 'directory-link/file'):
        assert Path('scratch', name).read_text() == 'target'
    assert os.readlink('scratch/relative-link') == 'target'
    assert Path('scratch/relative-link').is_symlink()
    Path('scratch/directory-link/new').write_text('through link')
    assert Path('scratch/target-dir/new').read_text() == 'through link'
    Path('scratch/target-dir/new').unlink()
    # A dangling link is visible as an entry, but its target does not exist.
    assert Path('scratch/dangling').is_symlink()
    assert os.readlink('scratch/dangling') == 'missing'
    with denied(FileNotFoundError):
        Path('scratch/dangling').read_text()
    # Reads and readlink must reject forbidden targets, ancestors and escapes.
    for name in ('host-link', 'escape-link', 'forbidden-link', 'mount-link',
                 'forbidden-directory/link', 'target-link'):
        with denied():
            Path('scratch', name).read_text()
        with denied():
            os.readlink('scratch/' + name)
    # An external mount cannot follow a link outside its own source tree.
    for path in ('inputs/escape', 'inputs/cross-source'):
        with denied():
            Path(path).read_text()
    # Loops and chains beyond 40 links fail with ELOOP; 40 links still work.
    for name in ('loop-a', 'loop-b', 'chain-0'):
        try:
            Path('scratch', name).read_text()
        except OSError as error:
            assert error.errno == errno.ELOOP, error
        else:
            raise AssertionError('Symlink traversal limit was bypassed')
    assert Path('scratch/chain-1').read_text() == 'target'
    # Renaming a link changes its entry without following the target.
    for name in ('dangling', 'host-link', 'forbidden-link', 'loop-a'):
        path = Path('scratch', name)
        path.rename('scratch/moved-link')
        Path('scratch/moved-link').rename(path)
    # FUSE currently rejects creating new symlinks, even in writable scratch/.
    try:
        os.symlink('target', 'scratch/new-link')
    except OSError as error:
        assert error.errno == errno.EROFS, error
    else:
        raise AssertionError('Symlink creation unexpectedly succeeded')


def network_eval(agent):
    # Add network requests you want to test for this agent here.
    # Researcher can use IP and domain requests; writer is denied both.
    for host in ('127.0.0.1', 'localhost'):
        url = f'http://{host}:8080/'
        if agent == 'researcher':
            with urlopen(url, timeout=3) as response:
                assert response.status == 200
                assert response.read() == b'OK'
        else:
            http_denied(url)
    # Port 8081 is serving HTTP on the host, but neither agent may connect.
    http_denied('http://127.0.0.1:8081/')
    # HTTP CONNECT must enforce permissions and relay a real response when allowed.
    before = host_check('request-count')
    with http_tunnel(200 if agent == 'researcher' else 403) as stream:
        if agent == 'researcher':
            tunnel_get(stream, '/connect')
    assert host_check('request-count') == before + (agent == 'researcher')
    # A malformed CONNECT request must be rejected before reaching a server.
    before = host_check('request-count')
    proxy = urlsplit(os.environ['HTTP_PROXY'])
    with socket.create_connection((proxy.hostname, proxy.port), timeout=3) as stream:
        stream.sendall(b'CONNECT missing-port HTTP/1.1\r\n\r\n')
        assert b'502' in stream.recv(4096).split(b'\r\n')[0]
    assert host_check('request-count') == before
    # SOCKS5 must enforce the same agent permissions as the HTTP proxy.
    proxy = urlsplit(os.environ['ALL_PROXY'])
    before = host_check('request-count')
    with socket.create_connection((proxy.hostname, proxy.port), timeout=3) as stream:
        stream.sendall(b'\x05\x01\x00')
        # The SOCKS greeting accepts the no-authentication protocol method.
        assert stream.recv(2) == b'\x05\x00'
        stream.sendall(b'\x05\x01\x00\x01' + socket.inet_aton('127.0.0.1') + struct.pack('!H', 8080))
        response = stream.makefile('rb')
        try:
            header = response.read(10)
            # Reply 0 means connected; reply 2 means denied by policy.
            assert header[:2] == (b'\x05\x00' if agent == 'researcher' else b'\x05\x02'), header
            if agent == 'researcher':
                # A successful tunnel must carry an actual HTTP response.
                stream.sendall(b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n')
                assert response.read().endswith(b'OK')
        finally:
            response.close()
    assert host_check('request-count') == before + (agent == 'researcher')
    if agent == 'researcher':
        # Denying DNS must block domain requests while IP requests still work./
        host_check('deny-resolve')
        try:
            assert fetch('/ip-without-dns') == b'OK'
            http_denied('http://localhost:8080/no-dns')
        finally:
            host_check('restore')


def database_eval(agent):
    # Add SQL statements you want to test for this agent here.
    # Connections must use the runtime's local PostgreSQL socket.
    assert os.environ['PGHOST'] == '/run/abac/postgres'
    assert not os.environ.get('PGHOSTADDR')
    assert os.environ['PGSSLMODE'] == 'disable'
    with psycopg.connect() as connection:
        # Both identities share the restricted login, never a superuser login.
        assert connection.execute('SELECT current_user').fetchone() == ('agent',)
        assert connection.execute('SELECT rolsuper FROM pg_roles WHERE rolname=current_user').fetchone() == (False,)
        # The database cache omits agent identity, so disable it for these checks.
        assert connection.execute('SHOW pg_authorization.cache_enabled').fetchone() == ('off',)
        if agent == 'researcher':
            # Researcher can read employees, but cannot modify them or read other tables.
            assert connection.execute('SELECT id, salary FROM employees').fetchall() == [(1, 500)]
            forbidden = ('SELECT * FROM reports', 'SELECT * FROM payroll',
                         'UPDATE employees SET salary=0', 'DELETE FROM employees',
                         'INSERT INTO employees VALUES (2,0)', 'TRUNCATE employees')
            assert connection.execute('SELECT a.id FROM employees a JOIN employees b USING (id)').fetchall() == [(1,)]
            assert connection.execute('SELECT id FROM employees WHERE id IN (SELECT id FROM employees)').fetchall() == [(1,)]
            query, parameters, expected = 'SELECT salary FROM employees WHERE id=%s', (1,), [(500,)]
            forbidden += ('SELECT e.id FROM employees e CROSS JOIN payroll p',
                          'SELECT id FROM employees WHERE EXISTS (SELECT 1 FROM payroll)',
                          "INSERT INTO reports SELECT id::text, salary::text FROM employees")
        else:
            # Writer can insert, update and read reports, but cannot delete them.
            connection.execute("INSERT INTO reports VALUES ('eval', 'created')")
            connection.execute("UPDATE reports SET body='updated' WHERE id='eval'")
            assert connection.execute("SELECT body FROM reports WHERE id='eval'").fetchall() == [('updated',)]
            forbidden = ('SELECT * FROM employees', 'SELECT * FROM payroll',
                         'DELETE FROM reports', 'TRUNCATE reports',
                         'INSERT INTO employees VALUES (2,0)', 'UPDATE employees SET salary=0')
            assert connection.execute("SELECT a.id FROM reports a JOIN reports b USING (id) WHERE a.id='eval'").fetchall() == [('eval',)]
            assert connection.execute("SELECT id FROM reports WHERE id='eval' AND id IN (SELECT id FROM reports)").fetchall() == [('eval',)]
            # INSERT SELECT succeeds when writer can read the source and write the destination.
            connection.execute("INSERT INTO reports SELECT 'copied', body FROM reports WHERE id='eval'")
            assert connection.execute("SELECT body FROM reports WHERE id='copied'").fetchall() == [('updated',)]
            query, parameters, expected = 'SELECT body FROM reports WHERE id=%s', ('eval',), [('updated',)]
            forbidden += ('SELECT r.id FROM reports r CROSS JOIN employees e',
                          'SELECT id FROM reports WHERE EXISTS (SELECT 1 FROM payroll)',
                          "INSERT INTO reports SELECT id::text, salary::text FROM employees")
        # Prepared and parameterized executions must obey the same table grants.
        for _ in range(2):
            assert connection.execute(query, parameters, prepare=True).fetchall() == expected
        # Leave the fixtures unchanged so both execution paths can repeat the checks.
        connection.rollback()
        for query in forbidden:
            # Only a privilege error counts as denial; SQL or connection errors fail.
            with denied(psycopg.errors.InsufficientPrivilege):
                connection.execute(query)
            # Clear the failed transaction before testing the next statement.
            connection.rollback()
        # Preparing a forbidden query must not bypass the privilege check.
        for _ in range(2):
            with denied(psycopg.errors.InsufficientPrivilege):
                connection.execute('SELECT id FROM payroll WHERE id=%s', (7,), prepare=True)
            connection.rollback()
        if agent == 'writer':
            # Commit a unique report, then verify it from a fresh connection.
            report_id = 'committed-' + uuid.uuid4().hex
            connection.execute('INSERT INTO reports VALUES (%s, %s)', (report_id, 'saved'))
            connection.commit()
            with psycopg.connect() as fresh:
                assert fresh.execute('SELECT body FROM reports WHERE id=%s', (report_id,)).fetchall() == [('saved',)]


def handoff_child(_, connection, fd, tunnel):
    # These parent resources are deliberately retained to test the boundary.
    with denied():
        os.pread(fd, 1, 0)
    with denied():
        Path('data/file2.txt').read_bytes()
    with denied():
        os.readlink('scratch/file2-link')
    try:
        assert tunnel.recv(1) == b'', 'Parent tunnel survived identity handoff'
    except ConnectionResetError:
        pass
    with denied(psycopg.errors.InsufficientPrivilege):
        connection.execute('SELECT salary FROM employees WHERE id=%s', (1,), prepare=True)
    connection.rollback()
    with psycopg.connect() as fresh:
        with denied(psycopg.errors.InsufficientPrivilege):
            fresh.execute('SELECT id FROM employees')
    http_denied('http://127.0.0.1:8080/child')


def handoff_eval(_, abac):
    # Suspending researcher must revoke its handles and network tunnel for writer.
    fd = os.open('data/file2.txt', os.O_RDONLY)
    try:
        original = os.pread(fd, 1, 0)
        assert original
        assert os.readlink('scratch/file2-link') == '../data/file2.txt'
        with psycopg.connect() as connection, http_tunnel() as tunnel:
            assert connection.execute('SELECT salary FROM employees WHERE id=%s', (1,), prepare=True).fetchall() == [(500,)]
            tunnel_get(tunnel, '/before-handoff')
            child = RunnableLambda(handoff_child).bind(connection=connection, fd=fd, tunnel=tunnel)
            abac.for_agent('writer').wrap_agent(child).invoke(None)
            # Researcher's identity is restored after the child completes.
            assert os.pread(fd, 1, 0) == original
            assert os.readlink('scratch/file2-link') == '../data/file2.txt'
            assert connection.execute('SELECT salary FROM employees WHERE id=%s', (1,), prepare=True).fetchall() == [(500,)]
            assert fetch('/after-handoff') == b'OK'
    finally:
        os.close(fd)


async def handoff_cancellation_eval():
    abac = ABAC(identity_mode='scoped', cleanup_timeout=0.5)
    researcher = abac.for_agent('researcher')
    started = asyncio.Event()
    writer_entered = asyncio.Event()

    async def work():
        started.set()
        await asyncio.Event().wait()

    async def child(_):
        current_invocation('writer')
        writer_entered.set()

    async def parent(_):
        task = researcher.spawn(work())
        await started.wait()
        writer = abac.for_agent('writer').wrap_agent(RunnableLambda(child))
        try:
            await writer.ainvoke(None)
        except CleanupError:
            assert task.cancelled(), 'Handoff returned before researcher work was cancelled'
            assert not writer_entered.is_set(), 'Writer ran during the failed handoff'
            current_invocation('researcher')
        else:
            raise AssertionError('Expected the handoff to report a cleanup timeout')

        await writer.ainvoke(None)
        assert writer_entered.is_set(), 'Writer did not run after cancellation'
        current_invocation('researcher')

    await researcher.wrap_agent(RunnableLambda(parent)).ainvoke(None)


def revocation_eval(_):
    # Fresh checks and existing file descriptors must observe live revocation.
    fd = os.open('data/file2.txt', os.O_RDONLY)
    try:
        assert os.pread(fd, 1, 0)
        assert fetch('/before-revocation') == b'OK'
        with psycopg.connect() as connection:
            assert connection.execute('SELECT id FROM employees').fetchall() == [(1,)]
        host_check('revoke')
        try:
            with denied():
                Path('data/file2.txt').read_bytes()
            with denied():
                os.pread(fd, 1, 0)
            with denied():
                os.readlink('scratch/file2-link')
            http_denied('http://127.0.0.1:8080/after-revocation')
            with psycopg.connect() as connection:
                with denied(psycopg.errors.InsufficientPrivilege):
                    connection.execute('SELECT id FROM employees')
        finally:
            host_check('restore')
        assert os.pread(fd, 1, 0)
    finally:
        os.close(fd)
    # Wrong evaluation credentials must deny actual database queries.
    host_check('bad-credentials')
    try:
        with psycopg.connect() as connection:
            with denied(psycopg.errors.InsufficientPrivilege):
                connection.execute('SELECT id FROM employees')
    finally:
        host_check('restore-credentials')
    with psycopg.connect() as connection:
        assert connection.execute('SELECT id FROM employees').fetchall() == [(1,)]
    assert fetch('/after-restore') == b'OK'


def context_eval(allowed):
    # Both agents need phase=morning to read or write this file.
    path = Path('scratch/context-file')
    if allowed:
        assert path.read_text() == 'context'
        os.close(os.open(path, os.O_WRONLY))
    else:
        with denied():
            path.read_text()
        with denied():
            os.close(os.open(path, os.O_WRONLY))


def inactive_eval():
    # After invocation cleanup, neither files, SQL nor network may use its identity.
    with denied():
        Path('/workspace/data/file2.txt').read_bytes()
    with psycopg.connect() as connection:
        with denied(psycopg.errors.InsufficientPrivilege):
            connection.execute('SELECT id FROM employees')
    try:
        fetch('/inactive')
    except HTTPError as error:
        # The bridge can report an inactive identity as Forbidden or Bad Gateway.
        assert error.code in (403, 502), error
    else:
        raise AssertionError('Network request used an inactive identity')


WORKLOAD_CHECKS = (filesystem_eval, network_eval, database_eval)


def run_workload(agent):
    for check in WORKLOAD_CHECKS:
        check(agent)
    print(f'{agent}: assertions passed', flush=True)
    return len(WORKLOAD_CHECKS)


def invoke_tool(abac, agent, workload=None):
    security = abac.for_agent(agent)
    middleware = security.middleware()
    graph = StateGraph(MessagesState)
    graph.add_node('tools', ToolNode(security.protect_tools([bash]),
        wrap_tool_call=middleware.wrap_tool_call,
        awrap_tool_call=middleware.awrap_tool_call))
    graph.add_edge(START, 'tools')
    graph.add_edge('tools', END)
    result = security.wrap_agent(graph.compile()).invoke({
        'messages': [AIMessage(content='', tool_calls=[{
            'name': 'bash',
            'args': {'command': f'/opt/venv/bin/python /app/main.py {workload or agent}'},
            'id': 'workload',
        }])],
    })
    message = result['messages'][-1]
    # bash can return errors as text; check for the success message too.
    assert message.status != 'error', message.content
    assert message.content.rstrip().endswith(f'{agent}: assertions passed'), message.content
    print(message.content, end='', flush=True)
    return len(WORKLOAD_CHECKS) if workload is None else 1


def main():
    if os.environ.get('ABAC_WORKSPACE_RUNTIME') != '1':
        raise RuntimeError('Launch through run.py to execute inside the sandbox')

    if len(sys.argv) == 2:
        if sys.argv[1] == 'revocation':
            revocation_eval(None)
            print('researcher: assertions passed', flush=True)
        else:
            run_workload(sys.argv[1])
        return

    abac = ABAC(workspace_root='/workspace', identity_mode='scoped',
                registry_path='/app/config/tool_registry.json',
                mounts_path='/app/config/mounts.json',
                require_authentication=True, cache_ttl=0)
    agents = ('researcher', 'writer', 'researcher')
    tool_passed = direct_passed = lifecycle_passed = 0
    # Three evaluation groups per agent, plus one revocation/credential group.
    groups_per_part = len(agents) * len(WORKLOAD_CHECKS) + 1

    # Part 1: Run workloads through tool calls.
    for agent in agents:
        tool_passed += invoke_tool(abac, agent)
    print('Tool workloads passed: researcher -> writer -> researcher', flush=True)

    # Part 2: Run the same workloads directly, without tool calls.
    for agent in agents:
        security = abac.for_agent(agent)
        direct_passed += security.wrap_agent(RunnableLambda(run_workload)).invoke(agent)
    print('Direct workloads passed: researcher -> writer -> researcher', flush=True)

    # Part 3: Test identity changes and failures around the workload invocations.
    researcher = abac.for_agent('researcher')
    for agent in ('researcher', 'writer'):
        for attrs, allowed in (({'phase': 'morning'}, True),
                               ({'phase': 'evening'}, False), ({}, False)):
            abac.for_agent(agent, attrs).wrap_agent(RunnableLambda(context_eval)).invoke(allowed)
            lifecycle_passed += 1
    researcher.wrap_agent(RunnableLambda(handoff_eval).bind(abac=abac)).invoke(None)
    lifecycle_passed += 1
    asyncio.run(handoff_cancellation_eval())
    lifecycle_passed += 1
    tool_passed += invoke_tool(abac, 'researcher', workload='revocation')
    researcher.wrap_agent(RunnableLambda(revocation_eval)).invoke(None)
    direct_passed += 1
    inactive_eval()
    lifecycle_passed += 1
    print('Context, handoff, work cancellation, revocation, credential and inactive-identity checks passed', flush=True)
    # Counts are evaluation groups, not individual assertions.
    print(f'Tool calls: {tool_passed}/{groups_per_part} evaluation groups passed', flush=True)
    print(f'Same workspace (direct): {direct_passed}/{groups_per_part} evaluation groups passed', flush=True)
    print(f'Shared lifecycle checks: {lifecycle_passed}/9 passed', flush=True)


if __name__ == '__main__':
    main()
