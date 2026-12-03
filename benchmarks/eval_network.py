"""Measure TCP/HTTP access with the real full stack and scoped agents."""

import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import itertools
import json
import math
import os
from pathlib import Path
import shutil
import socket
import statistics
import sys
import tempfile
import threading
import time
from http.client import HTTPConnection

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))

from abac import ABAC
from experiments.benchmarks.fixtures import FullStackTestCase


class NetworkStack(FullStackTestCase):
    def _start_http(self):
        owner = self
        connection_ids = itertools.count(1)
        self.received = []

        class Handler(BaseHTTPRequestHandler):
            # Keep connections open so reuse mode can send multiple HTTP requests.
            protocol_version = 'HTTP/1.1'

            def setup(self):
                super().setup()
                # Receiver-side IDs distinguish fresh connections from reused ones.
                self.connection_id = next(connection_ids)
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            def log_message(self, *_args):
                pass

            def do_GET(self):
                size = int(self.path.split('/')[2].split('?')[0]) if self.path.startswith('/bytes/') else 2
                body = b'x' * size if self.path.startswith('/bytes/') else b'OK'
                owner.http_requests.append((self.path, dict(self.headers)))
                owner.received.append({'path': self.path, 'connection_id': self.connection_id,
                                       'port': self.server.server_port, 'bytes': len(body)})
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        servers = []
        # Both destinations listen; policy, rather than availability, blocks the second.
        for _ in range(2):
            server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
            server.daemon_threads = True
            self.stack.callback(server.server_close)
            self.stack.callback(server.shutdown)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
        self.http, self.blocked_http = servers
        self.url = f'http://127.0.0.1:{self.http.server_port}'


def summarize(samples):
    rows = []
    for mode, size in sorted({(s['mode'], s['bytes']) for s in samples}):
        selected = [s for s in samples if (s['mode'], s['bytes']) == (mode, size)]
        values = sorted(s['latency_ns'] for s in selected)
        # Use the nearest-rank p95; subtract one for the zero-based sample index.
        rows.append({'mode': mode, 'bytes': size, 'count': len(values),
                     'mean_ms': statistics.mean(values) / 1e6,
                     'p50_ms': statistics.median(values) / 1e6,
                     'p95_ms': values[math.ceil(0.95 * len(values)) - 1] / 1e6})
    return rows


def archive(case, directory):
    # Retain service logs only on failure and redact credentials before copying.
    if sys.exc_info()[0] is None or not hasattr(case, 'directory'):
        return
    directory.mkdir(parents=True, exist_ok=True)
    for name in ('cedar.log', 'postgres.log'):
        source = case.directory / name
        if source.exists():
            content = source.read_text(errors='replace')
            for key in ('token', 'evaluation_token'):
                token = getattr(case, key, None)
                if token:
                    content = content.replace(token, '[redacted]')
            (directory / name).write_text(content)


def raw_network(settings, run, output):
    """Use the existing HTTP receiver directly, without CONNECT or protection."""
    samples = []
    case = NetworkStack()
    case.http_requests = []
    with ExitStack() as case.stack:
        # Start only the HTTP receivers for the direct host baseline.
        case._start_http()
        for size in settings['payload_sizes']:
            payload = b'x' * size
            # Alternate mode order between runs to reduce consistent ordering bias.
            for mode in (['new', 'reuse'] if run % 2 else ['reuse', 'new']):
                stream = None
                prefix = f'/bytes/{size}?run={run}&mode={mode}&index='
                try:
                    if mode == 'reuse':
                        # Exclude connection setup and the warm-up request from samples.
                        stream = HTTPConnection('localhost', case.http.server_port, timeout=10)
                        stream.connect()
                        stream.request('GET', prefix + 'warmup')
                        response = stream.getresponse()
                        assert response.status == 200 and response.read() == payload
                    for index in range(settings['operations']):
                        if mode == 'new':
                            stream = HTTPConnection('localhost', case.http.server_port, timeout=10)
                        # Match the protected workload's connect-through-body timing.
                        start = time.perf_counter_ns()
                        if mode == 'new':
                            stream.connect()
                        stream.request('GET', prefix + str(index))
                        response = stream.getresponse()
                        body = response.read()
                        assert response.status == 200
                        elapsed = time.perf_counter_ns() - start
                        assert body == payload
                        samples.append({'run': run, 'mode': mode, 'bytes': size,
                                        'index': index, 'latency_ns': elapsed})
                        if mode == 'new':
                            stream.close()
                finally:
                    if stream is not None:
                        stream.close()
                received = [r for r in case.received if r['path'].startswith(prefix)]
                # Count the untimed warm-up and verify actual connection reuse.
                expected = settings['operations'] + (mode == 'reuse')
                assert len(received) == expected
                assert len({r['connection_id'] for r in received}) == (expected if mode == 'new' else 1)
                assert all(r['bytes'] == size and r['port'] == case.http.server_port for r in received)
        assert len(samples) == len(settings['payload_sizes']) * 2 * settings['operations']
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', action='store_true', help='Direct host HTTP baseline, no sandbox or proxy')
    args = parser.parse_args()
    settings = json.loads((HERE / 'config/workloads.json').read_text())
    mode = 'raw' if args.raw else 'protected'
    output = HERE / 'runs' / f'network_{mode}'
    # Replace only this mode's previous run directory.
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, mode=0o700)
    print(f'Results: {output}', flush=True)
    # Keep full-stack Unix socket paths within Linux's path-length limit.
    tempfile.tempdir = '/tmp'
    os.environ.update(TMPDIR='/tmp', PYTHONDONTWRITEBYTECODE='1')
    metadata = {'settings': settings}
    metadata['mode'] = 'raw host' if args.raw else 'protected'
    (output / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
    samples = []
    status = {'status': 'running'}
    (output / 'status.json').write_text(json.dumps(status) + '\n')
    try:
        for run in range(1, settings['runs'] + 1):
            if args.raw:
                print(f'Raw network run {run}/{settings["runs"]}', flush=True)
                samples.extend(raw_network(settings, run, output))
                (output / 'samples.json').write_text(json.dumps(samples, indent=2) + '\n')
                continue
            case = NetworkStack()
            try:
                # Complete service setup before the child records request timings.
                case.setUp()
                shutil.copyfile(HERE / 'workloads/network.py', case.application / 'main.py')
                print(f'Network run {run}/{settings["runs"]}', flush=True)
                abac = ABAC(**case.abac_options, cache_ttl=0)
                # Alternate mode order as in the raw baseline; the child scopes agent_qa.
                result = abac.run('main:main', str(settings['operations']),
                                  json.dumps(settings['payload_sizes']),
                                  json.dumps(['new', 'reuse'] if run % 2 else ['reuse', 'new']),
                                  str(run), case.url, str(case.blocked_http.server_port),
                                  application_root=str(case.application), agent_id='bootstrap')
                assert result == 0, 'Network workload failed'
                assert not Path(case.identity_path).exists()
                measured = json.loads((case.root / 'scratch/measurements.json').read_text())
                assert len(measured) == len(settings['payload_sizes']) * 2 * settings['operations']
                # Independently verify delivery, payload sizes, and connection counts.
                for size in settings['payload_sizes']:
                    for mode in ('new', 'reuse'):
                        prefix = f'/bytes/{size}?run={run}&mode={mode}&index='
                        received = [r for r in case.received if r['path'].startswith(prefix)]
                        expected = settings['operations'] + (mode == 'reuse')
                        assert len(received) == expected, (mode, size, received)
                        connections = {r['connection_id'] for r in received}
                        assert len(connections) == (expected if mode == 'new' else 1)
                        assert all(r['bytes'] == size and r['port'] == case.http.server_port for r in received)
                # The denied CONNECT must leave no HTTP request at either receiver.
                assert not any(r['port'] == case.blocked_http.server_port for r in case.received)
                assert not any(r['path'] == '/forbidden' for r in case.received)
                for sample in measured:
                    sample['run'] = run
                samples.extend(measured)
                (output / 'samples.json').write_text(json.dumps(samples, indent=2) + '\n')
            finally:
                try:
                    archive(case, output / f'run-{run}')
                finally:
                    if not case.doCleanups():
                        raise RuntimeError('Full-stack cleanup failed')
        summary = summarize(samples)
        (output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
        status = {'status': 'passed', 'runs': settings['runs'], 'samples': len(samples),
                  'checks': ['payloads', 'receiver counts', 'new/reused connections', 'receiver cleanup']
                            if args.raw else ['payloads', 'receiver counts', 'new/reused connections',
                             'denied destination', 'runtime cleanup']}
        for row in summary:
            print(f'{row["mode"]:5} {row["bytes"]:7} bytes: '
                  f'mean={row["mean_ms"]:.3f} ms p50={row["p50_ms"]:.3f} ms p95={row["p95_ms"]:.3f} ms')
    except BaseException as error:
        status = {'status': 'failed', 'error_type': type(error).__name__}
        raise
    finally:
        (output / 'status.json').write_text(json.dumps(status, indent=2) + '\n')


if __name__ == '__main__':
    main()
