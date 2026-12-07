"""Measure filesystem access with the real full stack and scoped agents."""

import argparse
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))

from abac import ABAC
from experiments.benchmarks.fixtures import FullStackTestCase


def summarize(samples):
    rows = []
    # Keep the first operation separate from repeats; no samples are discarded.
    keys = sorted({(s['cache_ttl'], s['operation'], s['bytes'], s['phase']) for s in samples})
    for ttl, operation, size, phase in keys:
        selected = [s for s in samples if
                    (s['cache_ttl'], s['operation'], s['bytes'], s['phase']) ==
                    (ttl, operation, size, phase)]
        values = sorted(s['latency_ns'] for s in selected)
        rows.append({'cache_ttl': ttl, 'operation': operation, 'bytes': size,
                     'phase': phase, 'count': len(values),
                     'mean_ms': statistics.mean(values) / 1e6,
                     'p50_ms': statistics.median(values) / 1e6,
                     'p95_ms': values[math.ceil(0.95 * len(values)) - 1] / 1e6})
    return rows


def archive(case, directory):
    """Retain sanitized service logs on failure before fixture cleanup."""
    if sys.exc_info()[0] is None or not hasattr(case, 'directory'):
        return
    directory.mkdir(parents=True, exist_ok=True)
    for name in ('cedar.log', 'postgres.log'):
        source = case.directory / name
        if source.exists():
            content = source.read_text(errors='replace')
            # Remove the fixture's Cedar-Agent service and evaluation credentials.
            for key in ('token', 'evaluation_token'):
                token = getattr(case, key, None)
                if token:
                    content = content.replace(token, '[redacted]')
            (directory / name).write_text(content)


def raw_filesystem(settings, run, output):
    """Run the same buffered file operations directly on the host filesystem."""
    samples = []
    with tempfile.TemporaryDirectory(dir=output, prefix=f'raw-{run}-') as directory:
        root = Path(directory)
        for size in settings['payload_sizes']:
            payload = b'x' * size
            for operation in ('read', 'write'):
                path = root / f'{operation}-{size}'
                path.write_bytes(payload)
                assert path.read_bytes() == payload  # Match warm backing data.
                # Record one first operation plus the configured number of repeats.
                for index in range(settings['operations'] + 1):
                    # Time open/read-or-write/close; no fsync or payload validation.
                    start = time.perf_counter_ns()
                    result = path.read_bytes() if operation == 'read' else path.write_bytes(payload)
                    elapsed = time.perf_counter_ns() - start
                    assert result == (payload if operation == 'read' else size)
                    samples.append({'run': run, 'cache_ttl': 'raw', 'operation': operation,
                                    'bytes': size, 'phase': 'first' if index == 0 else 'repeat',
                                    'index': index, 'latency_ns': elapsed})
                assert path.read_bytes() == payload
    assert len(samples) == len(settings['payload_sizes']) * 2 * (settings['operations'] + 1)
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', action='store_true', help='Direct host filesystem baseline, no sandbox or ABAC')
    args = parser.parse_args()
    settings = json.loads((HERE / 'config/workloads.json').read_text())
    mode = 'raw' if args.raw else 'protected'
    output = HERE / 'runs' / f'filesystem_{mode}'
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, mode=0o700)
    print(f'Results: {output}', flush=True)
    # Keep service socket paths below Linux's Unix socket path limit.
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
                print(f'Raw filesystem run {run}/{settings["runs"]}', flush=True)
                samples.extend(raw_filesystem(settings, run, output))
                (output / 'samples.json').write_text(json.dumps(samples, indent=2) + '\n')
                continue
            case = FullStackTestCase()
            try:
                case.setUp()
                shutil.copyfile(HERE / 'workloads/filesystem.py', case.application / 'main.py')
                # Alternating TTL order across runs make them have a more uniform environment.
                for ttl in settings['filesystem_cache_ttls'][::1 if run % 2 else -1]:
                    print(f'Filesystem run {run}/{settings["runs"]}, cache TTL={ttl}s', flush=True)
                    for size in settings['payload_sizes']:
                        for operation in ('read', 'write'):
                            path = case.root / f'scratch/{operation}-{size}'
                            path.write_bytes(b'x' * size)
                            assert path.read_bytes() == b'x' * size  # Warm backing data equally.
                    abac = ABAC(**case.abac_options, cache_ttl=ttl)
                    # Launching the protected filesystem workload through ABAC.run() ensures that the agent's
                    result = abac.run('main:main', str(settings['operations']),
                                      json.dumps(settings['payload_sizes']),
                                      application_root=str(case.application), agent_id='bootstrap')
                    assert result == 0, 'Filesystem workload failed'
                    assert not Path(case.identity_path).exists()
                    measured = json.loads((case.root / 'scratch/measurements.json').read_text())
                    expected = len(settings['payload_sizes']) * 2 * (settings['operations'] + 1)
                    assert len(measured) == expected
                    for sample in measured:
                        sample.update(run=run, cache_ttl=ttl)
                    samples.extend(measured)
                    for size in settings['payload_sizes']:
                        assert (case.root / f'scratch/write-{size}').read_bytes() == b'x' * size
                    assert (case.root / 'data/protected').read_text() == 'protected'
                    stats = abac.engine.cache.stats if abac.engine.cache is not None else {
                        'enabled': False, 'hits': 0, 'misses': 0}
                    metadata.setdefault('cache_stats', []).append({
                        'run': run, 'cache_ttl': ttl, 'enabled': stats['enabled'],
                        'hits': stats['hits'], 'misses': stats['misses']})
                    (output / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
                    print(f'Cache TTL={ttl}s: hits={stats["hits"]}, misses={stats["misses"]}', flush=True)
                    if ttl:
                        assert stats['hits'] > 0 and stats['misses'] > 0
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
                  'checks': ['payloads', 'temporary directory cleanup'] if args.raw else
                            ['payloads', 'denied read/write', 'protected backing data',
                             'cache counters', 'runtime cleanup']}
        for row in summary:
            print(f'TTL={row["cache_ttl"]} {row["operation"]:5} {row["bytes"]:7} bytes '
                  f'{row["phase"]:6}: mean={row["mean_ms"]:.3f} ms p50={row["p50_ms"]:.3f} ms p95={row["p95_ms"]:.3f} ms')
    except BaseException as error:
        status = {'status': 'failed', 'error_type': type(error).__name__}
        raise
    finally:
        (output / 'status.json').write_text(json.dumps(status, indent=2) + '\n')


if __name__ == '__main__':
    main()
