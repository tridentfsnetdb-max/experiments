"""Compare native PostgreSQL ACLs and scoped Cedar fallback in the full stack."""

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
    # Pool repetitions separately for each authorization mode and SQL operation.
    for mode, operation in sorted({(s['mode'], s['operation']) for s in samples}):
        selected = [s for s in samples if (s['mode'], s['operation']) == (mode, operation)]
        values = sorted(s['latency_ns'] for s in selected)
        rows.append({'mode': mode, 'operation': operation, 'count': len(values),
                     'mean_ms': statistics.mean(values) / 1e6,
                     'p50_ms': statistics.median(values) / 1e6,
                     'p95_ms': values[math.ceil(0.95 * len(values)) - 1] / 1e6})
    return rows


def archive(case, directory):
    # Retain service logs only on failure, with both service credentials redacted.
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


def raw_database(case, settings):
    """Time a host client against the same patched server with native grants."""
    import psycopg

    samples = []
    payload = 'x' * settings['payload_bytes']
    # Reuse one connection and disable automatic preparation, as in the protected workload.
    with psycopg.connect(host=str(case.directory), port=case.pg_port, user='agent',
                        dbname='postgres', autocommit=True, prepare_threshold=None) as connection:
        assert connection.execute('SELECT current_user').fetchone() == ('agent',)
        for operation in ('select', 'insert', 'update'):
            # Index -1 warms up the operation; only nonnegative indices are recorded.
            for index in range(-1, settings['operations']):
                if operation == 'select':
                    query, parameters = 'SELECT body FROM reports WHERE id=%s', ('seed',)
                elif operation == 'insert':
                    query, parameters = ('INSERT INTO reports (id, body) VALUES (%s, %s)',
                                         (f'raw_host-{index}', payload))
                else:
                    body = ('x' if index % 2 else 'y') * settings['payload_bytes']
                    query, parameters = 'UPDATE reports SET body=%s WHERE id=%s', (body, 'seed')
                # Include execution and result retrieval, excluding validation below.
                start = time.perf_counter_ns()
                cursor = connection.execute(query, parameters)
                result = cursor.fetchone() if operation == 'select' else cursor.rowcount
                elapsed = time.perf_counter_ns() - start
                assert result == ((payload,) if operation == 'select' else 1)
                if index >= 0:
                    samples.append({'operation': operation, 'payload_bytes': settings['payload_bytes'],
                                    'index': index, 'latency_ns': elapsed})
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', action='store_true', help='Unsandboxed host client using native SQL privileges')
    args = parser.parse_args()
    settings = json.loads((HERE / 'config/postgres.json').read_text())
    mode = 'raw' if args.raw else 'protected'
    output = HERE / 'runs' / f'postgres_{mode}'
    # Replace only this benchmark mode's previous run directory.
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, mode=0o700)
    print(f'Results: {output}', flush=True)
    tempfile.tempdir = '/tmp'
    os.environ.update(TMPDIR='/tmp', PYTHONDONTWRITEBYTECODE='1')
    metadata = {'settings': settings}
    metadata['mode'] = 'raw host client, native ACL' if args.raw else 'protected'
    (output / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
    samples = []
    status = {'status': 'running'}
    (output / 'status.json').write_text(json.dumps(status) + '\n')
    try:
        for run in range(1, settings['runs'] + 1):
            case = FullStackTestCase()
            try:
                # Provision fresh services per repetition, shared by its conditions.
                case.setUp()
                shutil.copyfile(HERE / 'workloads/postgres.py', case.application / 'main.py')
                modes = ['raw_host'] if args.raw else ['native_acl', 'scoped_fallback']
                # Alternate condition order to reduce systematic ordering effects.
                for mode in modes[::1 if run % 2 else -1]:
                    print(f'PostgreSQL run {run}/{settings["runs"]}, {mode}', flush=True)
                    # Native grants bypass Cedar-Agent; revocation exercises the fallback.
                    case.psql(('GRANT' if mode != 'scoped_fallback' else 'REVOKE') +
                              ' SELECT, INSERT, UPDATE ON reports ' +
                              ('TO' if mode != 'scoped_fallback' else 'FROM') + ' agent')
                    # Restore the fixed-size SELECT body after the previous condition's updates.
                    case.psql(f"INSERT INTO reports VALUES ('seed', repeat('x', {settings['payload_bytes']})) "
                              'ON CONFLICT (id) DO UPDATE SET body=EXCLUDED.body')
                    case.psql('SELECT pg_authorization_reset_stats()')
                    if args.raw:
                        measured = raw_database(case, settings)
                    else:
                        abac = ABAC(**case.abac_options, cache_ttl=0)
                        # Launch the workload in the managed runtime; collect samples after exit.
                        result = abac.run('main:main', mode, str(settings['operations']),
                                          str(settings['payload_bytes']),
                                          application_root=str(case.application), agent_id='bootstrap')
                        assert result == 0, 'PostgreSQL workload failed'
                        assert not Path(case.identity_path).exists()
                        measured = json.loads((case.root / 'output/measurements.json').read_text())
                    # Counters include warm-ups and untimed denial probes, not just samples.
                    stats = json.loads(case.psql('SELECT row_to_json(s) FROM pg_authorization_stats() AS s'))
                    assert stats['auth_errors'] == 0, stats
                    if mode != 'scoped_fallback':
                        assert stats['auth_requests'] == 0, stats
                    else:
                        assert stats['auth_requests'] > 0 and stats['auth_grants'] > 0 and stats['auth_denies'] > 0, stats
                    assert len(measured) == 3 * settings['operations']
                    for sample in measured:
                        sample.update(run=run, mode=mode)
                    samples.extend(measured)
                    # Verify committed inserts, including the unrecorded warm-up row.
                    assert int(case.psql(f"SELECT count(*) FROM reports WHERE id LIKE '{mode}-%' "
                                         f"AND body=repeat('x', {settings['payload_bytes']})")) == settings['operations'] + 1
                    # Match the final alternating UPDATE payload and cumulative row count.
                    last = 'x' if (settings['operations'] - 1) % 2 else 'y'
                    assert case.psql(f"SELECT body=repeat('{last}', {settings['payload_bytes']}) FROM reports WHERE id='seed'") == 't'
                    assert case.psql('SELECT count(*) FROM reports') == str(1 + (settings['operations'] + 1) * (modes[::1 if run % 2 else -1].index(mode) + 1))
                    # Denial probes must preserve protected rows and leave no agent sessions.
                    assert case.psql('SELECT id, salary FROM employees') == '1|500'
                    assert case.psql("SELECT count(*) FROM pg_stat_activity WHERE usename='agent'") == '0'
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
                  'checks': ['SQL results', 'committed contents/counts', 'zero external authorization requests',
                             'closed agent sessions', 'fixture cleanup'] if args.raw else
                            ['SQL results', 'committed insert/update contents and counts',
                             'unchanged protected rows',
                             'inactive identity denial', 'native bypass/fallback counters',
                             'no evaluation errors', 'closed agent sessions', 'runtime cleanup']}
        for row in summary:
            print(f'{row["mode"]:15} {row["operation"]:6}: '
                  f'mean={row["mean_ms"]:.3f} ms p50={row["p50_ms"]:.3f} ms p95={row["p95_ms"]:.3f} ms')
    except BaseException as error:
        status = {'status': 'failed', 'error_type': type(error).__name__}
        raise
    finally:
        (output / 'status.json').write_text(json.dumps(status, indent=2) + '\n')


if __name__ == '__main__':
    main()
