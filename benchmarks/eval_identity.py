"""Measure idle delegation from agent A to B in an existing protected runtime.
"""
import argparse
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
from abac import ABAC
from experiments.benchmarks.fixtures import FullStackTestCase
from experiments.benchmarks.eval_filesystem import archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    # Each repetition collects 100 handoffs after an excluded warmup in the child.
    settings = {'runs': 5, 'operations': 100}
    output = HERE / 'runs' / 'identity_handoff'
    # Replace this benchmark's previous results so separate executions cannot mix.
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, mode=0o700)
    # Short temporary paths keep service sockets within Linux's Unix socket limit.
    tempfile.tempdir = '/tmp'
    os.environ.update(TMPDIR='/tmp', PYTHONDONTWRITEBYTECODE='1')
    print(f'Results: {output}', flush=True)
    metadata = {'settings': settings}
    metadata['mode'] = 'protected'
    (output / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
    samples = []
    status = {'status': 'running'}
    (output / 'status.json').write_text(json.dumps(status) + '\n')
    try:
        for run in range(1, settings['runs'] + 1):
            # Fresh services and workspace isolate each repetition.
            case = FullStackTestCase()
            try:
                case.setUp()
                shutil.copyfile(HERE / 'workloads/identity.py', case.application / 'main.py')
                abac = ABAC(**case.abac_options, cache_ttl=0)
                # Bootstrap is the launch identity; the workload scopes QA -> writer -> QA.
                result = abac.run('main:main', str(settings['operations']),
                                  application_root=str(case.application), agent_id='bootstrap')
                assert result == 0, 'Identity workload failed'
                # Runtime shutdown must remove its identity-control socket.
                assert not Path(case.identity_path).exists()
                measured = json.loads((case.root / 'scratch/identity.json').read_text())
                assert len(measured) == settings['operations']
                # Permission probes run outside timing and leave these file checks.
                assert (case.root / 'output/identity-proof').read_text() == 'writer'
                assert (case.root / 'data/file').read_text() == 'allowed'
                for row in measured:
                    # The round trip includes entry, the idle child body, and restoration.
                    assert row['roundtrip_ns'] == row['entry_ns'] + row['restore_ns'] + row['child_body_ns']
                    samples.append({'run': run, **row})
                # Save completed repetitions even if a later repetition fails.
                (output / 'samples.json').write_text(json.dumps(samples, indent=2) + '\n')
                print(f'Completed repetition {run}', flush=True)
            finally:
                try:
                    archive(case, output / f'run-{run}')
                finally:
                    # Cleanup must still run if archiving fails.
                    if not case.doCleanups():
                        raise RuntimeError('Full-stack cleanup failed')
        summary = {}
        # Pool samples across repetitions for overall statistics.
        for key in ('entry_ns', 'restore_ns', 'roundtrip_ns', 'child_body_ns'):
            values = sorted(row[key] for row in samples)
            # Convert nanoseconds to milliseconds; p95 uses the nearest-rank method.
            summary[key] = {'count': len(values), 'mean_ms': statistics.mean(values) / 1e6,
                            'p50_ms': statistics.median(values) / 1e6,
                            'p95_ms': values[math.ceil(.95 * len(values)) - 1] / 1e6}
        (output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
        for key, row in summary.items():
            print(f'{key.removesuffix("_ns")}: mean={row["mean_ms"]:.3f} ms '
                  f'p50={row["p50_ms"]:.3f} ms p95={row["p95_ms"]:.3f} ms')
        status = {'status': 'passed', 'runs': settings['runs'], 'samples': len(samples)}
    except BaseException as error:
        status = {'status': 'failed', 'error_type': type(error).__name__}
        raise
    finally:
        # Record the final outcome on both success and failure.
        (output / 'status.json').write_text(json.dumps(status, indent=2) + '\n')


if __name__ == '__main__':
    main()
