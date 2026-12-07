"""Time fresh protected or raw startup through the first agent-body instruction."""

import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', action='store_true', help='Direct host Python baseline, no sandbox or ABAC')
    args = parser.parse_args()

    if not args.raw:
        from experiments.benchmarks.fixtures import FullStackTestCase
        from abac import ABAC
        from experiments.benchmarks.eval_filesystem import archive

    settings = {'runs': 5}
    mode = 'raw' if args.raw else 'protected'
    output = HERE / 'runs' / f'startup_{mode}'
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, mode=0o700)
    tempfile.tempdir = '/tmp'
    os.environ.update(TMPDIR='/tmp', PYTHONDONTWRITEBYTECODE='1')
    print(f'Results: {output}', flush=True)
    metadata = {'settings': settings}
    metadata['mode'] = 'raw host' if args.raw else 'protected'
    (output / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
    samples = []
    status = {'status': 'running'}
    (output / 'status.json').write_text(json.dumps(status) + '\n')
    try:
        for repetition in range(1, settings['runs'] + 1):
            case = None
            try:
                if args.raw:
                    environment = {key: value for key, value in os.environ.items()
                                   if not key.startswith(('ABAC_', 'CEDAR_AGENT_'))}
                    environment['PYTHONDONTWRITEBYTECODE'] = '1'
                    with tempfile.TemporaryDirectory(prefix='startup_raw_') as directory:
                        application = Path(directory)
                        shutil.copyfile(HERE / 'workloads/startup.py', application / 'main.py')
                        result_path = application / 'startup.json'
                        command = [sys.executable, '-B', '-c',
                                   "import importlib,sys; m=importlib.import_module('main'); "
                                   "m.main(*sys.argv[1:])", 'raw', str(result_path)]
                        begin_ns = time.perf_counter_ns()
                        subprocess.run(command, cwd=application, env=environment,
                                       check=True, capture_output=True, text=True, timeout=40)
                        child = json.loads(result_path.read_text())
                else:
                    case = FullStackTestCase()
                    case.setUp()  # Service and fixture preparation precede timing.
                    shutil.copyfile(HERE / 'workloads/startup.py', case.application / 'main.py')
                    abac = ABAC(**case.abac_options, cache_ttl=0)
                    begin_ns = time.perf_counter_ns()
                    result = abac.run('main:main', 'protected', 'scratch/startup.json',
                                     application_root=str(case.application), agent_id='bootstrap')
                    assert result == 0, 'Protected startup application failed'
                    child = json.loads((case.root / 'scratch/startup.json').read_text())
                    assert not Path(case.identity_path).exists()
                row = {
                    'run': repetition,
                    'launch_ns': child['child_begin_ns'] - begin_ns,
                    'child_initialization_ns': child['invocation_begin_ns'] - child['child_begin_ns'],
                    'invocation_entry_ns': child['ready_ns'] - child['invocation_begin_ns'],
                    'total': child['ready_ns'] - begin_ns,
                }
                parts = ('launch_ns', 'child_initialization_ns', 'invocation_entry_ns')
                assert all(row[key] >= 0 for key in parts)
                assert row['total'] == sum(row[key] for key in parts)
                samples.append(row)
                (output / 'samples.json').write_text(json.dumps(samples, indent=2) + '\n')
                print(f'Repetition {repetition}: {mode} startup {row["total"] / 1e6:.3f} ms', flush=True)
            finally:
                if case is not None:
                    try:
                        archive(case, output / f'run-{repetition}')
                    finally:
                        if not case.doCleanups():
                            raise RuntimeError('Full-stack cleanup failed')
        summary = {key: {'mean_ms': statistics.mean(row[key] for row in samples) / 1e6,
                         'median_ms': statistics.median(row[key] for row in samples) / 1e6,
                         'min_ms': min(row[key] for row in samples) / 1e6,
                         'max_ms': max(row[key] for row in samples) / 1e6}
                   for key in samples[0] if key != 'run'}
        (output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
        for key, row in summary.items():
            print(f'{key.removesuffix("_ns")}: mean={row["mean_ms"]:.3f} ms '
                  f'median={row["median_ms"]:.3f} ms '
                  f'min={row["min_ms"]:.3f} ms max={row["max_ms"]:.3f} ms')
        status = {'status': 'passed', 'runs': len(samples)}
    except BaseException as error:
        status = {'status': 'failed', 'error_type': type(error).__name__}
        raise
    finally:
        (output / 'status.json').write_text(json.dumps(status, indent=2) + '\n')


if __name__ == '__main__':
    main()
