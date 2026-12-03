"""Protected filesystem workload launched through ABAC.run()."""
import json
from pathlib import Path
import time

from abac import ABAC
from langchain_core.runnables import RunnableLambda


def denied(operation):
    try:
        operation()
    except PermissionError:
        return
    raise AssertionError('Expected permission denial')


async def main(operations, sizes):
    operations = int(operations)
    sizes = json.loads(sizes)
    abac = ABAC(workspace_root='/workspace',
                registry_path='/app/config/tool_registry.json',
                mounts_path='/tmp/no-benchmark-mounts.json', audit_logs=False,
                cache_ttl=0, cleanup_timeout=0.5, cancellation_timeout=0.2)
    security = abac.for_agent('agent_qa', {'time': 'morning'})

    async def scenario(_):
        samples = []
        for size in sizes:
            payload = b'x' * size
            for operation in ('read', 'write'):
                path = Path(f'scratch/{operation}-{size}')
                for index in range(operations + 1):
                    # Include open/read-or-write/close, excluding payload checks.
                    start = time.perf_counter_ns()
                    if operation == 'read':
                        result = path.read_bytes()
                    else:
                        result = path.write_bytes(payload)
                    elapsed = time.perf_counter_ns() - start
                    assert result == (payload if operation == 'read' else size)
                    samples.append({'operation': operation, 'bytes': size,
                                    'phase': 'first' if index == 0 else 'repeat',
                                    'index': index, 'latency_ns': elapsed})

        # Keeping correctness probes outside the timed workload
        denied(lambda: Path('data/protected').read_bytes())
        denied(lambda: Path('data/protected').write_bytes(b'forbidden'))
        assert Path('data/file').read_text() == 'allowed'
        Path('scratch/measurements.json').write_text(json.dumps(samples))

    await security.wrap_agent(RunnableLambda(scenario)).ainvoke(None)
