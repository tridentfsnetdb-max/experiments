"""Protected identity workload launched through ABAC.run()."""
import json
from pathlib import Path
import time

from abac import ABAC
from abac.scoped import current_invocation
from langchain_core.runnables import RunnableLambda


def denied(operation):
    # Other exceptions must propagate so setup failures cannot count as denials.
    try:
        operation()
    except PermissionError:
        return
    raise AssertionError('Expected permission denial')


async def main(operations):
    operations = int(operations)
    abac = ABAC(workspace_root='/workspace',
                registry_path='/app/config/tool_registry.json',
                mounts_path='/tmp/no-benchmark-mounts.json', audit_logs=False,
                cache_ttl=0, cleanup_timeout=0.5, cancellation_timeout=0.2)
    security = abac.for_agent('agent_qa', {'time': 'morning'})
    writer = abac.for_agent('agent_report_writer')

    async def scenario(_):
        assert current_invocation().security.agent_id == 'agent_qa'
        # Check the writer's permissions outside the timed handoffs.
        async def permission_probe(_):
            assert current_invocation().security.agent_id == 'agent_report_writer'
            denied(lambda: Path('data/file').read_bytes())
            Path('output/identity-proof').write_text('writer')
        probe = writer.wrap_agent(RunnableLambda(permission_probe))
        assert Path('data/file').read_text() == 'allowed'
        await probe.ainvoke(None)
        assert current_invocation().security.agent_id == 'agent_qa'
        assert Path('data/file').read_text() == 'allowed'
        # An idle child keeps resource I/O out of the delegation measurement.
        async def empty_child(_):
            entered = time.perf_counter_ns()
            return entered, time.perf_counter_ns()
        wrapped = writer.wrap_agent(RunnableLambda(empty_child))
        # Timings include framework dispatch, scope lifecycle, and identity work.
        samples = []
        for index in range(operations + 1):
            # Entry ends in the child; restoration ends when the parent resumes.
            start = time.perf_counter_ns()
            entered, returning = await wrapped.ainvoke(None)
            resumed = time.perf_counter_ns()
            assert current_invocation().security.agent_id == 'agent_qa'
            assert start <= entered <= returning <= resumed
            # Exclude the first invocation as warmup.
            if index:
                samples.append({'index': index, 'entry_ns': entered - start,
                                'restore_ns': resumed - returning,
                                'roundtrip_ns': resumed - start,
                                'child_body_ns': returning - entered})
        # Recheck child permissions and parent restoration after repeated handoffs.
        await probe.ainvoke(None)
        assert current_invocation().security.agent_id == 'agent_qa'
        assert Path('data/file').read_text() == 'allowed'
        # The host evaluator collects samples from the shared workspace.
        Path('scratch/identity.json').write_text(json.dumps(samples))

    # Launch the scenario under the protected identity of the agent_qa
    await security.wrap_agent(RunnableLambda(scenario)).ainvoke(None)
