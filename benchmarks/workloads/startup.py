"""Shared child application for protected and raw startup measurements."""
import time

child_begin_ns = time.perf_counter_ns()

import asyncio
import json
from pathlib import Path

from langchain_core.runnables import RunnableLambda


def main(mode, result_path):
    if mode == 'protected':
        from abac import ABAC

        abac = ABAC(workspace_root='/workspace',
                    registry_path='/app/config/tool_registry.json',
                    mounts_path='/tmp/no-test-mounts.json', audit_logs=False,
                    cache_ttl=0, cleanup_timeout=0.5, cancellation_timeout=0.2)
        security = abac.for_agent('agent_qa', {'time': 'morning'})

    async def scenario(_):
        ready_ns = time.perf_counter_ns()
        Path(result_path).write_text(json.dumps({
            'child_begin_ns': child_begin_ns,
            'invocation_begin_ns': invocation_begin_ns,
            'ready_ns': ready_ns,
        }) + '\n')

    agent = RunnableLambda(scenario)
    if mode == 'protected':
        agent = security.wrap_agent(agent)
    invocation_begin_ns = time.perf_counter_ns()
    asyncio.run(agent.ainvoke(None))
