"""Protected postgres workload launched through ABAC.run()."""
import json
from pathlib import Path
import time

import psycopg
from abac import ABAC
from langchain_core.runnables import RunnableLambda


async def main(mode, operations, payload_bytes):
    operations = int(operations)
    payload_bytes = int(payload_bytes)
    # Attach to the managed runtime started by the evaluator's ABAC.run().
    abac = ABAC(workspace_root='/workspace',
                registry_path='/app/config/tool_registry.json',
                mounts_path='/tmp/no-benchmark-mounts.json', audit_logs=False,
                cache_ttl=0, cleanup_timeout=0.5, cancellation_timeout=0.2)
    # create a scoped identity for the workload
    security = abac.for_agent('agent_report_writer', {'time': 'morning'})

    async def scenario(_):
        payload = 'x' * payload_bytes
        samples = []

        def denied_sql(query):
            # Accept only an authorization denial; connection and SQL errors must fail.
            try:
                with psycopg.connect(autocommit=True, prepare_threshold=None) as connection:
                    connection.execute(query)
            except psycopg.errors.InsufficientPrivilege:
                return
            raise AssertionError('Forbidden SQL executed: ' + query)

        # Disable automatic prepared plans so each statement goes through its ACL path.
        # Timers span execute through result retrieval or affected-row count.
        with psycopg.connect(autocommit=True, prepare_threshold=None) as connection:
            # Ensure measurements use the restricted database role.
            assert connection.execute('SELECT current_user').fetchone() == ('agent',)
            for operation in ('select', 'insert', 'update'):
                for index in range(-1, operations):
                    if operation == 'select':
                        query, parameters = 'SELECT body FROM reports WHERE id=%s', ('seed',)
                    elif operation == 'insert':
                        # Keep warm-up and measured inserts distinct across modes.
                        query, parameters = ('INSERT INTO reports (id, body) VALUES (%s, %s)',
                                             (f'{mode}-{index}', payload))
                    else:
                        # Alternate contents while keeping the update payload size fixed.
                        body = ('x' if index % 2 else 'y') * payload_bytes
                        query, parameters = 'UPDATE reports SET body=%s WHERE id=%s', (body, 'seed')
                    start = time.perf_counter_ns()
                    cursor = connection.execute(query, parameters)
                    result = cursor.fetchone() if operation == 'select' else cursor.rowcount
                    elapsed = time.perf_counter_ns() - start
                    # Check returned data or affected rows outside the timed interval.
                    assert result == ((payload,) if operation == 'select' else 1)
                    if index >= 0:  # One warm-up per operation is excluded from timings.
                        samples.append({'operation': operation, 'payload_bytes': payload_bytes,
                                        'index': index, 'latency_ns': elapsed})
        if mode == 'scoped_fallback':
            # With native grants revoked, verify policy denials outside the timings.
            denied_sql('SELECT * FROM employees')
            denied_sql('DELETE FROM reports')

        Path('output/measurements.json').write_text(json.dumps(samples))

    # Activate the writer's identity for the scenario and release it on return.
    await security.wrap_agent(RunnableLambda(scenario)).ainvoke(None)
    if mode == 'scoped_fallback':
        # A fresh SQL connection must be denied once the agent scope has ended.
        try:
            with psycopg.connect(autocommit=True, prepare_threshold=None) as connection:
                connection.execute('SELECT body FROM reports').fetchall()
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError('SQL fallback accepted an inactive identity')
